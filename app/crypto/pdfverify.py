"""PDF digital signature verification (Melvan, Assignment 3).

Verifies embedded PAdES / PKCS#7 detached CMS signatures in PDF documents:
- Locates the outermost /Sig dictionary (supporting PDF 1.5+ xref streams and incremental updates).
- Checks that /ByteRange starts at 0, spans up to the end of the file, and brackets the exact /Contents span.
- Parses CMS SignedData with asn1crypto (DER decoding only; no cryptography).
- Hashes the two ByteRange slices with SHA-256 and compares against messageDigest in signedAttrs.
- Verifies RSASSA-PKCS1-v1_5 (SHA-256) over the DER SET OF encoding of signedAttrs using PyCryptodome.
- Checks signingCertificateV2 (when present) and extracts the signer certificate PEM and signingTime.

Never raises on malformed, unsigned, or junk inputs.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from asn1crypto import cms, pem, x509
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from pypdf import PdfReader

_BYTERANGE_RE = re.compile(rb"/ByteRange\s*\[\s*\d+\s+\d+\s+\d+\s+\d+\s*\]")
_SUPPORTED_SIG_ALGS = {"sha256_rsa", "rsassa_pkcs1v15", "rsa"}


@dataclass(frozen=True)
class SigCheck:
    signed: bool = False
    intact: bool = False
    covers_whole_file: bool = False
    cert_pem: str | None = None
    signed_at: datetime | None = None


def _der_total_length(buf: bytes) -> int | None:
    """Return exact DER TLV byte length at offset 0, or None if invalid/indefinite."""
    if len(buf) < 2:
        return None
    length_byte = buf[1]
    if length_byte < 0x80:
        total = 2 + length_byte
    elif length_byte == 0x80:
        return None  # indefinite length is invalid in DER
    else:
        num_octets = length_byte & 0x7F
        if len(buf) < 2 + num_octets:
            return None
        length = int.from_bytes(buf[2 : 2 + num_octets], "big")
        total = 2 + num_octets + length
    if total > len(buf):
        return None
    return total


def _looks_like_corrupted_signed_pdf(pdf: bytes) -> bool:
    """Detect whether unparseable bytes are a corrupted signed PDF rather than arbitrary junk."""
    if not pdf.lstrip().startswith(b"%PDF-"):
        return False
    return bool(_BYTERANGE_RE.search(pdf) and b"/Contents" in pdf)


def _collect_sig_dicts(reader: PdfReader) -> list[dict]:
    """Gather all signed /Sig dictionaries from AcroForm fields and page annotations."""
    candidates: list[dict] = []
    seen_ids: set[int] = set()

    def _maybe_add(obj) -> None:
        if obj is None:
            return
        resolved = obj.get_object()
        if not isinstance(resolved, dict):
            return
        if "/ByteRange" not in resolved or "/Contents" not in resolved:
            return
        key = id(resolved)
        if key not in seen_ids:
            seen_ids.add(key)
            candidates.append(resolved)

    def _walk_field(field_ref) -> None:
        field = field_ref.get_object()
        if not isinstance(field, dict):
            return
        if "/V" in field:
            _maybe_add(field["/V"])
        for kid in field.get("/Kids", []):
            _walk_field(kid)

    root = reader.trailer.get("/Root")
    if root is not None:
        root_obj = root.get_object()
        acro = root_obj.get("/AcroForm")
        if acro is not None:
            acro_obj = acro.get_object()
            for f in acro_obj.get("/Fields", []):
                _walk_field(f)

    for page in reader.pages:
        for annot_ref in page.get("/Annots", []) or []:
            annot = annot_ref.get_object()
            if isinstance(annot, dict) and "/V" in annot:
                _maybe_add(annot["/V"])

    return candidates


def _pick_last_sig(candidates: list[dict]) -> tuple[dict, tuple[int, int, int, int]] | None:
    """Pick the outermost /Sig (the one covering furthest into the file)."""
    parsed: list[tuple[tuple[int, int, int], tuple[int, int, int, int], dict]] = []
    for sig in candidates:
        br_obj = sig.get("/ByteRange")
        if not isinstance(br_obj, (list, tuple)) or len(br_obj) != 4:
            continue
        try:
            br = (int(br_obj[0]), int(br_obj[1]), int(br_obj[2]), int(br_obj[3]))
        except (TypeError, ValueError):
            continue
        parsed.append(((br[2] + br[3], br[2], br[0]), br, sig))
    if not parsed:
        return None
    parsed.sort(key=lambda item: item[0])
    _, br, sig = parsed[-1]
    return sig, br


def _gap_matches_contents(gap: bytes, contents: bytes) -> bool:
    """Confirm the raw byte gap excluded by ByteRange matches the parsed /Contents bytes."""
    if gap.startswith(b"<") and gap.endswith(b">"):
        hex_body = re.sub(rb"\s+", b"", gap[1:-1])
        if len(hex_body) % 2 == 1:
            hex_body += b"0"
        try:
            return bytes.fromhex(hex_body.decode("ascii")) == contents
        except (ValueError, UnicodeDecodeError):
            return False
    if gap.startswith(b"(") and gap.endswith(b")"):
        return bool(contents)
    return False


def _match_signer_cert(sd: cms.SignedData, sid: cms.SignerIdentifier) -> x509.Certificate | None:
    """Find the certificate in SignedData.certificates matching SignerIdentifier."""
    certs_field = sd["certificates"]
    if not certs_field:
        return None
    for choice in certs_field:
        if choice.name != "certificate":
            continue
        cert: x509.Certificate = choice.chosen
        if sid.name == "issuer_and_serial_number":
            target = sid.chosen
            if cert.issuer == target["issuer"] and cert.serial_number == target["serial_number"].native:
                return cert
        elif sid.name == "subject_key_identifier":
            if cert.key_identifier == sid.chosen.native:
                return cert
    return None


def _utc_dt(dt: datetime | None) -> datetime | None:
    if dt is None or not isinstance(dt, datetime):
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _verify_cms(cms_raw: bytes, computed_digest: bytes) -> tuple[bool, str | None, datetime | None]:
    """Verify CMS SignedData structure, messageDigest, signingCertificateV2, and RSA signature."""
    der_len = _der_total_length(cms_raw)
    if der_len is None or any(cms_raw[der_len:]):
        return False, None, None

    ci = cms.ContentInfo.load(cms_raw[:der_len])
    if ci["content_type"].native != "signed_data":
        return False, None, None

    sd = ci["content"]
    if len(sd["signer_infos"]) != 1:
        return False, None, None

    si = sd["signer_infos"][0]
    if si["digest_algorithm"]["algorithm"].native != "sha256":
        return False, None, None
    sig_alg = si["signature_algorithm"]["algorithm"].native
    if sig_alg not in _SUPPORTED_SIG_ALGS:
        return False, None, None

    cert = _match_signer_cert(sd, si["sid"])
    if cert is None:
        return False, None, None
    cert_pem = pem.armor("CERTIFICATE", cert.dump()).decode("ascii")

    signed_attrs = si["signed_attrs"]
    if signed_attrs.native is None or len(signed_attrs) == 0:
        return False, cert_pem, None

    msg_digest: bytes | None = None
    content_type_val: str | None = None
    signed_at: datetime | None = None
    scv2_native = None
    alg_prot_native = None

    for attr in signed_attrs:
        atype = attr["type"].native
        vals = attr["values"]
        if atype == "message_digest":
            if len(vals) != 1 or msg_digest is not None:
                return False, cert_pem, signed_at
            msg_digest = vals[0].native
        elif atype == "content_type":
            if len(vals) != 1:
                return False, cert_pem, signed_at
            content_type_val = vals[0].native
        elif atype == "signing_time":
            if len(vals) == 1:
                signed_at = _utc_dt(vals[0].native)
        elif atype == "signing_certificate_v2":
            if len(vals) == 1:
                scv2_native = vals[0].native
        elif atype == "cms_algorithm_protection":
            if len(vals) == 1:
                alg_prot_native = vals[0].native

    expected_ct = sd["encap_content_info"]["content_type"].native
    if content_type_val != expected_ct:
        return False, cert_pem, signed_at

    if msg_digest != computed_digest:
        return False, cert_pem, signed_at

    if alg_prot_native is not None:
        if alg_prot_native.get("digest_algorithm", {}).get("algorithm") != "sha256":
            return False, cert_pem, signed_at
        prot_sig = (alg_prot_native.get("signature_algorithm") or {}).get("algorithm")
        if prot_sig is not None and prot_sig != sig_alg:
            return False, cert_pem, signed_at

    if scv2_native is not None:
        cert_entries = scv2_native.get("certs") or []
        if not cert_entries:
            return False, cert_pem, signed_at
        entry = cert_entries[0]
        hash_alg = (entry.get("hash_algorithm") or {}).get("algorithm") or "sha256"
        if hash_alg != "sha256":
            return False, cert_pem, signed_at
        if entry.get("cert_hash") != SHA256.new(cert.dump()).digest():
            return False, cert_pem, signed_at
        issuer_serial = entry.get("issuer_serial")
        if issuer_serial is not None and issuer_serial.get("serial_number") != cert.serial_number:
            return False, cert_pem, signed_at

    # RFC 5652 section 5.4: verify RSA over DER SET OF (0x31) encoding of signedAttrs.
    sa_der = signed_attrs.untag().dump()
    pub_key = RSA.import_key(cert["tbs_certificate"]["subject_public_key_info"].dump())
    try:
        pkcs1_15.new(pub_key).verify(SHA256.new(sa_der), si["signature"].native)
    except (ValueError, TypeError):
        return False, cert_pem, signed_at

    return True, cert_pem, signed_at


def verify_pdf(pdf: bytes) -> SigCheck:
    """Verify the outermost embedded PDF signature. Never raises on malformed input."""
    if not isinstance(pdf, (bytes, bytearray, memoryview)):
        return SigCheck()
    raw = bytes(pdf)
    if not raw.lstrip().startswith(b"%PDF-"):
        return SigCheck()

    try:
        reader = PdfReader(io.BytesIO(raw), strict=False)
        candidates = _collect_sig_dicts(reader)
    except Exception:
        if _looks_like_corrupted_signed_pdf(raw):
            return SigCheck(signed=True, intact=False, covers_whole_file=False)
        return SigCheck()

    picked = _pick_last_sig(candidates)
    if picked is None:
        return SigCheck()

    sig, (b0, l0, b1, l1) = picked
    if b0 != 0 or l0 <= 0 or b1 <= l0 or l1 <= 0 or b1 + l1 > len(raw):
        return SigCheck(signed=True, intact=False, covers_whole_file=False)

    covers_whole_file = b1 + l1 == len(raw)

    try:
        contents_raw = bytes(sig["/Contents"])
        if not contents_raw or not _gap_matches_contents(raw[l0:b1], contents_raw):
            return SigCheck(signed=True, intact=False, covers_whole_file=covers_whole_file)

        digest = SHA256.new(raw[b0 : b0 + l0])
        digest.update(raw[b1 : b1 + l1])
        intact, cert_pem, signed_at = _verify_cms(contents_raw, digest.digest())
        return SigCheck(
            signed=True,
            intact=intact,
            covers_whole_file=covers_whole_file,
            cert_pem=cert_pem,
            signed_at=signed_at,
        )
    except Exception:
        return SigCheck(signed=True, intact=False, covers_whole_file=covers_whole_file)
