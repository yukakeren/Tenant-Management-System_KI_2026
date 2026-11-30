"""Embed a PAdES (B-B) digital signature in a PDF (Ata, Assignment 3).

How it works:
1. The original bytes are never changed. An *incremental update* is appended: a new signature
   dictionary, an invisible signature widget, a rewritten catalog (to add /AcroForm) and first
   page (to add the widget to /Annots), and a new xref section that points back with /Prev.
2. The signature dictionary reserves /Contents as a run of hex zeros. /ByteRange covers the
   whole file except that hole, so nothing can be added or changed without breaking the hash.
3. SHA-256 over the two byte ranges, wrapped in a CMS SignedData (RFC 5652) whose signed
   attributes are contentType, messageDigest and signingCertificateV2. The signed attributes
   are signed with RSA PKCS#1 v1.5. The DER is hex-encoded into the reserved hole.

Library use follows the assignment rule: PyCryptodome does the hashing and the RSA signature.
pypdf only reads and serializes PDF objects, and asn1crypto only encodes the CMS structure;
neither does any cryptography here. Third-party readers (Adobe, Okular/poppler, pyHanko)
verify the result; see tests/crypto/test_pdfsign.py.
"""
from __future__ import annotations

import io
import re
from datetime import datetime, timezone

from asn1crypto import algos, cms, core, pem, tsp, x509
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, \
    NumberObject, TextStringObject

from . import certs

CONTENTS_BYTES = 16 * 1024  # room for the CMS blob; ours is about 1.5 KB with one certificate
FIELD_NAME = "KosanKuSignature"
_BYTE_RANGE_HOLE = b"[0 0000000000 0000000000 0000000000]"
_STARTXREF = re.compile(rb"startxref\s+(\d+)\s+%%EOF\s*$")


def sign_pdf(pdf: bytes, private_pem: bytes, cert_pem: str, reason: str = "") -> bytes:
    """Return the PDF with an embedded signature made with private_pem.

    Raises ValueError if the PDF is unreadable, encrypted or already signed, or if the
    private key does not belong to cert_pem.
    """
    if not certs.cert_matches_key(cert_pem, private_pem):
        raise ValueError("the private key does not belong to this certificate")
    cert = _load_cert(cert_pem)
    reader, prev_xref = _open(pdf)
    out = io.BytesIO()
    out.write(pdf)
    if not pdf.endswith(b"\n"):
        out.write(b"\n")
    objects = _update_objects(reader, cert, reason)
    _write_update(out, reader, objects, prev_xref, xref_stream=pdf[prev_xref:prev_xref + 4] != b"xref")
    return _fill_signature(bytearray(out.getvalue()), RSA.import_key(private_pem), cert)


# ---------------------------------------------------------------- reading the original

def _load_cert(cert_pem: str) -> x509.Certificate:
    data = cert_pem.encode("ascii") if isinstance(cert_pem, str) else cert_pem
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    return x509.Certificate.load(data)


def _open(pdf: bytes) -> tuple[PdfReader, int]:
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("not a PDF")
    match = _STARTXREF.search(pdf[-1024:])
    if match is None:
        raise ValueError("the PDF has no valid end-of-file marker")
    try:
        reader = PdfReader(io.BytesIO(pdf), strict=False)
        encrypted = reader.is_encrypted
        if not encrypted:
            reader.trailer["/Root"]["/Pages"]  # parse what we need now so bad input fails here
            reader.pages[0]
    except Exception:
        raise ValueError("the PDF could not be read") from None
    if encrypted:
        raise ValueError("encrypted PDFs cannot be signed")
    if _already_signed(reader):
        raise ValueError("the PDF is already signed")
    return reader, int(match.group(1))


def _already_signed(reader: PdfReader) -> bool:
    form = reader.trailer["/Root"].get("/AcroForm")
    fields = list(form.get("/Fields", [])) if form else []
    while fields:
        field = fields.pop().get_object()
        if field.get("/FT") == "/Sig" and field.get("/V") is not None:
            return True
        fields += list(field.get("/Kids", []))
    return False


# ---------------------------------------------------------------- building the update

def _ref(reader: PdfReader, num: int, gen: int = 0) -> IndirectObject:
    return IndirectObject(num, gen, reader)


def _serialize(obj) -> bytes:
    buf = io.BytesIO()
    obj.write_to_stream(buf)
    return buf.getvalue()


def _pdf_string(text: str) -> bytes:
    return _serialize(TextStringObject(text))


def _update_objects(reader: PdfReader, cert: x509.Certificate, reason: str) -> dict[tuple[int, int], bytes]:
    """Return {(object number, generation): body} for every object in the update."""
    size = int(reader.trailer["/Size"])
    sig_num, widget_num = size, size + 1
    root_ref = reader.trailer.raw_get("/Root")
    root = root_ref.get_object()
    page = reader.pages[0]
    objects: dict[tuple[int, int], bytes] = {}

    when = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%S+00'00'")
    signer = cert.subject.native.get("common_name", "")
    # The signing time lives in /M: PAdES baseline forbids a signing-time CMS attribute.
    objects[(sig_num, 0)] = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange "
        + _BYTE_RANGE_HOLE + b" /Contents <" + b"0" * (2 * CONTENTS_BYTES) + b"> /M "
        + _pdf_string(when) + b" /Name " + _pdf_string(signer)
        + b" /Reason " + _pdf_string(reason or "Signed in KosanKu") + b" >>")

    widget = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"), NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/FT"): NameObject("/Sig"), NameObject("/T"): TextStringObject(FIELD_NAME),
        NameObject("/F"): NumberObject(132),  # print + locked; the widget is invisible anyway
        NameObject("/Rect"): ArrayObject([NumberObject(0)] * 4),
        NameObject("/P"): page.indirect_reference, NameObject("/V"): _ref(reader, sig_num)})
    objects[(widget_num, 0)] = _serialize(widget)
    widget_ref = _ref(reader, widget_num)

    # Page: add the widget to /Annots (copied into a direct array, whatever form it had)
    page_obj = page.get_object()
    annots = page_obj.get("/Annots")
    page_obj[NameObject("/Annots")] = ArrayObject(list(annots or []) + [widget_ref])
    objects[(page.indirect_reference.idnum, page.indirect_reference.generation)] = _serialize(page_obj)

    # Catalog: add the field to /AcroForm, rewriting the form object if it is a separate one
    form_raw = root.raw_get("/AcroForm") if "/AcroForm" in root else None
    form = form_raw.get_object() if form_raw is not None else DictionaryObject()
    form[NameObject("/Fields")] = ArrayObject(list(form.get("/Fields", [])) + [widget_ref])
    form[NameObject("/SigFlags")] = NumberObject(3)  # SignaturesExist | AppendOnly
    if isinstance(form_raw, IndirectObject):
        objects[(form_raw.idnum, form_raw.generation)] = _serialize(form)
    else:
        root[NameObject("/AcroForm")] = form
        objects[(root_ref.idnum, root_ref.generation)] = _serialize(root)
    return objects


def _write_update(out: io.BytesIO, reader: PdfReader, objects: dict[tuple[int, int], bytes],
                  prev_xref: int, xref_stream: bool) -> None:
    offsets = {}
    for (num, gen), body in sorted(objects.items()):
        offsets[(num, gen)] = out.tell()
        out.write(b"%d %d obj\n" % (num, gen) + body + b"\nendobj\n")

    size = max(int(reader.trailer["/Size"]), max(n for n, _ in objects) + 1)
    trailer = b"/Root " + _serialize(reader.trailer.raw_get("/Root")) + b" /Prev %d" % prev_xref
    for key in ("/Info", "/ID"):
        if key in reader.trailer:
            trailer += b" " + key.encode() + b" " + _serialize(reader.trailer.raw_get(key))

    xref_at = out.tell()
    if xref_stream:
        # The original uses an xref stream (PDF 1.5+), so the update must use one too
        offsets[(size, 0)] = xref_at
        size += 1
        entries = sorted(offsets.items())
        data = b"".join(b"\x01" + off.to_bytes(4, "big") + gen.to_bytes(2, "big")
                        for (_, gen), off in entries)
        index = b" ".join(b"%d 1" % num for (num, _), _ in entries)
        out.write(b"%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [%s] %s /Length %d >>\n"
                  b"stream\n" % (size - 1, size, index, trailer, len(data)) + data
                  + b"\nendstream\nendobj\n")
    else:
        out.write(b"xref\n")
        for (num, gen), off in sorted(offsets.items()):
            out.write(b"%d 1\n%010d %05d n\r\n" % (num, off, gen))
        out.write(b"trailer\n<< /Size %d %s >>\n" % (size, trailer))
    out.write(b"startxref\n%d\n%%%%EOF\n" % xref_at)  # %% escapes: writes %%EOF


# ---------------------------------------------------------------- the signature itself

def _fill_signature(buf: bytearray, key: RSA.RsaKey, cert: x509.Certificate) -> bytes:
    hole_start = buf.rindex(b"/Contents <" + b"0" * 64) + len(b"/Contents ")
    hole_end = hole_start + 2 + 2 * CONTENTS_BYTES  # includes the < and >
    byte_range = b"[0 %d %d %d]" % (hole_start, hole_end, len(buf) - hole_end)
    at = buf.rindex(_BYTE_RANGE_HOLE, 0, hole_start)
    buf[at:at + len(_BYTE_RANGE_HOLE)] = byte_range.ljust(len(_BYTE_RANGE_HOLE))

    digest = SHA256.new(bytes(buf[:hole_start]))
    digest.update(bytes(buf[hole_end:]))
    der = _cms(digest.digest(), key, cert)
    if len(der) > CONTENTS_BYTES:
        raise ValueError("signature does not fit in the reserved space")
    buf[hole_start + 1:hole_start + 1 + 2 * len(der)] = der.hex().encode("ascii")
    return bytes(buf)


def _cms(document_digest: bytes, key: RSA.RsaKey, cert: x509.Certificate) -> bytes:
    """CMS SignedData, detached (the PDF bytes are the content), as PAdES B-B requires."""
    issuer_serial = {"issuer": [x509.GeneralName({"directory_name": cert.issuer})],
                     "serial_number": cert.serial_number}
    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [document_digest]}),
        cms.CMSAttribute({"type": "signing_certificate_v2", "values": [tsp.SigningCertificateV2({
            "certs": [tsp.ESSCertIDv2({"cert_hash": SHA256.new(cert.dump()).digest(),
                                       "issuer_serial": issuer_serial})]})]}),
    ])
    # RFC 5652 5.4: the signature covers the DER of the attributes encoded as a SET OF
    signature = pkcs1_15.new(key).sign(SHA256.new(signed_attrs.dump()))
    sha256 = algos.DigestAlgorithm({"algorithm": "sha256"})
    signer = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({"issuer_and_serial_number": {
            "issuer": cert.issuer, "serial_number": cert.serial_number}}),
        "digest_algorithm": sha256,
        "signed_attrs": signed_attrs,
        "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "rsassa_pkcs1v15"}),
        "signature": core.OctetString(signature),
    })
    signed_data = cms.SignedData({
        "version": "v1", "digest_algorithms": [sha256],
        "encap_content_info": {"content_type": "data"},
        "certificates": [cert], "signer_infos": [signer]})
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()
