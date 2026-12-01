"""PDF digital signature verification tests (Melvan, Assignment 3).

Tests verify_pdf against:
- Real pyHanko-signed PDFs (both standard PDF and PDF 1.5+ with xref streams)
- 1-byte tampering inside ByteRange
- Appended bytes / incremental update after signature
- Tampered /Contents (both CMS DER bytes and zero padding)
- Tampered /ByteRange bounds
- Swapped certificate inside CMS
- Multiple signatures (picks the outermost/last signature)
- Unsigned PDFs and empty signature fields
- Junk, truncated, and non-PDF inputs (never raises)
"""
from __future__ import annotations

import dataclasses
import io
import os
from pathlib import Path

import pytest
from asn1crypto import cms, keys as a_keys, pem, x509 as a_x509
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko_certvalidator.registry import SimpleCertificateStore
from pypdf import PdfReader, PdfWriter

from app.crypto import certs, vault
from app.crypto.pdfverify import SigCheck, verify_pdf

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "pdf"


@pytest.fixture
def ca_env(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "settings", dataclasses.replace(vault.settings, storage_dir=tmp_path))
    return tmp_path


def _sign_with_pyhanko(pdf_bytes: bytes, email: str, field_name: str = "Signature1") -> tuple[bytes, str]:
    priv_pem, cert_pem = certs.issue_signing_identity(email)
    key_obj = a_keys.PrivateKeyInfo.load(pem.unarmor(priv_pem)[2])
    cert_obj = a_x509.Certificate.load(pem.unarmor(cert_pem.encode())[2])
    signer = signers.SimpleSigner(
        signing_cert=cert_obj,
        signing_key=key_obj,
        cert_registry=SimpleCertificateStore(),
    )
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(pdf_bytes)),
        signers.PdfSignatureMetadata(field_name=field_name),
        signer=signer,
    )
    return out.getvalue(), cert_pem


def _get_byterange(pdf_bytes: bytes) -> tuple[int, int, int, int]:
    r = PdfReader(io.BytesIO(pdf_bytes))
    fields = r.trailer["/Root"]["/AcroForm"]["/Fields"]
    sig = fields[-1].get_object()["/V"].get_object()
    br = [int(x) for x in sig["/ByteRange"]]
    return br[0], br[1], br[2], br[3]


def test_verify_pyhanko_fixture_and_xref_stream(ca_env):
    # Static fixture
    fixture_signed = (FIXTURES / "pyhanko_signed.pdf").read_bytes()
    check_fix = verify_pdf(fixture_signed)
    assert check_fix.signed is True
    assert check_fix.intact is True
    assert check_fix.covers_whole_file is True
    assert check_fix.cert_pem is not None
    assert check_fix.signed_at is not None

    # Dynamic pyHanko signatures on plain PDF and PDF 1.5 xref stream
    for name in ("plain.pdf", "xref_stream.pdf"):
        raw = (FIXTURES / name).read_bytes()
        signed_pdf, cert_pem = _sign_with_pyhanko(raw, "tenant1@kosanku.test")
        check = verify_pdf(signed_pdf)
        assert check.signed is True
        assert check.intact is True
        assert check.covers_whole_file is True
        assert check.signed_at is not None
        assert check.cert_pem is not None
        assert certs.cert_info(check.cert_pem).serial == certs.cert_info(cert_pem).serial
        assert certs.is_issued_by_ca(check.cert_pem) is True


def test_tamper_1_byte_inside_byterange_rejected(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test")
    b0, l0, b1, l1 = _get_byterange(signed_pdf)

    # Flip 1 byte inside the first ByteRange slice (after %PDF-1.x header)
    buf = bytearray(signed_pdf)
    pos1 = min(25, l0 - 1)
    buf[pos1] ^= 0x01
    check1 = verify_pdf(bytes(buf))
    assert check1.signed is True
    assert check1.intact is False

    # Flip 1 byte inside the second ByteRange slice (before %%EOF)
    buf2 = bytearray(signed_pdf)
    pos2 = b1 + max(1, l1 // 2)
    buf2[pos2] ^= 0x01
    check2 = verify_pdf(bytes(buf2))
    assert check2.signed is True
    assert check2.intact is False


def test_appended_data_after_signature_fails_whole_file_check(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test")

    # Append trailing comment bytes after %%EOF
    appended = signed_pdf + b"\n% trailing unsigned data\n"
    check = verify_pdf(appended)
    assert check.signed is True
    assert check.covers_whole_file is False

    # Append a real incremental PDF update without a new signature
    iw = IncrementalPdfFileWriter(io.BytesIO(signed_pdf))
    iw.root[generic.pdf_name("/EvilKey")] = generic.TextStringObject("injected")
    iw.update_root()
    out = io.BytesIO()
    iw.write(out)
    check_inc = verify_pdf(out.getvalue())
    assert check_inc.signed is True
    assert check_inc.covers_whole_file is False


def test_tamper_contents_cms_and_padding(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test")
    _, l0, b1, _ = _get_byterange(signed_pdf)

    # 1) Tamper a hex nibble inside the CMS DER bytes
    buf = bytearray(signed_pdf)
    idx = l0 + 20  # inside <...> hex string
    buf[idx] = ord("f") if buf[idx] != ord("f") else ord("0")
    check1 = verify_pdf(bytes(buf))
    assert check1.signed is True
    assert check1.intact is False

    # 2) Tamper trailing 00 padding inside <...> /Contents
    buf2 = bytearray(signed_pdf)
    pad_idx = b1 - 3  # just before closing '>'
    assert buf2[pad_idx] == ord("0")
    buf2[pad_idx] = ord("1")
    check2 = verify_pdf(bytes(buf2))
    assert check2.signed is True
    assert check2.intact is False


def test_tamper_byterange_rejected(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test")
    b0, l0, b1, l1 = _get_byterange(signed_pdf)

    # Shorten l1 by 1 digit/value while preserving PDF byte offsets
    old_br = f"[{b0} {l0} {b1} {l1}]".encode("ascii")
    new_br = f"[{b0} {l0} {b1} {l1 - 1}]".encode("ascii")
    assert len(old_br) == len(new_br)
    assert old_br in signed_pdf
    tampered = signed_pdf.replace(old_br, new_br, 1)

    check = verify_pdf(tampered)
    assert check.signed is True
    assert check.covers_whole_file is False
    assert check.intact is False


def test_swapped_certificate_in_cms_rejected(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, cert1_pem = _sign_with_pyhanko(raw, "tenant1@kosanku.test")
    _, cert2_pem = certs.issue_signing_identity("tenant2@kosanku.test")

    cert1_der = pem.unarmor(cert1_pem.encode())[2]
    cert2_der = pem.unarmor(cert2_pem.encode())[2]
    _, l0, b1, _ = _get_byterange(signed_pdf)

    # Parse CMS, swap the certificate, re-encode with same length or shorter zero-padded /Contents
    gap_hex = signed_pdf[l0 + 1 : b1 - 1]
    contents_bytes = bytes.fromhex(gap_hex.decode("ascii"))
    ci = cms.ContentInfo.load(contents_bytes[: len(contents_bytes) - (len(contents_bytes) - contents_bytes.rfind(b"\x00")) if False else len(contents_bytes)] if False else b"") if False else None
    # Extract DER directly
    from app.crypto.pdfverify import _der_total_length
    der_len = _der_total_length(contents_bytes)
    assert der_len is not None
    ci = cms.ContentInfo.load(contents_bytes[:der_len])
    ci["content"]["certificates"] = [cms.CertificateChoices({"certificate": a_x509.Certificate.load(cert2_der)})]
    new_der = ci.dump()
    slot_bytes = len(contents_bytes)
    assert len(new_der) <= slot_bytes
    padded_hex = (new_der + b"\x00" * (slot_bytes - len(new_der))).hex().encode("ascii")
    assert len(padded_hex) == len(gap_hex)

    swapped_pdf = signed_pdf[: l0 + 1] + padded_hex + signed_pdf[b1 - 1 :]
    check = verify_pdf(swapped_pdf)
    assert check.signed is True
    assert check.intact is False


def test_multiple_signatures_picks_last(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    s1, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test", field_name="Sig1")
    s2, cert2_pem = _sign_with_pyhanko(s1, "tenant2@kosanku.test", field_name="Sig2")

    check = verify_pdf(s2)
    assert check.signed is True
    assert check.intact is True
    assert check.covers_whole_file is True
    assert check.cert_pem is not None
    assert certs.cert_info(check.cert_pem).serial == certs.cert_info(cert2_pem).serial


def test_unsigned_pdf_and_empty_sig_field():
    for name in ("plain.pdf", "xref_stream.pdf"):
        check = verify_pdf((FIXTURES / name).read_bytes())
        assert check == SigCheck(signed=False, intact=False, covers_whole_file=False, cert_pem=None, signed_at=None)

    # PDF with an empty /FT /Sig field (no /V)
    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    field = generic.DictionaryObject({
        generic.pdf_name("/FT"): generic.pdf_name("/Sig"),
        generic.pdf_name("/T"): generic.TextStringObject("EmptySig"),
    })
    buf = io.BytesIO()
    w.write(buf)
    iw = IncrementalPdfFileWriter(io.BytesIO(buf.getvalue()))
    fref = iw.add_object(field)
    iw.root[generic.pdf_name("/AcroForm")] = generic.DictionaryObject({
        generic.pdf_name("/Fields"): generic.ArrayObject([fref]),
    })
    iw.update_root()
    out = io.BytesIO()
    iw.write(out)

    check_empty = verify_pdf(out.getvalue())
    assert check_empty.signed is False
    assert check_empty.intact is False


def test_garbage_inputs_never_raise(ca_env):
    raw = (FIXTURES / "plain.pdf").read_bytes()
    signed_pdf, _ = _sign_with_pyhanko(raw, "tenant1@kosanku.test")

    for bad in (
        b"",
        b"hello world",
        os.urandom(1024),
        b"%PDF-1.7\n%corrupt",
        signed_pdf[: len(signed_pdf) // 2],
        None,
        "not bytes",
    ):
        res = verify_pdf(bad)  # type: ignore[arg-type]
        assert isinstance(res, SigCheck)
        assert res.intact is False
