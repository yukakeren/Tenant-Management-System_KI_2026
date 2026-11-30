"""Embedded PDF signatures (Ata, Assignment 3).

pyHanko is used here only as an independent, third-party verifier of what pdfsign.py writes.
It is a dev dependency (requirements-dev.txt); without it those tests are skipped.
"""
import dataclasses
import io
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject, NumberObject

from app.crypto import certs, pdfsign, vault

SAMPLE = Path(__file__).resolve().parents[2] / "scripts" / "demo_files" / "agreement.pdf"


@pytest.fixture(scope="module")
def ca_storage(tmp_path_factory):
    # One CA and key for the module: RSA key generation dominates the run time
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(vault, "settings", dataclasses.replace(
            vault.settings, storage_dir=tmp_path_factory.mktemp("ca")))
        yield


@pytest.fixture(scope="module")
def identity(ca_storage):
    return certs.issue_signing_identity("tenant1@kosanku.test")


@pytest.fixture(scope="module")
def other_identity(ca_storage):
    return certs.issue_signing_identity("tenant2@kosanku.test")


@pytest.fixture(scope="module")
def signed(identity):
    priv, cert = identity
    return pdfsign.sign_pdf(SAMPLE.read_bytes(), priv, cert, "Perjanjian sewa")


def _hanko(pdf: bytes, trust_ca: bool = True):
    pytest.importorskip("pyhanko")
    from asn1crypto import pem, x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    ca = x509.Certificate.load(pem.unarmor(certs.ca_cert_pem().encode())[2])
    sigs = PdfFileReader(io.BytesIO(pdf)).embedded_signatures
    assert len(sigs) == 1
    vc = ValidationContext(trust_roots=[ca] if trust_ca else [], allow_fetching=False)
    return validate_pdf_signature(sigs[0], vc)


def _assert_third_party_valid(pdf: bytes):
    status = _hanko(pdf)
    assert status.intact and status.valid and status.trusted
    assert status.coverage.name == "ENTIRE_FILE"


def _xref_stream_pdf() -> bytes:
    pytest.importorskip("pyhanko")
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.pdf_utils.writer import copy_into_new_writer
    writer = copy_into_new_writer(PdfFileReader(io.BytesIO(SAMPLE.read_bytes())),
                                  writer_kwargs={"stream_xrefs": True})
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _pdf_with_form_and_annots() -> bytes:
    """A page with an existing annotation and an /AcroForm that is a separate object."""
    w = PdfWriter()
    page = w.add_blank_page(200, 200)
    link = w._add_object(DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"), NameObject("/Subtype"): NameObject("/Link"),
        NameObject("/Rect"): ArrayObject([NumberObject(0), NumberObject(0), NumberObject(10), NumberObject(10)])}))
    page[NameObject("/Annots")] = w._add_object(ArrayObject([link]))
    w._root_object[NameObject("/AcroForm")] = w._add_object(DictionaryObject({
        NameObject("/Fields"): ArrayObject()}))
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


# ------------------------------------------------------------------ structure

def test_original_bytes_are_kept_and_signature_is_embedded(signed):
    original = SAMPLE.read_bytes()
    assert signed.startswith(original)  # incremental update: append only
    assert signed.rstrip().endswith(b"%%EOF")
    assert b"/SubFilter /ETSI.CAdES.detached" in signed[len(original):]
    start, hole_start, hole_end, tail = map(int, re.search(
        rb"/ByteRange \[(\d+) (\d+) (\d+) (\d+)\]", signed).groups())
    assert start == 0 and hole_end + tail == len(signed)  # covers the whole file but /Contents
    assert signed[hole_start:hole_start + 1] == b"<" and signed[hole_end - 1:hole_end] == b">"


def test_pypdf_sees_one_signature_field(signed):
    fields = PdfReader(io.BytesIO(signed)).get_fields()
    assert fields[pdfsign.FIELD_NAME]["/FT"] == "/Sig"


# ------------------------------------------------------------------ third-party verification

def test_pyhanko_verifies_and_trusts_our_ca(signed):
    _assert_third_party_valid(signed)


def test_pyhanko_untrusted_without_ca_but_still_intact(signed):
    status = _hanko(signed, trust_ca=False)
    assert status.intact and status.valid and not status.trusted


def test_xref_stream_pdf_is_signed_with_xref_stream(identity):
    src = _xref_stream_pdf()
    out = pdfsign.sign_pdf(src, *identity)
    assert out.startswith(src) and b"/Type /XRef" in out[len(src):]
    _assert_third_party_valid(out)


def test_existing_annotations_and_separate_acroform_are_kept(identity):
    src = _pdf_with_form_and_annots()
    out = pdfsign.sign_pdf(src, *identity)
    _assert_third_party_valid(out)
    page = PdfReader(io.BytesIO(out)).pages[0]
    subtypes = [a.get_object()["/Subtype"] for a in page["/Annots"]]
    assert subtypes == ["/Link", "/Widget"]


@pytest.mark.skipif(shutil.which("pdfsig") is None, reason="poppler-utils not installed")
def test_poppler_pdfsig_says_valid(signed, tmp_path):
    path = tmp_path / "signed.pdf"
    path.write_bytes(signed)
    report = subprocess.run(["pdfsig", str(path)], capture_output=True, text=True).stdout
    assert "Signature is Valid" in report and "Total document signed" in report


@pytest.mark.parametrize("where", ["before_hole", "after_hole", "appended"])
def test_any_change_breaks_the_signature(signed, where):
    data = bytearray(signed)
    hole_start = int(re.search(rb"/ByteRange \[0 (\d+)", signed).group(1))
    if where == "before_hole":
        data[200] ^= 1
    elif where == "after_hole":
        data[-30] ^= 1  # inside the final xref/trailer
    else:
        data += b"\n% sneaky extra bytes\n"
    status = _hanko(bytes(data))
    assert not (status.intact and status.coverage.name == "ENTIRE_FILE")
    assert hole_start  # the hole itself is never part of the hash


# ------------------------------------------------------------------ refusals

def test_wrong_private_key_is_refused(identity, other_identity):
    other_priv, _ = other_identity
    with pytest.raises(ValueError, match="private key"):
        pdfsign.sign_pdf(SAMPLE.read_bytes(), other_priv, identity[1])


def test_already_signed_pdf_is_refused(signed, identity):
    with pytest.raises(ValueError, match="already signed"):
        pdfsign.sign_pdf(signed, *identity)


def test_encrypted_pdf_is_refused(identity):
    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.encrypt("secret", algorithm="AES-256")
    out = io.BytesIO()
    w.write(out)
    with pytest.raises(ValueError, match="encrypted"):
        pdfsign.sign_pdf(out.getvalue(), *identity)


@pytest.mark.parametrize("data", [b"", b"not a pdf", b"%PDF-1.4\ngarbage without an end",
                                  b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\nstartxref\n999999\n%%EOF\n"])
def test_garbage_is_refused(identity, data):
    with pytest.raises(ValueError):
        pdfsign.sign_pdf(data, *identity)
