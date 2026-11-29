"""KosanKu Demo CA and tenant signing certificates (Naura, Assignment 3)."""
import dataclasses
import os
from datetime import datetime, timedelta, timezone

import pytest
from asn1crypto import pem, x509
from Crypto.PublicKey import RSA

from app.crypto import certs, vault

EMAIL = "tenant1@kosanku.test"


@pytest.fixture
def ca_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "settings", dataclasses.replace(vault.settings, storage_dir=tmp_path))
    return tmp_path / "ca"


@pytest.fixture
def identity(ca_dir):
    return certs.issue_signing_identity(EMAIL)


def _parse(cert_pem):
    return x509.Certificate.load(pem.unarmor(cert_pem.encode())[2])


def _use_storage(monkeypatch, path):
    monkeypatch.setattr(vault, "settings", dataclasses.replace(vault.settings, storage_dir=path))


# ------------------------------------------------------------------ the CA

def test_ca_is_created_once_and_reused(ca_dir):
    key1, cert1 = certs.load_or_create_ca()
    key2, cert2 = certs.load_or_create_ca()
    assert cert1 == cert2 and key1 == key2
    assert certs.ca_cert_pem() == cert1
    assert sorted(p.name for p in ca_dir.iterdir()) == ["ca_cert.pem", "ca_key.pem"]


def test_ca_key_file_is_protected(ca_dir):
    certs.load_or_create_ca()
    key_file = ca_dir / "ca_key.pem"
    data = key_file.read_bytes()
    assert data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises(ValueError):
        RSA.import_key(data)                                  # useless without the passphrase
    with pytest.raises(ValueError):
        RSA.import_key(data, passphrase="wrong")
    if os.name == "posix":
        assert key_file.stat().st_mode & 0o777 == 0o600


def test_ca_certificate_fields(ca_dir):
    _, cert_pem = certs.load_or_create_ca()
    cert = _parse(cert_pem)
    assert cert.subject == cert.issuer                        # self-signed root
    assert cert.subject.native["common_name"] == "KosanKu Demo CA"
    assert cert.basic_constraints_value.native == {"ca": True, "path_len_constraint": 0}
    assert cert.key_usage_value.native == {"key_cert_sign", "crl_sign"}
    assert cert.public_key.bit_size == 2048


# ------------------------------------------------------------------ tenant certificates

def test_issued_certificate_fields(identity):
    private_pem, cert_pem = identity
    cert = _parse(cert_pem)
    ca = _parse(certs.ca_cert_pem())
    assert cert.issuer == ca.subject
    assert cert.subject.native["common_name"] == EMAIL
    assert [n.native for n in cert.subject_alt_name_value] == [EMAIL]
    assert cert.key_usage_value.native == {"digital_signature", "non_repudiation"}
    assert cert.basic_constraints_value.native["ca"] is False
    assert cert.authority_key_identifier == ca.key_identifier
    assert cert["signature_algorithm"]["algorithm"].native == "sha256_rsa"
    assert cert.public_key.bit_size == 2048
    validity = cert["tbs_certificate"]["validity"]
    life = validity["not_after"].native - validity["not_before"].native
    assert timedelta(days=365) <= life <= timedelta(days=366)
    assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    info = certs.cert_info(cert_pem)
    assert info.email == EMAIL and int(info.serial, 16) == cert.serial_number


def test_issued_certificate_is_accepted(identity):
    private_pem, cert_pem = identity
    assert certs.is_issued_by_ca(cert_pem)
    assert certs.cert_matches_key(cert_pem, private_pem)
    assert certs.cert_matches_key(cert_pem, private_pem.decode())


def test_each_identity_has_its_own_key_and_serial(ca_dir):
    p1, c1 = certs.issue_signing_identity(EMAIL)
    p2, c2 = certs.issue_signing_identity(EMAIL)
    assert p1 != p2
    assert certs.cert_info(c1).serial != certs.cert_info(c2).serial


@pytest.mark.parametrize("bad", ["", "   ", "no-at-sign", "a@b", "x@" + "y" * 260 + ".com",
                                 "a b@c.com", None])
def test_invalid_email_is_refused(ca_dir, bad):
    with pytest.raises(ValueError):
        certs.issue_signing_identity(bad)


# ------------------------------------------------------------------ cert_matches_key

def test_other_keys_do_not_match(identity, ca_dir):
    _, cert_pem = identity
    other_private, _ = certs.issue_signing_identity("tenant2@kosanku.test")
    public_only = RSA.import_key(identity[0]).public_key().export_key()
    assert not certs.cert_matches_key(cert_pem, other_private)
    assert not certs.cert_matches_key(cert_pem, public_only)   # a public key is not enough
    for junk in (b"", b"not a key", b"x" * 20000, cert_pem.encode()):
        assert not certs.cert_matches_key(cert_pem, junk)
    assert not certs.cert_matches_key("not a cert", identity[0])


# ------------------------------------------------------------------ is_issued_by_ca

def test_certificate_from_another_ca_is_refused(tmp_path, monkeypatch):
    """A second CA, even one using exactly our CA's name, is not accepted."""
    _use_storage(monkeypatch, tmp_path / "rogue")
    _, rogue_cert = certs.issue_signing_identity(EMAIL)
    _use_storage(monkeypatch, tmp_path / "ours")
    certs.load_or_create_ca()
    assert _parse(rogue_cert).issuer == _parse(certs.ca_cert_pem()).subject  # same name
    assert not certs.is_issued_by_ca(rogue_cert)


def test_ca_certificate_itself_is_not_a_signing_certificate(ca_dir):
    assert not certs.is_issued_by_ca(certs.load_or_create_ca()[1])


def test_tampered_certificate_is_refused(identity):
    _, cert_pem = identity
    der = pem.unarmor(cert_pem.encode())[2]
    forged = der.replace(b"tenant1@", b"tenant2@")            # same length, signature now wrong
    assert forged != der
    assert not certs.is_issued_by_ca(pem.armor("CERTIFICATE", forged).decode())


def test_validity_window(identity):
    _, cert_pem = identity
    now = datetime.now(timezone.utc)
    assert certs.is_issued_by_ca(cert_pem, at=now + timedelta(days=300))
    assert not certs.is_issued_by_ca(cert_pem, at=now + timedelta(days=400))   # expired
    assert not certs.is_issued_by_ca(cert_pem, at=now - timedelta(days=1))     # not yet valid


def test_garbage_never_raises(ca_dir):
    for junk in ("", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                 "x" * 20000, b"\x00\x01"):
        assert certs.is_issued_by_ca(junk) is False
    with pytest.raises(ValueError):
        certs.cert_info("hello")


# ------------------------------------------------------------------ independent check

def test_independent_library_accepts_the_chain(identity):
    """A second, unrelated X.509 implementation agrees our certificates are well formed."""
    cx509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    ca = cx509.load_pem_x509_certificate(certs.ca_cert_pem().encode())
    leaf = cx509.load_pem_x509_certificate(identity[1].encode())
    ca.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes,
                           padding.PKCS1v15(), hashes.SHA256())
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes,
                           padding.PKCS1v15(), hashes.SHA256())
    assert leaf.extensions.get_extension_for_class(cx509.KeyUsage).value.content_commitment
