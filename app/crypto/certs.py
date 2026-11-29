"""KosanKu Demo CA and tenant signing certificates for PDF signatures (Naura, Assignment 3).

A small private CA is created once in <STORAGE_DIR>/ca/ and issues each tenant an X.509
signing certificate. Readers such as Adobe or Okular show our signatures as valid once the
CA certificate (served at /ca.crt) is trusted.

Library use follows the assignment rule: PyCryptodome generates the RSA key pairs, hashes
(SHA-256) and makes/checks the RSA signatures. asn1crypto is used only to encode and parse
the DER structure of the certificates; it does no cryptography here.

Files:     <STORAGE_DIR>/ca/ca_key.pem   CA private key, PKCS#8, encrypted with a passphrase
                                         derived from MASTER_KEY, file mode 600 (POSIX)
           <STORAGE_DIR>/ca/ca_cert.pem  CA certificate (public)
Tenant:    RSA-2048, sha256WithRSAEncryption (PKCS#1 v1.5), valid 1 year,
           keyUsage digitalSignature + nonRepudiation, email in subjectAltName.
"""
from __future__ import annotations

import os
import re
import secrets
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from asn1crypto import keys as asn1_keys
from asn1crypto import pem, x509
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from . import vault
from .kdf import hkdf_sha256
from .keys import load_master_key

KEY_BITS = 2048
CA_VALID_DAYS = 5 * 365
CERT_VALID_DAYS = 365
CA_SUBJECT = {"country_name": "ID", "organization_name": "KosanKu",
              "common_name": "KosanKu Demo CA"}
_CA_KEY_FILE = "ca_key.pem"
_CA_CERT_FILE = "ca_cert.pem"
_SIG_ALG = "sha256_rsa"
_MAX_PEM = 16 * 1024
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# ---------------------------------------------------------------- helpers

def _ca_dir() -> Path:
    # Follow the vault's storage setting so tests that redirect the vault also redirect the CA.
    return vault.settings.storage_dir.resolve() / "ca"


def _ca_passphrase() -> str:
    """The CA key file is useless without .env: its passphrase is derived from MASTER_KEY."""
    return hkdf_sha256(load_master_key(), salt=b"", info=b"kosanku/ca-key/v1", length=32).hex()


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _spki(key: RSA.RsaKey) -> asn1_keys.PublicKeyInfo:
    return asn1_keys.PublicKeyInfo.load(key.public_key().export_key(format="DER"))


def _sign_tbs(tbs: x509.TbsCertificate, signer: RSA.RsaKey) -> x509.Certificate:
    """Hash the to-be-signed part with SHA-256 and sign it with RSA PKCS#1 v1.5."""
    signature = pkcs1_15.new(signer).sign(SHA256.new(tbs.dump()))
    return x509.Certificate({
        "tbs_certificate": tbs,
        "signature_algorithm": {"algorithm": _SIG_ALG},
        "signature_value": signature,
    })


def _to_pem(cert: x509.Certificate) -> str:
    return pem.armor("CERTIFICATE", cert.dump()).decode("ascii")


def _load_cert(cert_pem: str | bytes) -> x509.Certificate:
    data = cert_pem.encode("ascii") if isinstance(cert_pem, str) else bytes(cert_pem)
    if len(data) > _MAX_PEM:
        raise ValueError("certificate too large")
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    cert = x509.Certificate.load(data)
    cert.native  # parse everything now so bad input fails here, not later
    return cert


def _time(dt: datetime) -> x509.Time:
    return x509.Time({"utc_time": dt})


# ---------------------------------------------------------------- the CA

def _new_ca() -> tuple[RSA.RsaKey, x509.Certificate]:
    key = RSA.generate(KEY_BITS)
    spki = _spki(key)
    name = x509.Name.build(CA_SUBJECT)
    now = _now()
    tbs = x509.TbsCertificate({
        "version": "v3",
        "serial_number": secrets.randbits(127) | 1,
        "signature": {"algorithm": _SIG_ALG},
        "issuer": name,
        "validity": {"not_before": _time(now - timedelta(minutes=5)),
                     "not_after": _time(now + timedelta(days=CA_VALID_DAYS))},
        "subject": name,
        "subject_public_key_info": spki,
        "extensions": [
            {"extn_id": "basic_constraints", "critical": True,
             "extn_value": {"ca": True, "path_len_constraint": 0}},
            {"extn_id": "key_usage", "critical": True,
             "extn_value": {"key_cert_sign", "crl_sign"}},
            {"extn_id": "key_identifier", "critical": False, "extn_value": spki.sha1},
        ],
    })
    return key, _sign_tbs(tbs, key)


def _write_ca(key: RSA.RsaKey, cert: x509.Certificate) -> None:
    """Write both files into a temp folder, then move the folder into place in one step.
    If another process created the CA first, its CA wins and ours is thrown away."""
    folder = _ca_dir()
    folder.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ca-", dir=folder.parent) as temp:
        staged = Path(temp) / "ca"
        staged.mkdir()
        key_path = staged / _CA_KEY_FILE
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.export_key(format="PEM", pkcs=8, passphrase=_ca_passphrase(),
                                   protection="scryptAndAES256-CBC"))
        os.chmod(key_path, 0o600)  # no effect on Windows; documented as a limitation
        (staged / _CA_CERT_FILE).write_text(_to_pem(cert), encoding="ascii")
        try:
            os.replace(staged, folder)
        except OSError:
            if not (folder / _CA_KEY_FILE).is_file():
                raise


def load_or_create_ca() -> tuple[RSA.RsaKey, str]:
    """Return (CA private key, CA certificate PEM), creating the CA on first use."""
    folder = _ca_dir()
    if not (folder / _CA_KEY_FILE).is_file():
        _write_ca(*_new_ca())
    key = RSA.import_key((folder / _CA_KEY_FILE).read_bytes(), passphrase=_ca_passphrase())
    cert_pem = (folder / _CA_CERT_FILE).read_text(encoding="ascii")
    cert = _load_cert(cert_pem)
    if RSA.import_key(cert["tbs_certificate"]["subject_public_key_info"].dump()) != key.public_key():
        raise RuntimeError("CA key and certificate do not match")
    return key, cert_pem


def ca_cert_pem() -> str:
    """The public CA certificate (for /ca.crt and for verifying). Does not decrypt the CA key."""
    path = _ca_dir() / _CA_CERT_FILE
    if not path.is_file():
        return load_or_create_ca()[1]
    return path.read_text(encoding="ascii")


# ---------------------------------------------------------------- tenant certificates

def issue_signing_identity(email: str) -> tuple[bytes, str]:
    """Create a tenant signing key pair and a certificate for it issued by our CA.

    Returns (private_pem, cert_pem). The private key is not stored anywhere: the caller
    sends it to the tenant once and only keeps cert_pem.
    """
    email = (email or "").strip()
    if len(email) > 254 or not _EMAIL.match(email):
        raise ValueError("a valid email address is required")
    ca_key, ca_cert_pem = load_or_create_ca()
    ca_cert = _load_cert(ca_cert_pem)

    key = RSA.generate(KEY_BITS)
    spki = _spki(key)
    now = _now()
    tbs = x509.TbsCertificate({
        "version": "v3",
        "serial_number": secrets.randbits(127) | 1,  # random, positive, at most 16 bytes
        "signature": {"algorithm": _SIG_ALG},
        "issuer": ca_cert.subject,
        "validity": {"not_before": _time(now - timedelta(minutes=5)),
                     "not_after": _time(now + timedelta(days=CERT_VALID_DAYS))},
        "subject": x509.Name.build({"organization_name": "KosanKu tenant",
                                    "common_name": email}),
        "subject_public_key_info": spki,
        "extensions": [
            {"extn_id": "basic_constraints", "critical": True, "extn_value": {"ca": False}},
            {"extn_id": "key_usage", "critical": True,
             "extn_value": {"digital_signature", "non_repudiation"}},
            {"extn_id": "subject_alt_name", "critical": False,
             "extn_value": [x509.GeneralName({"rfc822_name": email})]},
            {"extn_id": "key_identifier", "critical": False, "extn_value": spki.sha1},
            {"extn_id": "authority_key_identifier", "critical": False,
             "extn_value": {"key_identifier": ca_cert.key_identifier}},
        ],
    })
    cert = _sign_tbs(tbs, ca_key)
    return key.export_key(format="PEM", pkcs=8), _to_pem(cert)


@dataclass(frozen=True)
class CertInfo:
    serial: str          # hex, for the signing_certs table
    email: str
    not_before: datetime
    not_after: datetime


def cert_info(cert_pem: str) -> CertInfo:
    """Read the fields other parts need. Raises ValueError for anything that is not a certificate."""
    try:
        cert = _load_cert(cert_pem)
        emails = [n.native for n in (cert.subject_alt_name_value or []) if n.name == "rfc822_name"]
        validity = cert["tbs_certificate"]["validity"]
        return CertInfo(serial=format(cert.serial_number, "x"),
                        email=emails[0] if emails else "",
                        not_before=validity["not_before"].native,
                        not_after=validity["not_after"].native)
    except Exception:
        raise ValueError("not a valid certificate") from None


def cert_matches_key(cert_pem: str, private_pem: bytes | str) -> bool:
    """True if private_pem is the private key for this certificate. Never raises."""
    try:
        if len(private_pem) > _MAX_PEM:
            return False
        key = RSA.import_key(private_pem)
        if not key.has_private():
            return False
        cert = _load_cert(cert_pem)
        cert_key = RSA.import_key(cert["tbs_certificate"]["subject_public_key_info"].dump())
        return key.public_key() == cert_key
    except Exception:
        return False


def is_issued_by_ca(cert_pem: str, at: datetime | None = None) -> bool:
    """True if this is a tenant signing certificate issued by our CA and valid at `at`
    (default: now). The CA certificate itself and certificates from other CAs give False.
    Never raises."""
    try:
        cert = _load_cert(cert_pem)
        ca_cert = _load_cert(ca_cert_pem())
        tbs = cert["tbs_certificate"]
        if cert["signature_algorithm"]["algorithm"].native != _SIG_ALG \
                or tbs["signature"]["algorithm"].native != _SIG_ALG:
            return False
        if cert.issuer != ca_cert.subject:
            return False
        ca_key = RSA.import_key(ca_cert["tbs_certificate"]["subject_public_key_info"].dump())
        pkcs1_15.new(ca_key).verify(SHA256.new(tbs.dump()),
                                    cert["signature_value"].native)
        bc = cert.basic_constraints_value
        if bc is not None and bc["ca"].native:
            return False
        usage = cert.key_usage_value
        if usage is None or "digital_signature" not in usage.native:
            return False
        when = at or datetime.now(timezone.utc)
        validity = tbs["validity"]
        return validity["not_before"].native <= when <= validity["not_after"].native
    except Exception:
        return False
