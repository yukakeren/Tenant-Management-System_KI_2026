"""Document signing and verification service (Ajil, Assignment 3).

Coordinates:
- Tenant signing certificate lifecycle (`signing_certs` table + `crypto/certs.py`)
- Signing tenant PDFs through the tenant's own decrypted vault session (`vault.py` + `pdfsign.py`)
- Verifying PDFs on demand when pages are opened or on `/verify` (`pdfverify.py` + `certs.py`)
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.crypto import certs, pdfsign, pdfverify, vault
from app.crypto.base import IntegrityError
from app.crypto.pdfverify import SigCheck
from app.models import ItemKind, SecretItem, SigningCert, User

SIGNABLE_KINDS = ("agreement", "ktp")

STATUS_LABELS = {
    "valid": "Valid",
    "invalid": "Tidak valid",
    "unknown_signer": "Penanda tangan tidak dikenal",
    "unsigned": "Belum ditandatangani",
}


def active_cert(db: Session, user: User) -> SigningCert | None:
    """Return the tenant's current active signing certificate, if any."""
    return db.scalar(
        select(SigningCert)
        .where(SigningCert.user_id == user.id, SigningCert.replaced_at.is_(None))
        .order_by(SigningCert.id.desc())
    )


def cert_count(db: Session, user: User) -> int:
    """Total signing certificates ever issued for this user (active + replaced)."""
    return (
        db.scalar(select(func.count(SigningCert.id)).where(SigningCert.user_id == user.id))
        or 0
    )


def create_signing_key(db: Session, user: User) -> tuple[bytes, bool]:
    """Create a new RSA-2048 signing identity for `user` and store only its certificate.

    Older active certificates are marked with `replaced_at` (never deleted) so previously
    signed PDFs remain verifiable. Returns `(private_pem, replaced_existing)`.
    """
    private_pem, cert_pem = certs.issue_signing_identity(user.email)
    info = certs.cert_info(cert_pem)
    now = datetime.now(timezone.utc)

    existing = list(
        db.scalars(
            select(SigningCert).where(
                SigningCert.user_id == user.id,
                SigningCert.replaced_at.is_(None),
            )
        )
    )
    for old in existing:
        old.replaced_at = now

    db.add(SigningCert(user_id=user.id, cert_pem=cert_pem, serial=info.serial))
    db.commit()
    return private_pem, bool(existing)


def status_for(db: Session, subject: User | None, check: SigCheck) -> str:
    """Return one of: 'valid' | 'invalid' | 'unknown_signer' | 'unsigned'.

    When `subject` is given, the certificate must belong to that tenant's history in
    `signing_certs`. When `subject` is None (used by `/verify`), any certificate issued by
    KosanKu Demo CA and registered in `signing_certs` is accepted as known.
    """
    if not check.signed:
        return "unsigned"
    if not check.intact or not check.covers_whole_file or not check.cert_pem:
        return "invalid"
    if not certs.is_issued_by_ca(check.cert_pem, at=check.signed_at):
        return "unknown_signer"

    stmt = select(SigningCert.id).where(SigningCert.cert_pem == check.cert_pem)
    if subject is not None:
        stmt = stmt.where(SigningCert.user_id == subject.id)
    if db.scalar(stmt) is None:
        return "unknown_signer"
    return "valid"


def sign_item(db: Session, tenant: User, kind: str, private_pem: bytes) -> None:
    """Sign a tenant's encrypted PDF (`agreement` or PDF `ktp`) and replace the stored copy.

    Runs through the tenant's own vault session (`vault.load_bytes` and `vault.store_bytes`),
    checks `cert_matches_key` before signing, and never stores `private_pem`.
    """
    if kind not in SIGNABLE_KINDS:
        raise ValueError("Jenis dokumen ini tidak dapat ditandatangani.")

    cert = active_cert(db, tenant)
    if cert is None:
        raise ValueError("Anda belum memiliki signing key.")
    if not certs.cert_matches_key(cert.cert_pem, private_pem):
        raise ValueError("Private key tidak cocok dengan sertifikat Anda.")

    pdf_bytes = vault.load_bytes(tenant, kind, tenant)
    if pdf_bytes is None:
        raise ValueError("Dokumen belum diunggah.")
    if not pdf_bytes.lstrip().startswith(b"%PDF-"):
        raise ValueError("Hanya dokumen PDF yang dapat ditandatangani.")

    signed_pdf = pdfsign.sign_pdf(
        pdf_bytes,
        private_pem,
        cert.cert_pem,
        reason=f"KosanKu {kind}",
    )
    vault.store_bytes(tenant, kind, signed_pdf, tenant, mime="application/pdf")


def inspect_item(db: Session, subject: User, kind: str, actor: User) -> dict | None:
    """Verify a stored PDF document on the fly when a page opens.

    Returns None if the document is missing or is not a PDF.
    """
    if kind not in SIGNABLE_KINDS:
        return None
    item = db.scalar(
        select(SecretItem).where(
            SecretItem.subject_id == subject.id,
            SecretItem.kind == ItemKind(kind),
        )
    )
    if item is None or item.mime != "application/pdf":
        return None

    try:
        pdf_bytes = vault.load_bytes(subject, kind, actor)
    except IntegrityError:
        return {
            "status": "invalid",
            "label": STATUS_LABELS["invalid"],
            "signed_at": None,
        }
    except (FileNotFoundError, PermissionError):
        return None

    if pdf_bytes is None:
        return None

    check = pdfverify.verify_pdf(pdf_bytes)
    status = status_for(db, subject, check)
    return {
        "status": status,
        "label": STATUS_LABELS[status],
        "signed_at": check.signed_at,
    }


def verify_uploaded_pdf(db: Session, pdf_bytes: bytes) -> tuple[str, SigCheck, str | None]:
    """Verify an arbitrary PDF uploaded to `/verify`. Returns `(status, check, signer_email)`."""
    check = pdfverify.verify_pdf(pdf_bytes)
    status = status_for(db, None, check)
    signer_email: str | None = None
    if status == "valid" and check.cert_pem:
        try:
            signer_email = certs.cert_info(check.cert_pem).email
        except ValueError:
            signer_email = None
    return status, check, signer_email
