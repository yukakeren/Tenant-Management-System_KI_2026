"""Signing key management, CA certificate download, and PDF verification routes (Ajil)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.auth.deps import current_user, require_role
from app.auth.security import csrf_protect
from app.crypto import certs
from app.db import get_db
from app.models import Role, User
from app.services import audit, grants as grant_service, signatures
from app.services.upload import MAX_SIZE_AGREEMENT
from app.web import render

router = APIRouter(dependencies=[Depends(csrf_protect)])
tenant_only = require_role(Role.tenant)

NO_STORE = {"Cache-Control": "no-store"}
MAX_VERIFY_BYTES = MAX_SIZE_AGREEMENT  # 10 MB


def _set_tenant_badge(request: Request, db: Session, user: User) -> None:
    if user.role == Role.tenant:
        request.state.pending_grants = grant_service.count_pending_for_tenant(db, user)


@router.get("/account/signing-key")
def signing_key_page(
    request: Request,
    user: User = Depends(tenant_only),
    db: Session = Depends(get_db),
):
    _set_tenant_badge(request, db, user)
    return render(
        request,
        "tenant/signing_key.html",
        cert=signatures.active_cert(db, user),
        history_count=signatures.cert_count(db, user),
    )


@router.post("/account/signing-key")
def create_signing_key(
    user: User = Depends(tenant_only),
    db: Session = Depends(get_db),
):
    """Create a tenant RSA-2048 signing key pair + X.509 cert; send private key once."""
    private_pem, replaced = signatures.create_signing_key(db, user)
    audit.log(
        db,
        user,
        "create_signing_key",
        "user",
        user.id,
        detail="replaced" if replaced else "",
    )
    return Response(
        private_pem,
        media_type="application/x-pem-file",
        headers={
            **NO_STORE,
            "Content-Disposition": 'attachment; filename="kosanku-signing-key.pem"',
        },
    )


@router.get("/ca.crt")
def download_ca_cert(_: User = Depends(current_user)):
    """Download the KosanKu Demo CA public certificate for Adobe/Okular trust setup."""
    return Response(
        certs.ca_cert_pem(),
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="kosanku-ca.crt"'},
    )


@router.get("/verify")
def verify_page(
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    _set_tenant_badge(request, db, user)
    return render(request, "verify.html")


@router.post("/verify")
async def verify_document(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """Verify an uploaded PDF in memory (max 10 MB); never written to disk or DB."""
    _set_tenant_badge(request, db, user)
    try:
        data = await file.read(MAX_VERIFY_BYTES + 1)
    finally:
        await file.close()

    if len(data) == 0:
        return render(
            request,
            "verify.html",
            status_code=400,
            error="Berkas yang diunggah kosong.",
        )
    if len(data) > MAX_VERIFY_BYTES:
        return render(
            request,
            "verify.html",
            status_code=413,
            error="Ukuran berkas melebihi batas maksimum (10 MB).",
        )

    status, check, signer_email = signatures.verify_uploaded_pdf(db, data)
    audit.log(
        db,
        user,
        "verify_document",
        "pdf",
        None,
        ok=(status == "valid"),
        detail=status,
    )
    return render(
        request,
        "verify.html",
        result={
            "status": status,
            "label": signatures.STATUS_LABELS[status],
            "signer_email": signer_email,
            "signed_at": check.signed_at,
        },
    )
