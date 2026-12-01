"""
Tenant routes: profile, document uploads, my documents, and deletion requests.
Every route works on the logged-in tenant only, so there are no ids in the URLs.
"""

import json
import re
from datetime import date

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.auth.deps import require_role
from app.auth.security import csrf_protect
from app.config import CIPHERS, settings
from app.crypto import vault
from app.crypto.base import IntegrityError
from app.db import get_db
from app.models import (
    DeletionRequest, DeletionStatus, ItemKind, Role,
    SecretItem, User, AccessGrant, GrantStatus, PublicKey,
)
from app.services import audit, grants as grant_service, signatures
from app.services.documents import DOC_KINDS, stream_document
from app.services.upload import DOCUMENT_SPECS, validate_upload_stream
from app.web import flash, redirect, render

from app.crypto import asym, shares

get_current_tenant = require_role(Role.tenant)
MAX_SIGN_PEM = 16 * 1024

def _inject_pending_count(
    request: Request,
    user: User = Depends(get_current_tenant),
    db: Session = Depends(get_db),
):
    """Set request.state.pending_grants so base.html can show the badge."""
    request.state.pending_grants = grant_service.count_pending_for_tenant(db, user)


# --- 3) Router with both csrf_protect and _inject_pending_count ---
router = APIRouter(
    prefix="/tenant",
    dependencies=[Depends(csrf_protect), Depends(_inject_pending_count)],
)

PROFILE_FIELDS = ("full_name", "nik", "birth_date", "gender", "phone", "origin_address", "occupation")
EMERGENCY_FIELDS = ("name", "relation", "phone")
GENDERS = ("male", "female")
_PHONE = re.compile(r"\+?\d{8,15}")


@router.get("/access-requests")
def access_requests(request: Request, user: User = Depends(get_current_tenant),
                    db: Session = Depends(get_db)):
    """Halaman 'Privasi data' gabungan: riwayat permintaan akses + hapus data."""
    grant_list = grant_service.list_grants_for_tenant(db, user)
    latest_deletion = _latest_request(db, user)
    return render(request, "tenant/privacy.html",
                  grants=grant_list,
                  req=latest_deletion,
                  room=user.room)

@router.post("/access-requests/{grant_id}/approve")
def approve_grant(request: Request, grant_id: int,
                  user: User = Depends(get_current_tenant),
                  db: Session = Depends(get_db)):
    """Tenant menyetujui permintaan akses admin."""
    grant = grant_service.get_tenant_grant_or_404(db, grant_id, user)
    if grant.status != GrantStatus.pending:
        flash(request, "err", "Permintaan ini sudah diproses.")
        return redirect("/tenant/access-requests")

    # Cek public key admin dulu, supaya tidak ada salinan yatim bila gagal
    admin_pk = db.scalar(
        select(PublicKey).where(PublicKey.user_id == grant.requester_id)
    )
    if admin_pk is None:
        flash(request, "err", "Admin belum membuat key pair. Tidak bisa menyetujui.")
        return redirect("/tenant/access-requests")

    # Buat share: K (grant key) + wrapped_key, simpan wrapped_key ke grant.
    # K dienkripsi dengan public key admin di halaman /key.
    _, grant.wrapped_key = shares.create_share(db, user, grant.id, grant.kinds.split(","))

    # Transisi status ke approved
    grant_service.transition(db, grant, GrantStatus.approved, actor=user)

    flash(request, "ok", "Permintaan disetujui. Salin kunci terenkripsi dan kirim ke admin.")
    return redirect(f"/tenant/access-requests/{grant_id}/key")

@router.post("/access-requests/{grant_id}/reject")
def reject_grant(request: Request, grant_id: int,
                 reason: str = Form(""),
                 user: User = Depends(get_current_tenant),
                 db: Session = Depends(get_db)):
    """Tenant menolak permintaan akses admin."""
    grant = grant_service.get_tenant_grant_or_404(db, grant_id, user)
    if grant.status != GrantStatus.pending:
        flash(request, "err", "Permintaan ini sudah diproses.")
        return redirect("/tenant/access-requests")

    grant_service.transition(db, grant, GrantStatus.rejected, actor=user,
                             reason=reason.strip()[:1000])
    flash(request, "ok", "Permintaan ditolak.")
    return redirect("/tenant/access-requests")

@router.post("/access-requests/{grant_id}/revoke")
def revoke_grant(request: Request, grant_id: int,
                 user: User = Depends(get_current_tenant),
                 db: Session = Depends(get_db)):
    """Tenant mencabut akses yang sudah disetujui."""
    grant = grant_service.get_tenant_grant_or_404(db, grant_id, user)
    if grant.status != GrantStatus.approved:
        flash(request, "err", "Hanya akses yang aktif yang bisa dicabut.")
        return redirect("/tenant/access-requests")

    grant_service.transition(db, grant, GrantStatus.revoked, actor=user)
    flash(request, "ok", "Akses dicabut. Salinan dokumen dan kunci telah dihapus.")
    return redirect("/tenant/access-requests")

@router.get("/access-requests/{grant_id}/key")
def show_encrypted_key(request: Request, grant_id: int,
                       user: User = Depends(get_current_tenant),
                       db: Session = Depends(get_db)):
    """Tampilkan kunci terenkripsi RSA agar tenant bisa salin dan kirim ke admin."""
    grant = grant_service.get_tenant_grant_or_404(db, grant_id, user)
    if grant.status != GrantStatus.approved or grant.wrapped_key is None:
        flash(request, "err", "Kunci tidak tersedia.")
        return redirect("/tenant/access-requests")

    # Re-encrypt K with admin's public key untuk ditampilkan
    admin_pk = db.scalar(
        select(PublicKey).where(PublicKey.user_id == grant.requester_id)
    )
    if admin_pk is None:
        flash(request, "err", "Public key admin tidak ditemukan.")
        return redirect("/tenant/access-requests")

    K = shares.reveal_key(grant.id, grant.wrapped_key)
    encrypted_key_text = asym.encrypt_key(admin_pk.pem, K)

    return render(request, "tenant/show_key.html",
                  grant=grant,
                  encrypted_key=encrypted_key_text)


def _items(db: Session, user: User) -> dict[str, SecretItem]:
    items = db.scalars(select(SecretItem).where(SecretItem.subject_id == user.id)).all()
    return {it.kind.value: it for it in items}


@router.get("")
def home(request: Request, user: User = Depends(get_current_tenant), db: Session = Depends(get_db)):
    pending_count = grant_service.count_pending_for_tenant(db, user)
    return render(request, "tenant/home.html", room=user.room, items=_items(db, user),
                  kinds=("profile",) + DOC_KINDS, pending_count=pending_count)



def _validate_profile(form: dict[str, str]) -> list[str]:
    errors = [f"{name.replace('_', ' ').capitalize()} is required."
              for name, value in form.items() if not value]
    if any(len(v) > 200 for v in form.values()):
        errors.append("Each field can be at most 200 characters.")
    if form["nik"] and not re.fullmatch(r"\d{16}", form["nik"]):
        errors.append("NIK must be exactly 16 digits.")
    for key in ("phone", "ec_phone"):
        if form[key] and not _PHONE.fullmatch(form[key]):
            errors.append("Phone numbers may only contain digits and a leading +, 8 to 15 digits.")
    if form["gender"] and form["gender"] not in GENDERS:
        errors.append("Pick a gender from the list.")
    if form["birth_date"]:
        try:
            if date.fromisoformat(form["birth_date"]) >= date.today():
                errors.append("Birth date must be in the past.")
        except ValueError:
            errors.append("Birth date is not a valid date.")
    return errors


@router.get("/profile")
def view_profile(request: Request, user: User = Depends(get_current_tenant)):
    try:
        data = vault.load_bytes(user, ItemKind.profile, user)
    except IntegrityError:
        flash(request, "err", "Your saved profile failed its integrity check. Please fill it in again.")
        data = None
    profile = json.loads(data) if data is not None else {}
    form = {k: profile.get(k, "") for k in PROFILE_FIELDS}
    form.update({f"ec_{k}": profile.get("emergency_contact", {}).get(k, "") for k in EMERGENCY_FIELDS})
    return render(request, "tenant/profile.html", form=form, genders=GENDERS)


@router.post("/profile")
async def update_profile(request: Request, user: User = Depends(get_current_tenant),
                         db: Session = Depends(get_db)):
    data = await request.form()
    keys = PROFILE_FIELDS + tuple(f"ec_{k}" for k in EMERGENCY_FIELDS)
    form = {k: str(data.get(k, "")).strip() for k in keys}
    errors = _validate_profile(form)
    if errors:
        return render(request, "tenant/profile.html", status_code=400, form=form,
                      genders=GENDERS, errors=errors)
    profile = {k: form[k] for k in PROFILE_FIELDS}
    profile["emergency_contact"] = {k: form[f"ec_{k}"] for k in EMERGENCY_FIELDS}
    await run_in_threadpool(vault.store_bytes, user, ItemKind.profile,
                            json.dumps(profile).encode("utf-8"), user)
    audit.log(db, user, "update_profile", "user", user.id)
    flash(request, "ok", "Profile saved and encrypted.")
    return redirect("/tenant")


def _documents_page(request: Request, db: Session, user: User, status_code: int = 200, error=None):
    sig_statuses = {
        k: signatures.inspect_item(db, user, k, user)
        for k in signatures.SIGNABLE_KINDS
    }
    return render(
        request,
        "tenant/documents.html",
        status_code=status_code,
        items=_items(db, user),
        kinds=DOC_KINDS,
        specs=DOCUMENT_SPECS,
        ciphers=CIPHERS,
        sig_statuses=sig_statuses,
        has_signing_cert=signatures.active_cert(db, user) is not None,
        error=error,
    )


@router.get("/documents")
def list_documents(request: Request, user: User = Depends(get_current_tenant),
                   db: Session = Depends(get_db)):
    return _documents_page(request, db, user)


@router.post("/documents/{kind}/sign")
async def sign_document(
    request: Request,
    kind: str,
    private_key: UploadFile = File(...),
    user: User = Depends(get_current_tenant),
    db: Session = Depends(get_db),
):
    if kind not in signatures.SIGNABLE_KINDS:
        raise HTTPException(404, "Unknown document type.")
    try:
        pem = await private_key.read(MAX_SIGN_PEM + 1)
    finally:
        await private_key.close()

    if not pem or len(pem) > MAX_SIGN_PEM:
        audit.log(db, user, "sign_document", "user", user.id, ok=False, detail=f"{kind}: invalid key")
        flash(request, "err", "File private key (.pem) tidak valid.")
        return redirect("/tenant/documents")

    try:
        await run_in_threadpool(signatures.sign_item, db, user, kind, pem)
    except (ValueError, IntegrityError):
        audit.log(db, user, "sign_document", "user", user.id, ok=False, detail=f"{kind}: rejected")
        flash(
            request,
            "err",
            "Dokumen tidak dapat ditandatangani. Pastikan file adalah PDF yang belum ditandatangani dan private key cocok dengan sertifikat aktif Anda.",
        )
        return redirect("/tenant/documents")

    audit.log(db, user, "sign_document", "user", user.id, detail=kind)
    flash(request, "ok", "Dokumen berhasil ditandatangani dan disimpan ulang terenkripsi.")
    return redirect("/tenant/documents")


@router.post("/documents/{kind}")
async def upload_document(request: Request, kind: str, file: UploadFile = File(...),
                          user: User = Depends(get_current_tenant), db: Session = Depends(get_db)):
    if kind not in DOC_KINDS:
        raise HTTPException(404, "Unknown document type.")
    try:
        _, size = await run_in_threadpool(validate_upload_stream, file, kind)
        await run_in_threadpool(vault.store_item, user, kind, file.file, file.content_type, user)
    except HTTPException as e:
        return _documents_page(request, db, user, status_code=e.status_code, error=e.detail)
    finally:
        await file.close()  # deletes FastAPI's plaintext temp file right away
    audit.log(db, user, "upload", "user", user.id, detail=f"{kind} ({size} bytes)")
    flash(request, "ok", "Uploaded and encrypted with AES, DES and RC4.")
    return redirect("/tenant/documents")


@router.get("/documents/{kind}")
def download_document(kind: str, cipher: str = settings.read_cipher,
                      user: User = Depends(get_current_tenant), db: Session = Depends(get_db)):
    return stream_document(db, user, kind, cipher, user)


def _latest_request(db: Session, user: User) -> DeletionRequest | None:
    return db.scalar(select(DeletionRequest).where(DeletionRequest.tenant_id == user.id)
                     .order_by(DeletionRequest.id.desc()))


@router.get("/deletion-request")
def deletion_status(request: Request, user: User = Depends(get_current_tenant),
                    db: Session = Depends(get_db)):
    return render(request, "tenant/deletion.html", req=_latest_request(db, user), room=user.room)


@router.post("/deletion-request")
def request_deletion(request: Request, reason: str = Form(""),
                     user: User = Depends(get_current_tenant), db: Session = Depends(get_db)):
    latest = _latest_request(db, user)
    if latest is not None and latest.status == DeletionStatus.pending:
        flash(request, "err", "You already have a pending request.")
        return redirect("/tenant/deletion-request")
    room = user.room
    req = DeletionRequest(tenant_id=user.id, owner_id=room.kos.owner_id if room else None,
                          reason=reason.strip()[:1000])
    db.add(req)
    db.commit()
    audit.log(db, user, "request_deletion", "user", user.id)
    # No room means no owner, so the admin reviews it instead
    who = "your kos owner" if req.owner_id is not None else "the admin"
    flash(request, "ok", f"Request sent. It will be deleted once {who} approves it.")
    return redirect("/tenant/deletion-request")

