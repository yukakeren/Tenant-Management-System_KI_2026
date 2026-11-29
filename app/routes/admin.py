"""Admin: accounts, audit log, deletion requests that have no owner, room videos, and
access requests for tenant documents.

The room video is the only document an admin can open directly. Profiles, KTPs and agreements
are only readable through an access grant the tenant approved: the tenant's side encrypts the
grant key K with the admin's RSA public key, and the admin opens the snapshot copy by pasting
that text with their private key. K and the private key live only in this request's memory.
Approving a deletion shreds files and the key without unwrapping it.
"""
import base64
import json
import secrets

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError as DBIntegrityError
from sqlalchemy.orm import Session

from app.auth.deps import require_role
from app.auth.security import csrf_protect, hash_password
from app.crypto import asym
from app.crypto.base import IntegrityError
from app.crypto.keys import create_dek
from app.db import get_db
from app.config import settings
from app.models import (AccessGrant, AuditLog, DeletionRequest, GrantStatus, Kos, PublicKey, Role,
                        Room, SecretItem, User)
from app.services import audit, deletion, grants
from app.services.documents import stream_document
from app.web import flash, redirect, render

try:
    from app.crypto import shares
except ImportError:  # until Naura's shares.py is merged
    from app.crypto import shares_stub as shares

router = APIRouter(prefix="/admin", dependencies=[Depends(csrf_protect)])
admin_only = require_role(Role.admin)


def _users_page(request: Request, db: Session, **extra):
    users = db.scalars(select(User).order_by(User.id)).all()
    empty_rooms = db.execute(select(Room, Kos).join(Kos, Room.kos_id == Kos.id)
                             .where(Room.tenant_id.is_(None)).order_by(Kos.name, Room.number)).all()
    has_owner = any(u.role == Role.owner for u in users)
    items: dict[int, dict[str, SecretItem]] = {}  # metadata only: kind, size, dates
    for it in db.scalars(select(SecretItem)):
        items.setdefault(it.subject_id, {})[it.kind.value] = it
    return render(request, "admin/users.html", users=users, empty_rooms=empty_rooms,
                  has_owner=has_owner, items=items, **extra)


def _refuse(request: Request, msg: str):
    flash(request, "err", msg)
    return redirect("/admin/users")


def _target(db: Session, me: User, user_id: int) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found.")
    if target.id == me.id:
        raise HTTPException(400, "You can't do this to your own account.")
    return target


@router.get("/users")
def list_users(request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    return _users_page(request, db)


@router.post("/users")
def create_user(request: Request, email: str = Form(...), role: str = Form(...),
                room_id: int | None = Form(None), me: User = Depends(admin_only),
                db: Session = Depends(get_db)):
    """Tenants get their account after paying for a room, so a tenant is always created in one."""
    email = email.strip().lower()
    if role not in (Role.owner.value, Role.tenant.value):
        return _refuse(request, "Role must be owner or tenant.")
    if "@" not in email or len(email) > 255:
        return _refuse(request, "Enter a valid email address.")
    if db.scalar(select(User.id).where(User.email == email)):
        return _refuse(request, "An account with that email already exists.")
    room = None
    if role == Role.owner.value:
        if db.scalar(select(User.id).where(User.role == Role.owner)):
            return _refuse(request, "There is already an owner. KosanKu has exactly one owner.")
    else:
        room = db.get(Room, room_id) if room_id else None
        if room is None or room.tenant_id is not None:
            return _refuse(request, "Pick an empty room for the new tenant.")
    temp = secrets.token_urlsafe(9)
    user = User(email=email, password_hash=hash_password(temp), role=Role(role),
                must_change_password=True)
    db.add(user)
    db.flush()
    if room is not None:
        create_dek(user)
        room.tenant_id = user.id
    try:
        db.commit()
    except DBIntegrityError:  # the room was filled at the same moment
        db.rollback()
        return _refuse(request, "That room was just taken. Pick another one.")
    audit.log(db, me, "create_user", "user", user.id, detail=role)
    # Shown once in this response, never stored or logged
    return _users_page(request, db, temp_password=(email, temp))


@router.get("/users/{user_id}/video")
def room_video(user_id: int, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    """The one document an admin may see: the room video. keys.unwrap_dek allows the admin
    only for kind="video", so every other document stays out of reach."""
    tenant = db.get(User, user_id)
    if tenant is None or tenant.role != Role.tenant:
        raise HTTPException(404, "Tenant not found.")
    return stream_document(db, tenant, "video", settings.read_cipher, me, inline=True)


@router.post("/users/{user_id}/reset-password")
def reset_password(request: Request, user_id: int, me: User = Depends(admin_only),
                   db: Session = Depends(get_db)):
    target = _target(db, me, user_id)
    temp = secrets.token_urlsafe(9)
    # The DEK is wrapped with MASTER_KEY, not the password, so documents survive this
    target.password_hash = hash_password(temp)
    target.must_change_password = True
    db.commit()
    audit.log(db, me, "reset_password", "user", target.id)
    return _users_page(request, db, temp_password=(target.email, temp))


@router.post("/users/{user_id}/toggle")
def toggle_user(request: Request, user_id: int, me: User = Depends(admin_only),
                db: Session = Depends(get_db)):
    target = _target(db, me, user_id)
    target.is_active = not target.is_active
    db.commit()
    audit.log(db, me, "activate_user" if target.is_active else "deactivate_user", "user", target.id)
    flash(request, "ok", f"{target.email} is now {'active' if target.is_active else 'inactive'}.")
    return redirect("/admin/users")


DELETIONS = "/admin/deletion-requests"


def _ownerless_pending(db: Session, request_id: int) -> tuple[DeletionRequest, User]:
    req = db.scalar(select(DeletionRequest).where(DeletionRequest.id == request_id,
                                                  DeletionRequest.owner_id.is_(None)))
    if req is None:
        raise HTTPException(404, "Deletion request not found.")
    return req, deletion.tenant_of_pending(db, req)


@router.get("/deletion-requests")
def list_deletion_requests(request: Request, me: User = Depends(admin_only),
                           db: Session = Depends(get_db)):
    rows = db.execute(
        select(DeletionRequest, User).join(User, User.id == DeletionRequest.tenant_id)
        .where(DeletionRequest.owner_id.is_(None)).order_by(DeletionRequest.id.desc())
    ).all()
    return render(request, "deletion_requests.html", rows=rows, base=DELETIONS)


@router.get("/deletion-requests/{request_id}/approve")
def confirm_approve(request: Request, request_id: int, me: User = Depends(admin_only),
                    db: Session = Depends(get_db)):
    req, tenant = _ownerless_pending(db, request_id)
    return render(request, "confirm_deletion.html", req=req, tenant=tenant, base=DELETIONS,
                  confirm_word=deletion.confirm_word(tenant))


@router.post("/deletion-requests/{request_id}/approve")
def approve_deletion(request: Request, request_id: int, confirm: str = Form(""),
                     me: User = Depends(admin_only), db: Session = Depends(get_db)):
    req, tenant = _ownerless_pending(db, request_id)
    if confirm.strip() != deletion.confirm_word(tenant):
        flash(request, "err", "The confirmation didn't match. Nothing was deleted.")
        return redirect(f"{DELETIONS}/{req.id}/approve")
    deletion.approve(db, req, tenant, me)
    flash(request, "ok", f"All of {tenant.email}'s documents and their key were deleted.")
    return redirect(DELETIONS)


@router.post("/deletion-requests/{request_id}/reject")
def reject_deletion(request: Request, request_id: int, reason: str = Form(""),
                    me: User = Depends(admin_only), db: Session = Depends(get_db)):
    req, tenant = _ownerless_pending(db, request_id)
    if not reason.strip():
        flash(request, "err", "Give a reason so the tenant knows why.")
        return redirect(DELETIONS)
    deletion.reject(db, req, tenant, me, reason.strip())
    flash(request, "ok", "Request rejected.")
    return redirect(DELETIONS)


@router.get("/audit")
def audit_log(request: Request, failed: bool = False, me: User = Depends(admin_only),
              db: Session = Depends(get_db)):
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(200)
    if failed:
        query = query.where(AuditLog.ok.is_(False))
    emails = dict(db.execute(select(User.id, User.email)).all())
    return render(request, "admin/audit.html", entries=db.scalars(query).all(),
                  emails=emails, failed=failed)


# --- Access requests (Assignment 2: key management) ---

ACCESS = "/admin/access"
NO_STORE = {"Cache-Control": "no-store"}
MAX_PEM = 16 * 1024  # an RSA-2048 PEM is about 1.7 KB
MAX_TOKEN = 4096     # base64 of a 256-byte RSA block is 344 chars


def _public_key(db: Session, me: User) -> PublicKey | None:
    return db.scalar(select(PublicKey).where(PublicKey.user_id == me.id))


@router.get("/keypair")
def keypair_page(request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    return render(request, "admin/keypair.html", public_key=_public_key(db, me))


@router.post("/keypair")
def create_keypair(request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    """Store only the public key; the private key is sent once as a download and then forgotten."""
    private_pem, public_pem = asym.generate_keypair()
    pk = _public_key(db, me)
    if pk is None:
        db.add(PublicKey(user_id=me.id, pem=public_pem))
    else:
        pk.pem = public_pem
    db.commit()
    audit.log(db, me, "create_keypair", "user", me.id, detail="replaced" if pk else "")
    return Response(private_pem, media_type="application/x-pem-file", headers={
        **NO_STORE, "Content-Disposition": 'attachment; filename="kosanku-admin-private-key.pem"'})


@router.get("/access")
def access_list(request: Request, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    tenants = db.scalars(select(User).where(User.role == Role.tenant, User.is_active.is_(True))
                         .order_by(User.email)).all()
    return render(request, "admin/access.html", grants=grants.list_grants_for_admin(db, me),
                  tenants=tenants, kinds=sorted(grants.ALLOWED_KINDS),
                  has_key=_public_key(db, me) is not None)


@router.post("/access")
def access_create(request: Request, tenant_id: int = Form(...), kinds: list[str] = Form([]),
                  reason: str = Form(""), me: User = Depends(admin_only),
                  db: Session = Depends(get_db)):
    if _public_key(db, me) is None:
        flash(request, "err", "Create your key pair first, so the tenant can encrypt the key for you.")
        return redirect("/admin/keypair")
    tenant = db.get(User, tenant_id)
    if tenant is None or not tenant.is_active:
        flash(request, "err", "Pick a tenant from the list.")
        return redirect(ACCESS)
    try:
        grants.create_request(db, me, tenant, kinds, reason[:1000])  # logs request_access
    except (ValueError, PermissionError) as e:
        flash(request, "err", str(e))
        return redirect(ACCESS)
    flash(request, "ok", f"Request sent to {tenant.email}. Wait for them to approve and send you the key.")
    return redirect(ACCESS)


@router.get("/access/{grant_id}")
def access_detail(request: Request, grant_id: int, me: User = Depends(admin_only),
                  db: Session = Depends(get_db)):
    return render(request, "admin/access_detail.html",
                  grant=grants.get_admin_grant_or_404(db, grant_id, me))


def _image_mime(data: bytes) -> str:
    if data.startswith(b"%PDF"):
        return "application/pdf"
    return "image/png" if data.startswith(b"\x89PNG") else "image/jpeg"


def _profile_rows(data: bytes) -> list[tuple[str, str]]:
    rows = []
    for k, v in json.loads(data).items():
        if isinstance(v, dict):
            rows += [(f"{k} / {sk}", str(sv)) for sk, sv in v.items()]
        else:
            rows.append((k, str(v)))
    return [(k.replace("_", " ").capitalize(), v) for k, v in rows]


@router.post("/access/{grant_id}/open")
async def access_open(request: Request, grant_id: int, token: str = Form(""),
                      private_key: UploadFile = File(...), me: User = Depends(admin_only),
                      db: Session = Depends(get_db)):
    """Decrypt K in memory, verify each copy with it, and show the documents in this response.
    K is never stored, so the admin must fill in the form again for every view."""
    grant = grants.get_admin_grant_or_404(db, grant_id, me)  # also expires stale grants

    def fail(status: int, msg: str, why: str):
        audit.log(db, me, "open_shared", "access_grant", grant.id, ok=False, detail=why)
        return render(request, "admin/access_detail.html", status_code=status, grant=grant, error=msg)

    if grant.status != GrantStatus.approved:
        return fail(403, "This grant is not active, so its documents can't be opened.",
                    grant.status.value)
    pem = await private_key.read(MAX_PEM + 1)
    if len(pem) > MAX_PEM or len(token) > MAX_TOKEN:
        return fail(400, "The key text or private key file is too large.", "oversized input")
    docs, missing = {}, []
    try:
        key = asym.decrypt_key(pem, token)
        for kind in grant.kinds.split(","):
            try:
                data = shares.open_share(grant.tenant_id, grant.id, kind, key)
            except FileNotFoundError:
                missing.append(kind)
                continue
            docs[kind] = (_profile_rows(data) if kind == "profile"
                          else (_image_mime(data), base64.b64encode(data).decode()))
        del key
    except IntegrityError:
        # Same message for wrong key, wrong text, or a tampered copy: never say which
        return fail(409, "The key could not be opened or the shared copy failed its integrity "
                         "check. Check the key text and private key file.", "integrity check failed")
    audit.log(db, me, "open_shared", "access_grant", grant.id, detail=",".join(docs))
    resp = render(request, "admin/access_detail.html", grant=grant, docs=docs, missing=missing)
    resp.headers.update(NO_STORE)
    # data: URIs because K is gone after this response; allowed for this page only
    resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; object-src data:"
    return resp
