"""Admin side of access grants (Ata): key pair, request, open with the tenant's key text."""
import html
import json
import re

import pytest
from sqlalchemy import select

from app.crypto import asym, vault
from app.models import AccessGrant, AuditLog, GrantStatus, PublicKey, Role, User
from app.services import grants

PNG = b"\x89PNG\r\n\x1a\n" + b"fake-ktp-pixels"
_KEY_TEXT = re.compile(r'<textarea[^>]*id="enc-key"[^>]*>([^<]+)</textarea>')


@pytest.fixture
def admin(make_client, world):
    c = make_client()
    c.login("admin@test.test")
    return c


@pytest.fixture
def tenant(make_client, world, db_factory):
    with db_factory() as db:
        t = db.get(User, world.tenant_a)
        vault.store_bytes(t, "profile", json.dumps({"full_name": "Siti Contoh"}).encode(), t)
        vault.store_bytes(t, "ktp", PNG, t, mime="image/png")
    c = make_client()
    c.login("tenant_a@test.test")
    return c


def _keypair(admin) -> bytes:
    r = admin.submit("/admin/keypair")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert "attachment" in r.headers["content-disposition"]
    return r.content


def _approved_grant(admin, tenant, world, db_factory) -> tuple[int, bytes, str]:
    """Returns (grant_id, private_pem, key text the tenant would send over WA)."""
    private_pem = _keypair(admin)
    r = admin.submit("/admin/access", {"tenant_id": world.tenant_a, "kinds": ["ktp", "profile", "agreement"],
                                       "reason": "Verifikasi kontrak"})
    assert r.status_code == 303
    with db_factory() as db:
        grant_id = db.scalar(select(AccessGrant.id))
    assert tenant.submit(f"/tenant/access-requests/{grant_id}/approve").status_code == 303
    page = tenant.get(f"/tenant/access-requests/{grant_id}/key").text
    return grant_id, private_pem, html.unescape(_KEY_TEXT.search(page).group(1)).strip()


def _open(admin, grant_id, pem, token):
    return admin.submit(f"/admin/access/{grant_id}/open", {"token": token},
                        files={"private_key": ("k.pem", pem, "application/x-pem-file")})


def test_keypair_stores_only_public_key(admin, world, db_factory):
    private_pem = _keypair(admin)
    with db_factory() as db:
        stored = db.scalar(select(PublicKey.pem).where(PublicKey.user_id == world.admin))
        logged = db.scalar(select(AuditLog).where(AuditLog.action == "create_keypair"))
    assert stored.startswith("-----BEGIN PUBLIC KEY-----")
    assert "PRIVATE" not in stored and private_pem.decode() not in (logged.detail or "")
    assert asym.decrypt_key(private_pem, asym.encrypt_key(stored, b"k" * 32)) == b"k" * 32


def test_request_needs_keypair(admin, world, db_factory):
    r = admin.submit("/admin/access", {"tenant_id": world.tenant_a, "kinds": ["ktp"], "reason": "x"})
    assert r.headers["location"] == "/admin/keypair"
    with db_factory() as db:
        assert db.scalar(select(AccessGrant)) is None


def test_full_flow_opens_documents(admin, tenant, world, db_factory):
    grant_id, pem, token = _approved_grant(admin, tenant, world, db_factory)
    assert "You have a key pair" in admin.get("/admin/keypair").text
    listing = admin.get("/admin/access").text
    assert "tenant_a@test.test" in listing and "Approved" in listing
    assert "Open documents" in admin.get(f"/admin/access/{grant_id}").text
    r = _open(admin, grant_id, pem, token)
    assert r.status_code == 200
    assert "Siti Contoh" in r.text
    assert "data:image/png;base64," in r.text
    assert "Not uploaded by the tenant: agreement" in r.text
    assert r.headers["cache-control"] == "no-store"
    with db_factory() as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "open_shared"))
    assert entry.ok and entry.target_id == grant_id


@pytest.mark.parametrize("bad", ["wrong_private_key", "tampered_text"])
def test_bad_key_is_409_and_audited(admin, tenant, world, db_factory, bad):
    grant_id, pem, token = _approved_grant(admin, tenant, world, db_factory)
    if bad == "wrong_private_key":
        pem = asym.generate_keypair()[0].encode()
    else:
        token = token[:20] + ("A" if token[20] != "A" else "B") + token[21:]
    r = _open(admin, grant_id, pem, token)
    assert r.status_code == 409
    assert "Siti Contoh" not in r.text
    with db_factory() as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "open_shared"))
    assert entry.ok is False


def test_revoked_grant_cannot_be_opened(admin, tenant, world, db_factory):
    grant_id, pem, token = _approved_grant(admin, tenant, world, db_factory)
    assert tenant.submit(f"/tenant/access-requests/{grant_id}/revoke").status_code == 303
    r = _open(admin, grant_id, pem, token)
    assert r.status_code == 403
    assert "Siti Contoh" not in r.text


def test_other_admins_grant_is_404(admin, world, db_factory, make_client):
    with db_factory() as db:
        other = User(email="admin2@test.test", password_hash="x", role=Role.admin,
                     must_change_password=False)
        db.add(other)
        db.commit()
        g = grants.create_request(db, other, db.get(User, world.tenant_a), ["ktp"], "x")
        grant_id = g.id
    assert admin.get(f"/admin/access/{grant_id}").status_code == 404
    r = _open(admin, grant_id, b"x", "x")
    assert r.status_code == 404


def test_pending_grant_cannot_be_opened(admin, world, db_factory):
    pem = _keypair(admin)
    admin.submit("/admin/access", {"tenant_id": world.tenant_a, "kinds": ["ktp"], "reason": "x"})
    with db_factory() as db:
        grant = db.scalar(select(AccessGrant))
        assert grant.status == GrantStatus.pending
    assert _open(admin, grant.id, pem, "x").status_code == 403
