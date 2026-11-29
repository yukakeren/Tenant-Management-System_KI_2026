"""Grant shares: symmetric grant key, shared copies, wrapping, tamper and destruction (Naura)."""
import dataclasses
import os
import shutil

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.crypto  # noqa: F401  registers the cipher suites
from app.crypto import shares, vault
from app.crypto.base import IntegrityError
from app.crypto.keys import create_dek
from app.db import Base
from app.models import (AccessGrant, DeletionRequest, DeletionStatus, GrantStatus, Kos, Role,
                        Room, User)
from app.services import grants

PROFILE = b'{"name": "Tenant A", "phone": "0812"}'
KTP = b"\x89PNG\r\n\x1a\n" + b"fake-ktp-image" * 100
BIG = os.urandom((2 << 20) + 12345)  # > 2 chunks, exercises streaming


@pytest.fixture
def env(tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(vault, "settings", dataclasses.replace(vault.settings, storage_dir=tmp_path))
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as db:
        def user(email, role):
            u = User(email=email, password_hash="x", role=role)
            db.add(u); db.flush()
            if role == Role.tenant:
                create_dek(u)
            return u
        admin = user("admin@test.test", Role.admin)
        owner = user("owner@test.test", Role.owner)
        tenant = user("tenant@test.test", Role.tenant)
        other = user("other@test.test", Role.tenant)
        kos = Kos(owner_id=owner.id, name="Kos", address="Jl. Test")
        db.add(kos); db.flush()
        db.add_all([Room(kos_id=kos.id, number="1", tenant_id=tenant.id),
                    Room(kos_id=kos.id, number="2", tenant_id=other.id)])
        db.commit()
        vault.store_bytes(tenant, "profile", PROFILE, tenant)
        vault.store_bytes(tenant, "ktp", KTP, tenant, mime="image/png")
        vault.store_bytes(other, "profile", b'{"name": "Other"}', other)
        yield SimpleNamespace(db=db, admin=admin, owner=owner, tenant=tenant, other=other,
                              root=tmp_path / "shares")
    engine.dispose()


def _grant(env, kinds=("profile", "ktp"), tenant=None):
    return grants.create_request(env.db, env.admin, tenant or env.tenant, list(kinds), "Verifikasi")


def _approve(env, kinds=("profile", "ktp")):
    """What the tenant's approve route does: share, store wrapped key, transition."""
    g = _grant(env, kinds)
    key, wrapped = shares.create_share(env.db, env.tenant, g.id, kinds)
    g.wrapped_key = wrapped
    grants.transition(env.db, g, GrantStatus.approved, actor=env.tenant)
    return g, key


def _path(env, g, name):
    return env.root / str(env.tenant.id) / str(g.id) / f"{name}.aes.bin"


# ------------------------------------------------------------------ happy path

def test_roundtrip_manifest_and_key_storage(env):
    g, key = _approve(env)
    assert len(key) == 32
    assert shares.open_share(env.tenant.id, g.id, "profile", key) == PROFILE
    assert shares.open_share(env.tenant.id, g.id, "ktp", key) == KTP
    manifest = shares.read_manifest(env.tenant.id, g.id, key)
    assert manifest == {"ktp": {"mime": "image/png", "size": len(KTP)},
                        "profile": {"mime": "application/json", "size": len(PROFILE)}}
    # Stored only wrapped, and only this grant's id unwraps it.
    assert g.wrapped_key != key and key not in g.wrapped_key and len(g.wrapped_key) == 60
    assert shares.reveal_key(g.id, g.wrapped_key) == key
    # Shared copies are ciphertext on disk.
    assert PROFILE not in _path(env, g, "profile").read_bytes()
    assert b"fake-ktp-image" not in _path(env, g, "ktp").read_bytes()


def test_multi_chunk_document(env):
    vault.store_bytes(env.tenant, "agreement", BIG, env.tenant, mime="application/pdf")
    g, key = _approve(env, ("agreement",))
    shares.verify_share(env.tenant.id, g.id, "agreement", key)
    assert b"".join(shares.iter_share(env.tenant.id, g.id, "agreement", key)) == BIG


def test_each_grant_gets_a_fresh_key(env):
    g1, k1 = _approve(env, ("profile",))
    grants.transition(env.db, g1, GrantStatus.revoked, actor=env.tenant)
    g2, k2 = _approve(env, ("profile",))
    assert k1 != k2


# ------------------------------------------------------------------ who may share what

def test_only_requested_kinds_of_own_pending_grant(env):
    g = _grant(env, ("profile",))
    with pytest.raises(PermissionError):
        shares.create_share(env.db, env.tenant, g.id, ["ktp"])          # not requested
    with pytest.raises(PermissionError):
        shares.create_share(env.db, env.other, g.id, ["profile"])       # someone else's grant
    with pytest.raises(PermissionError):
        shares.create_share(env.db, env.admin, g.id, ["profile"])       # admin can never share
    with pytest.raises(PermissionError):
        shares.create_share(env.db, env.tenant, 9999, ["profile"])      # no such grant
    with pytest.raises(ValueError):
        shares.create_share(env.db, env.tenant, g.id, ["video"])        # not shareable
    with pytest.raises(ValueError):
        shares.create_share(env.db, env.tenant, g.id, [])
    grants.transition(env.db, g, GrantStatus.rejected, actor=env.tenant)
    with pytest.raises(PermissionError):
        shares.create_share(env.db, env.tenant, g.id, ["profile"])      # no longer pending
    assert not env.root.exists() or not any(env.root.rglob("*.bin"))

def test_missing_document_is_skipped(env):
    g = _grant(env, ("profile", "agreement"))                           # agreement not uploaded
    key, _ = shares.create_share(env.db, env.tenant, g.id, ["profile", "agreement"])
    assert shares.open_share(env.tenant.id, g.id, "profile", key) == PROFILE
    with pytest.raises(FileNotFoundError):
        shares.open_share(env.tenant.id, g.id, "agreement", key)
    assert set(shares.read_manifest(env.tenant.id, g.id, key)) == {"profile"}


def test_app_uses_the_real_shares_module():
    """Guards the try/except ImportError fallbacks: the insecure stub must never be used."""
    from app.routes import admin, tenant
    assert tenant.shares is shares and admin.shares is shares


def test_share_created_only_once_per_grant(env):
    g = _grant(env, ("profile",))
    shares.create_share(env.db, env.tenant, g.id, ["profile"])
    with pytest.raises(ValueError):
        shares.create_share(env.db, env.tenant, g.id, ["profile"])


# ------------------------------------------------------------------ attacks

def test_wrong_key_is_rejected(env):
    g, key = _approve(env)
    for bad in (os.urandom(32), key[:-1], b"", key + b"x"):
        with pytest.raises(IntegrityError):
            shares.open_share(env.tenant.id, g.id, "ktp", bad)
    with pytest.raises(IntegrityError):
        shares.read_manifest(env.tenant.id, g.id, os.urandom(32))


@pytest.mark.parametrize("mode", ["flip_tag", "flip_header", "truncate", "append"])
def test_tampered_share_is_rejected(env, mode):
    g, key = _approve(env)
    target = _path(env, g, "ktp")
    data = bytearray(target.read_bytes())
    if mode == "flip_tag":
        data[-1] ^= 1
    elif mode == "flip_header":
        data[8] ^= 1
    elif mode == "truncate":
        data = data[:-1]
    else:
        data += (16).to_bytes(4, "big") + os.urandom(16)
    target.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        shares.verify_share(env.tenant.id, g.id, "ktp", key)
    # The other document of the same grant is unaffected.
    assert shares.open_share(env.tenant.id, g.id, "profile", key) == PROFILE


def test_tampered_manifest_is_rejected(env):
    g, key = _approve(env)
    target = _path(env, g, "manifest")
    data = bytearray(target.read_bytes()); data[-1] ^= 1; target.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        shares.read_manifest(env.tenant.id, g.id, key)


def test_swapped_files_are_rejected(env):
    g, key = _approve(env)
    # Same grant, same key: KTP copied over the profile slot.
    shutil.copy(_path(env, g, "ktp"), _path(env, g, "profile"))
    with pytest.raises(IntegrityError):
        shares.verify_share(env.tenant.id, g.id, "profile", key)


def test_file_moved_to_another_grant_is_rejected(env):
    g1, k1 = _approve(env, ("profile",))
    grants.transition(env.db, g1, GrantStatus.revoked, actor=env.tenant)
    g2, k2 = _approve(env, ("profile",))
    # Context binding: a file sealed for grant 1's slot does not open in grant 2's slot,
    # even under the very same key.
    from app.crypto.container import encrypt_bytes
    from app.crypto.base import get_suite
    forged = encrypt_bytes(get_suite("aes"), k2,
                           shares._context(env.tenant.id, g1.id, "profile"), b"forged")
    _path(env, g2, "profile").write_bytes(forged)
    with pytest.raises(IntegrityError):
        shares.verify_share(env.tenant.id, g2.id, "profile", k2)


def test_wrapped_key_is_bound_to_its_grant(env):
    g, key = _approve(env, ("profile",))
    with pytest.raises(IntegrityError):
        shares.reveal_key(g.id + 1, g.wrapped_key)                       # moved to another grant
    bad = bytearray(g.wrapped_key); bad[20] ^= 1
    with pytest.raises(IntegrityError):
        shares.reveal_key(g.id, bytes(bad))
    for missing in (None, b"", b"x" * 59):
        with pytest.raises(IntegrityError):
            shares.reveal_key(g.id, missing)


def test_ids_cannot_escape_the_share_folder(env):
    for bad in (0, -1, True, "1", "../1"):
        with pytest.raises(ValueError):
            shares.destroy_share(bad, 1)
        with pytest.raises(ValueError):
            shares.destroy_share(1, bad)


# ------------------------------------------------------------------ destruction

def test_revoke_and_expire_delete_the_copies(env):
    """Integration with Melvan's grants.transition: the copies really disappear."""
    g1, k1 = _approve(env, ("profile",))
    grants.transition(env.db, g1, GrantStatus.revoked, actor=env.tenant)
    assert g1.wrapped_key is None
    assert not (env.root / str(env.tenant.id) / str(g1.id)).exists()
    with pytest.raises(FileNotFoundError):
        shares.open_share(env.tenant.id, g1.id, "profile", k1)

    g2, _ = _approve(env, ("profile",))
    grants.transition(env.db, g2, GrantStatus.expired)
    assert not (env.root / str(env.tenant.id)).exists()


def test_destroy_share_is_scoped_and_idempotent(env):
    g1, k1 = _approve(env, ("profile",))
    g_other = _grant(env, ("profile",), tenant=env.other)
    shares.create_share(env.db, env.other, g_other.id, ["profile"])
    shares.destroy_share(env.tenant.id, g1.id)
    shares.destroy_share(env.tenant.id, g1.id)                           # second call is a no-op
    assert not (env.root / str(env.tenant.id)).exists()
    assert (env.root / str(env.other.id) / str(g_other.id)).exists()


def test_shred_user_deletes_all_shares_of_the_tenant(env):
    g, _ = _approve(env)
    g_other = _grant(env, ("profile",), tenant=env.other)
    shares.create_share(env.db, env.other, g_other.id, ["profile"])
    env.db.add(DeletionRequest(tenant_id=env.tenant.id, owner_id=env.owner.id,
                               status=DeletionStatus.pending))
    env.db.commit()
    vault.shred_user(env.tenant, env.owner)
    assert not (env.root / str(env.tenant.id)).exists()
    assert (env.root / str(env.other.id) / str(g_other.id)).exists()
