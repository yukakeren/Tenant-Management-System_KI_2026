"""Grant shares: per-request copies of tenant documents under a fresh symmetric key (Naura).

When a tenant approves an access request, the requested documents are decrypted
with the tenant's DEK (from the tenant's own session) and re-encrypted with a new
random 32-byte *grant key* K into AES-GCM KSK1 containers. The admin only ever
receives K (RSA-encrypted, see asym.py), never the DEK, so a grant opens exactly
the shared copies and nothing else.

Layout:   <STORAGE_DIR>/shares/<tenant_id>/<grant_id>/<kind>.aes.bin
          <STORAGE_DIR>/shares/<tenant_id>/<grant_id>/manifest.aes.bin  (kind -> mime/size)
Context:  b"kosanku-share|<tenant_id>|<grant_id>|<kind>"  (binds each file to its slot)
Stored K: AES-256-GCM under MASTER_KEY, AAD b"grant|<grant_id>"  (nonce12 + ct32 + tag16)

This module never writes to the access_grants table: create_share returns
(K, wrapped_key) and the caller stores wrapped_key on the grant.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Iterable, Iterator

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccessGrant, GrantStatus, Role, User
from . import vault
from .base import IntegrityError, get_suite
from .container import decrypt_bytes, decrypt_stream, encrypt_bytes, encrypt_stream, verify_stream
from .keys import load_master_key

SHARE_KINDS = ("profile", "ktp", "agreement")
SHARE_CIPHER = "aes"
KEY_LEN = 32
WRAPPED_LEN = 12 + KEY_LEN + 16
_MANIFEST = "manifest"


# ---------------------------------------------------------------- paths and context

def _root() -> Path:
    # Follow the vault's storage setting so tests that redirect the vault also redirect shares.
    return vault.settings.storage_dir.resolve() / "shares"


def _id(value: int) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("ids must be positive integers")
    return str(value)


def _tenant_dir(tenant_id: int) -> Path:
    return _root() / _id(tenant_id)


def _grant_dir(tenant_id: int, grant_id: int) -> Path:
    return _tenant_dir(tenant_id) / _id(grant_id)


def _check_kind(kind: str) -> str:
    if kind not in SHARE_KINDS:
        raise ValueError(f"kind cannot be shared: {kind!r}")
    return kind


def _share_path(tenant_id: int, grant_id: int, name: str) -> Path:
    return _grant_dir(tenant_id, grant_id) / f"{name}.{SHARE_CIPHER}.bin"


def _context(tenant_id: int, grant_id: int, name: str) -> bytes:
    return f"kosanku-share|{_id(tenant_id)}|{_id(grant_id)}|{name}".encode("ascii")


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
        raise IntegrityError()


# ---------------------------------------------------------------- grant key wrapping

def _aad(grant_id: int) -> bytes:
    return b"grant|" + _id(grant_id).encode("ascii")


def wrap_key(grant_id: int, key: bytes) -> bytes:
    """Encrypt K under MASTER_KEY, bound to this grant id."""
    _check_key(key)
    nonce = get_random_bytes(12)
    cipher = AES.new(load_master_key(), AES.MODE_GCM, nonce=nonce)
    cipher.update(_aad(grant_id))
    ct, tag = cipher.encrypt_and_digest(bytes(key))
    return nonce + ct + tag


def reveal_key(grant_id: int, wrapped_key: bytes | None) -> bytes:
    """Unwrap K for an approved grant (e.g. to show the tenant the encrypted key again).

    Raises IntegrityError if the wrapped key is missing, damaged or belongs to another grant.
    """
    if not wrapped_key or len(wrapped_key) != WRAPPED_LEN:
        raise IntegrityError()
    cipher = AES.new(load_master_key(), AES.MODE_GCM, nonce=wrapped_key[:12])
    cipher.update(_aad(grant_id))
    try:
        return cipher.decrypt_and_verify(wrapped_key[12:-16], wrapped_key[-16:])
    except ValueError:
        raise IntegrityError() from None


# ---------------------------------------------------------------- creating a share

class _ChunkReader(io.RawIOBase):
    """File-like view over an iterator of decrypted chunks (keeps memory bounded)."""

    def __init__(self, chunks: Iterator[bytes]):
        self._chunks = chunks
        self._buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while not self._buf:
            try:
                self._buf = next(self._chunks)
            except StopIteration:
                return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def _normalize_kinds(kinds: Iterable[str]) -> list[str]:
    clean = sorted({_check_kind(k.strip().lower()) for k in kinds if k and k.strip()})
    if not clean:
        raise ValueError("at least one document kind is required")
    return clean


def create_share(db: Session, tenant: User, grant_id: int,
                 kinds: Iterable[str]) -> tuple[bytes, bytes]:
    """Called from the tenant's own session while approving a pending grant.

    Returns (K, wrapped_key). The caller stores wrapped_key on the grant, encrypts K
    with the requester's public key, and then transitions the grant to approved.
    Nothing is left on disk if any step fails.
    """
    if tenant.role != Role.tenant:
        raise PermissionError("only a tenant can share their documents")
    wanted = _normalize_kinds(kinds)
    grant = db.scalar(select(AccessGrant).where(AccessGrant.id == grant_id))
    if grant is None or grant.tenant_id != tenant.id or grant.status != GrantStatus.pending:
        raise PermissionError("grant is not a pending request for this tenant")
    if not set(wanted) <= set(grant.kinds.split(",")):
        raise PermissionError("cannot share documents that were not requested")

    final_dir = _grant_dir(tenant.id, grant_id)
    if final_dir.exists():
        raise ValueError("a share already exists for this grant")
    tenant_dir = _tenant_dir(tenant.id)
    tenant_dir.mkdir(parents=True, exist_ok=True)

    key = get_random_bytes(KEY_LEN)
    suite = get_suite(SHARE_CIPHER)
    read_cipher = vault.settings.read_cipher
    manifest: dict[str, dict] = {}
    try:
        with tempfile.TemporaryDirectory(prefix=".share-", dir=tenant_dir) as temp:
            staged = Path(temp) / "grant"
            staged.mkdir()
            for kind in wanted:
                try:
                    # Authorizes as the tenant and checks the whole source file before copying.
                    blob = vault.verify_item(tenant, kind, read_cipher, tenant)
                except FileNotFoundError:
                    continue  # not uploaded yet: skipped, the admin page lists it as missing
                chunks = vault.open_item(tenant, kind, read_cipher, tenant)
                with (staged / f"{kind}.{SHARE_CIPHER}.bin").open("wb") as dst:
                    stats = encrypt_stream([suite], key, _context(tenant.id, grant_id, kind),
                                           _ChunkReader(chunks), [dst])
                    dst.flush()
                    os.fsync(dst.fileno())
                manifest[kind] = {"mime": blob.item.mime, "size": stats[0].plain_size}
            meta = json.dumps(manifest, sort_keys=True).encode("utf-8")
            (staged / f"{_MANIFEST}.{SHARE_CIPHER}.bin").write_bytes(
                encrypt_bytes(suite, key, _context(tenant.id, grant_id, _MANIFEST), meta))
            os.replace(staged, final_dir)
    except BaseException:
        _rmtree(final_dir)
        _remove_if_empty(tenant_dir)
        raise
    return key, wrap_key(grant_id, key)


# ---------------------------------------------------------------- reading a share

def _open_file(tenant_id: int, grant_id: int, name: str) -> Path:
    path = _share_path(tenant_id, grant_id, name).resolve()
    if not path.is_relative_to(_root()):
        raise IntegrityError()
    if not path.is_file():
        raise FileNotFoundError("shared document not found")
    with path.open("rb") as f:
        prefix = f.read(6)
    # Same header check as the vault: must be a KSK1 v1 AES container.
    if len(prefix) != 6 or prefix[:4] != b"KSK1" or prefix[4] != 1 \
            or prefix[5] != get_suite(SHARE_CIPHER).id:
        raise IntegrityError()
    return path


def read_manifest(tenant_id: int, grant_id: int, key: bytes) -> dict[str, dict]:
    """Return {kind: {"mime": ..., "size": ...}} for the shared documents."""
    _check_key(key)
    path = _open_file(tenant_id, grant_id, _MANIFEST)
    data = decrypt_bytes(bytes(key), _context(tenant_id, grant_id, _MANIFEST), path.read_bytes())
    try:
        return json.loads(data)
    except ValueError:
        raise IntegrityError() from None


def verify_share(tenant_id: int, grant_id: int, kind: str, key: bytes) -> None:
    """Authenticate the whole shared file; call before streaming it to a browser."""
    _check_key(key)
    path = _open_file(tenant_id, grant_id, _check_kind(kind))
    with path.open("rb") as f:
        verify_stream(bytes(key), _context(tenant_id, grant_id, kind), f)


def iter_share(tenant_id: int, grant_id: int, kind: str, key: bytes) -> Iterator[bytes]:
    """Yield authenticated plaintext chunks. Run verify_share first for HTTP streaming."""
    _check_key(key)
    path = _open_file(tenant_id, grant_id, _check_kind(kind))
    context = _context(tenant_id, grant_id, kind)

    def _chunks() -> Iterator[bytes]:
        with path.open("rb") as f:
            yield from decrypt_stream(bytes(key), context, f)
    return _chunks()


def open_share(tenant_id: int, grant_id: int, kind: str, key: bytes) -> bytes:
    """Verify, then return the whole shared document (profile/KTP/agreement are small)."""
    verify_share(tenant_id, grant_id, kind, key)
    return b"".join(iter_share(tenant_id, grant_id, kind, key))


# ---------------------------------------------------------------- destroying shares

def _rmtree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)


def _remove_if_empty(path: Path) -> None:
    try:
        path.rmdir()
    except OSError:
        pass  # missing or not empty


def destroy_share(tenant_id: int, grant_id: int) -> None:
    """Delete one grant's shared copies (on revoke/expire). Safe to call twice."""
    _rmtree(_grant_dir(tenant_id, grant_id))
    _remove_if_empty(_tenant_dir(tenant_id))


def destroy_tenant_shares(tenant_id: int) -> None:
    """Delete every share of a tenant (account deletion / crypto-shredding)."""
    _rmtree(_tenant_dir(tenant_id))
