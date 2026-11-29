"""Stub for shares.py — replace with Naura's real implementation at integration.

shortcut: copies are kept as plaintext in process memory (lost on restart) and K is NOT
wrapped with MASTER_KEY; delete this file once shares.py lands.
"""
import hmac
import os

from app.crypto import vault
from app.crypto.base import IntegrityError

_COPIES: dict[tuple[int, int], tuple[bytes, dict[str, bytes]]] = {}


def create_share(db, tenant, grant_id: int, kinds: list[str]) -> tuple[bytes, bytes]:
    key = os.urandom(32)
    docs = {k: data for k in kinds if (data := vault.load_bytes(tenant, k, tenant)) is not None}
    _COPIES[(tenant.id, grant_id)] = (key, docs)
    return key, b"STUB_WRAP:" + key


def reveal_key(grant_id: int, wrapped_key: bytes) -> bytes:
    return wrapped_key[len(b"STUB_WRAP:"):]


def verify_share(tenant_id: int, grant_id: int, kind: str, key: bytes) -> None:
    """FileNotFoundError if that document was not shared; IntegrityError if K is wrong."""
    stored_key, docs = _COPIES.get((tenant_id, grant_id), (None, {}))
    if kind not in docs:
        raise FileNotFoundError(kind)
    if not hmac.compare_digest(stored_key, key):
        raise IntegrityError()


def open_share(tenant_id: int, grant_id: int, kind: str, key: bytes) -> bytes:
    verify_share(tenant_id, grant_id, kind, key)
    return _COPIES[(tenant_id, grant_id)][1][kind]


def destroy_share(tenant_id: int, grant_id: int) -> None:
    _COPIES.pop((tenant_id, grant_id), None)
