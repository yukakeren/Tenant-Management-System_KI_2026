"""Stub for shares.py — replace with Naura's real implementation at integration.

shortcut: no document copies and K is NOT wrapped with MASTER_KEY; delete once shares.py lands.
"""
import os


def create_share(db, tenant, grant_id: int, kinds: list[str]) -> tuple[bytes, bytes]:
    key = os.urandom(32)
    return key, b"STUB_WRAP:" + key


def reveal_key(grant_id: int, wrapped_key: bytes) -> bytes:
    return wrapped_key[len(b"STUB_WRAP:"):]


def destroy_share(tenant_id: int, grant_id: int) -> None:
    pass
