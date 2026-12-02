"""Generate the PDF signature assets used by the local KosanKu demo."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATABASE_URL", "sqlite:///./kosanku-demo.db")
os.environ.setdefault("STORAGE_DIR", "./storage/demo-blobs")

from sqlalchemy import select
from Crypto.PublicKey import RSA

from app.crypto import asym, certs, pdfsign, shares, vault
from app.db import SessionLocal, init_db
from app.models import AccessGrant, ItemKind, PublicKey, Role, User
from app.services import signatures

OUTPUT = ROOT / "kosanku-sign-demo"
SOURCE = ROOT / "scripts" / "demo_files" / "agreement.pdf"
TENANT_EMAIL = "tenant1@kosanku.test"


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.write_bytes(data)
    path.chmod(mode)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ensure_seeded() -> None:
    init_db()
    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)) is not None:
            return
    from scripts.seed import main as seed

    seed()


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    _ensure_seeded()
    unsigned = SOURCE.read_bytes()

    with SessionLocal() as db:
        tenant = db.scalar(select(User).where(User.email == TENANT_EMAIL))
        admin = db.scalar(select(User).where(User.role == Role.admin))
        if tenant is None:
            raise RuntimeError(f"Demo tenant not found: {TENANT_EMAIL}")
        if admin is None:
            raise RuntimeError("Demo admin not found")

        admin_key_path = OUTPUT / "admin-access-private-key.pem"
        if admin_key_path.is_file():
            admin_private = admin_key_path.read_text(encoding="ascii")
            admin_public = RSA.import_key(admin_private).public_key().export_key().decode("ascii")
        else:
            admin_private, admin_public = asym.generate_keypair()
        public_key = db.scalar(select(PublicKey).where(PublicKey.user_id == admin.id))
        if public_key is None:
            db.add(PublicKey(user_id=admin.id, pem=admin_public))
        else:
            public_key.pem = admin_public

        shares.destroy_tenant_shares(tenant.id)
        for grant in db.scalars(select(AccessGrant)).all():
            db.delete(grant)
        db.commit()
        _write(admin_key_path, admin_private.encode("ascii"), 0o600)
        wrong_private, _ = asym.generate_keypair()
        _write(OUTPUT / "wrong-admin-private-key.pem", wrong_private.encode("ascii"), 0o600)

        key_path = OUTPUT / "tenant1-signing-key.pem"
        active = signatures.active_cert(db, tenant)
        private_key = key_path.read_bytes() if key_path.is_file() else b""
        if active is None or not certs.cert_matches_key(active.cert_pem, private_key):
            private_key, _ = signatures.create_signing_key(db, tenant)
            active = signatures.active_cert(db, tenant)
        assert active is not None

        signed = pdfsign.sign_pdf(
            unsigned,
            private_key,
            active.cert_pem,
            reason="KosanKu agreement demo",
        )
        tampered = bytearray(signed)
        tampered[len(unsigned) // 2] ^= 1

        unknown_key, unknown_cert = certs.issue_signing_identity("unknown@external.test")
        unknown = pdfsign.sign_pdf(
            unsigned,
            unknown_key,
            unknown_cert,
            reason="KosanKu unknown-signer demo",
        )

        assets = {
            "agreement-unsigned.pdf": (unsigned, "unsigned"),
            "agreement-signed.pdf": (signed, "valid"),
            "agreement-signed-tampered.pdf": (bytes(tampered), "invalid"),
            "agreement-unknown-signer.pdf": (unknown, "unknown_signer"),
        }
        for name, (data, expected) in assets.items():
            actual, _, _ = signatures.verify_uploaded_pdf(db, data)
            if actual != expected:
                raise RuntimeError(f"{name}: expected {expected}, got {actual}")
            _write(OUTPUT / name, data)

        _write(key_path, private_key, 0o600)
        _write(OUTPUT / "kosanku-demo-ca.pem", certs.ca_cert_pem().encode("ascii"))
        vault.store_bytes(
            tenant,
            ItemKind.agreement,
            signed,
            tenant,
            mime="application/pdf",
        )

    manifest = {
        name: {
            "expected_status": expected,
            "sha256": _sha256(OUTPUT / name),
            "bytes": (OUTPUT / name).stat().st_size,
        }
        for name, (_, expected) in assets.items()
    }
    (OUTPUT / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Generated {len(assets)} verified PDFs in {OUTPUT}")
    for name, info in manifest.items():
        print(f"  {name:<32} -> {info['expected_status']}")
    print("Reset Assignment 2 grants and registered the matching admin demo public key")


if __name__ == "__main__":
    main()
