"""End-to-end web flow tests for PDF digital signatures (Ajil, Assignment 3)."""
import io
from pathlib import Path

from Crypto.PublicKey import RSA
from sqlalchemy import select

from app.crypto import pdfsign
from app.crypto.certs import _new_ca, _to_pem
from app.crypto.keys import unwrap_dek
from app.models import AuditLog, SigningCert, User

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "pdf"
PLAIN_PDF = (FIXTURES / "plain.pdf").read_bytes()
XREF_PDF = (FIXTURES / "xref_stream.pdf").read_bytes()


def _client(make_client, email):
    c = make_client()
    c.login(email)
    return c


def test_signing_key_stores_only_cert_and_no_store(make_client, world, db_factory):
    tenant = _client(make_client, "tenant_a@test.test")
    assert "belum memiliki signing key" in tenant.get("/account/signing-key").text

    resp = tenant.submit("/account/signing-key")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    assert "attachment" in resp.headers["content-disposition"]
    assert b"PRIVATE KEY" in resp.content

    with db_factory() as db:
        rows = db.scalars(select(SigningCert).where(SigningCert.user_id == world.tenant_a)).all()
        assert len(rows) == 1
        assert rows[0].replaced_at is None
        assert "PRIVATE" not in rows[0].cert_pem
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "create_signing_key"))
        assert entry is not None and entry.ok is True
        assert resp.content.decode() not in (entry.detail or "")

    # Non-tenants cannot access /account/signing-key
    admin = _client(make_client, "admin@test.test")
    assert admin.get("/account/signing-key").status_code == 403
    assert admin.submit("/account/signing-key").status_code == 403


def test_full_sign_download_owner_badge_and_verify(make_client, world, db_factory):
    tenant = _client(make_client, "tenant_a@test.test")
    pem = tenant.submit("/account/signing-key").content

    # Upload agreement -> initially unsigned
    r = tenant.submit(
        "/tenant/documents/agreement",
        files={"file": ("agreement.pdf", io.BytesIO(PLAIN_PDF), "application/pdf")},
    )
    assert r.status_code == 303
    assert "Belum ditandatangani" in tenant.get("/tenant/documents").text

    # Sign with tenant's private key
    r = tenant.submit(
        "/tenant/documents/agreement/sign",
        files={"private_key": ("key.pem", io.BytesIO(pem), "application/x-pem-file")},
    )
    assert r.status_code == 303
    assert "Valid" in tenant.get("/tenant/documents").text

    # Downloaded PDF embeds ByteRange signature
    downloaded = tenant.get("/tenant/documents/agreement").content
    assert b"/ByteRange" in downloaded and len(downloaded) > len(PLAIN_PDF)

    # Owner sees Valid badge in tenant detail and tenants list
    owner = _client(make_client, "owner_a@test.test")
    assert "Valid" in owner.get(f"/owner/tenants/{world.tenant_a}").text
    assert "Valid" in owner.get("/owner/tenants").text

    # /verify checks signed PDF and detects 1-byte tamper
    v_ok = owner.submit(
        "/verify",
        files={"file": ("signed.pdf", io.BytesIO(downloaded), "application/pdf")},
    )
    assert v_ok.status_code == 200 and "Valid" in v_ok.text and "tenant_a@test.test" in v_ok.text

    tampered = bytearray(downloaded)
    tampered[len(PLAIN_PDF) // 2] ^= 0x01
    v_bad = owner.submit(
        "/verify",
        files={"file": ("tampered.pdf", io.BytesIO(bytes(tampered)), "application/pdf")},
    )
    assert v_bad.status_code == 200 and "Tidak valid" in v_bad.text

    with db_factory() as db:
        sign_ok = db.scalar(
            select(AuditLog).where(AuditLog.action == "sign_document", AuditLog.ok.is_(True))
        )
        verify_fail = db.scalar(
            select(AuditLog).where(AuditLog.action == "verify_document", AuditLog.ok.is_(False))
        )
        assert sign_ok is not None and verify_fail is not None


def test_wrong_tenant_key_rejected_and_reupload_resets_status(make_client, world, db_factory):
    t_a = _client(make_client, "tenant_a@test.test")
    t_b = _client(make_client, "tenant_b@test.test")

    pem_a = t_a.submit("/account/signing-key").content
    pem_b = t_b.submit("/account/signing-key").content

    t_a.submit(
        "/tenant/documents/agreement",
        files={"file": ("agreement.pdf", io.BytesIO(PLAIN_PDF), "application/pdf")},
    )
    t_a.submit(
        "/tenant/documents/agreement/sign",
        files={"private_key": ("b.pem", io.BytesIO(pem_b), "application/x-pem-file")},
    )

    # Wrong tenant's key rejected -> still unsigned; audit recorded ok=False
    assert "Belum ditandatangani" in t_a.get("/tenant/documents").text
    with db_factory() as db:
        fail_log = db.scalar(
            select(AuditLog).where(AuditLog.action == "sign_document", AuditLog.ok.is_(False))
        )
        assert fail_log is not None

    # Sign with tenant A's real key -> Valid, then re-upload -> resets to Belum ditandatangani
    t_a.submit(
        "/tenant/documents/agreement/sign",
        files={"private_key": ("a.pem", io.BytesIO(pem_a), "application/x-pem-file")},
    )
    assert "Valid" in t_a.get("/tenant/documents").text

    t_a.submit(
        "/tenant/documents/agreement",
        files={"file": ("agreement.pdf", io.BytesIO(XREF_PDF), "application/pdf")},
    )
    assert "Belum ditandatangani" in t_a.get("/tenant/documents").text


def test_key_replacement_preserves_old_signature_and_signs_ktp_pdf(make_client, world, db_factory):
    tenant = _client(make_client, "tenant_a@test.test")
    pem_1 = tenant.submit("/account/signing-key").content

    tenant.submit(
        "/tenant/documents/ktp",
        files={"file": ("ktp.pdf", io.BytesIO(PLAIN_PDF), "application/pdf")},
    )
    tenant.submit(
        "/tenant/documents/ktp/sign",
        files={"private_key": ("k1.pem", io.BytesIO(pem_1), "application/x-pem-file")},
    )
    assert "Valid" in tenant.get("/tenant/documents").text

    # Replacing the key keeps the old SigningCert row with replaced_at set -> still Valid
    pem_2 = tenant.submit("/account/signing-key").content
    assert pem_2 != pem_1
    with db_factory() as db:
        certs_rows = db.scalars(
            select(SigningCert).where(SigningCert.user_id == world.tenant_a).order_by(SigningCert.id)
        ).all()
        assert len(certs_rows) == 2
        assert certs_rows[0].replaced_at is not None
        assert certs_rows[1].replaced_at is None
    assert "Valid" in tenant.get("/tenant/documents").text


def test_unknown_signer_and_admin_isolation(make_client, world, db_factory):
    # Sign a PDF with a completely separate self-signed CA (not KosanKu Demo CA)
    rogue_key, rogue_cert = _new_ca()
    rogue_pem = rogue_key.export_key(format="PEM", pkcs=8)
    rogue_signed = pdfsign.sign_pdf(PLAIN_PDF, rogue_pem, _to_pem(rogue_cert))

    admin = _client(make_client, "admin@test.test")

    # Admin still cannot open/download tenant agreement
    assert admin.get(f"/admin/users/{world.tenant_a}/agreement").status_code == 404
    with db_factory() as db:
        admin_user = db.get(User, world.admin)
        tenant_user = db.get(User, world.tenant_a)
        try:
            unwrap_dek(tenant_user, admin_user, kind="agreement")
            raise AssertionError("admin should not unwrap agreement DEK")
        except PermissionError:
            pass

    # CA download works for logged-in users
    ca = admin.get("/ca.crt")
    assert ca.status_code == 200 and b"BEGIN CERTIFICATE" in ca.content

    # /verify classifies unsigned and unknown_signer properly
    unsigned = admin.submit(
        "/verify",
        files={"file": ("plain.pdf", io.BytesIO(PLAIN_PDF), "application/pdf")},
    )
    assert unsigned.status_code == 200 and "Belum ditandatangani" in unsigned.text

    unknown = admin.submit(
        "/verify",
        files={"file": ("rogue.pdf", io.BytesIO(rogue_signed), "application/pdf")},
    )
    assert unknown.status_code == 200 and "Penanda tangan tidak dikenal" in unknown.text

    # Empty or oversized upload on /verify is rejected cleanly without saving anything
    empty = admin.submit("/verify", files={"file": ("empty.pdf", io.BytesIO(b""), "application/pdf")})
    assert empty.status_code == 400
    too_big = admin.submit(
        "/verify",
        files={"file": ("big.pdf", io.BytesIO(b"%PDF-" + b"0" * (10 * 1024 * 1024)), "application/pdf")},
    )
    assert too_big.status_code == 413

    # Unauthenticated users cannot access /verify or /ca.crt
    anon = make_client()
    assert anon.get("/verify", follow_redirects=False).status_code == 303
    assert anon.get("/ca.crt", follow_redirects=False).status_code == 303
