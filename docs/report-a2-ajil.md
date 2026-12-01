# Assignment 2: Tenant consent flow, privacy UI, and UU PDP (Ajil)

Section for the Assignment 2 report. Covers the tenant-facing routes in `app/routes/tenant.py`,
the navigation badge in `app/templates/base.html`, the templates `app/templates/tenant/privacy.html`,
`app/templates/tenant/show_key.html`, and `app/templates/tenant/home.html`, and
`tests/web/test_grant_tenant_flow.py`.

## 1. Problem

Assignment 2 lets an admin request temporary access to a tenant's onboarding documents (`profile`,
`ktp`, `agreement`), while keeping the tenant in control:

- **Explicit awareness:** the tenant must immediately notice a pending access request when
  signing in, without hunting through menus.
- **Granular consent:** the tenant must see *who* is asking, *which documents* are requested, and
  *why*, before deciding to approve or reject.
- **No DEK exposure & no plain grant key:** approving must generate a snapshot copy encrypted with
  a fresh grant key **K** (Naura's `shares.py`), wrap **K** for storage, and show **K** only
  encrypted with the admin's RSA public key (Ata's `asym.py`) so the tenant can send it over
  WhatsApp or email.
- **Single privacy entry point:** combining access-grant management with the existing account
  deletion request keeps all tenant privacy controls in one place.

## 2. Design: unified "Privasi data" page and router-level pending badge

| Component | Decision | Why |
|---|---|---|
| Navigation (`base.html` + `tenant.py`) | Replaced "Delete my data" with **Privasi data** (`/tenant/access-requests`) carrying a red badge when `pending_grants > 0` | Keeps the top bar compact while surfacing pending requests on every `/tenant/*` page. |
| Router-level dependency (`_inject_pending_count`) | Registered on `APIRouter(prefix="/tenant", dependencies=[Depends(csrf_protect), Depends(_inject_pending_count)])` | Queries `grants.count_pending_for_tenant(db, user)` once per tenant request into `request.state.pending_grants`, avoiding repetition across route handlers. Non-tenant templates safely fall back via `\|default(0)`. |
| Home alert banner (`tenant/home.html`) | Prominent alert banner when `pending_count > 0` linking to `/tenant/access-requests` | Ensures a tenant who lands on `/tenant` sees pending requests immediately. |
| Unified Privacy page (`tenant/privacy.html`) | Section 1: access request history and actions (`Setujui`, `Tolak`, `Tampilkan kunci`, `Cabut akses`); Section 2: "Hapus data saya" form (`/tenant/deletion-request`) | Groups consent management and right-to-erasure controls on one page while keeping `/tenant/deletion-request` routes compatible. |
| Pre-share public key check | `approve_grant` checks `PublicKey` for `grant.requester_id` *before* calling `shares.create_share` | Prevents orphaned share directories if an admin's public key is missing. |
| Key display (`tenant/show_key.html`) | Unwraps **K** in memory via `shares.reveal_key`, encrypts it with `asym.encrypt_key(admin_pk.pem, K)`, and displays a read-only textarea + copy button + snapshot notice | Lets the tenant retrieve or re-encrypt the key text (e.g., if the admin replaces their key pair) without storing **K** in clear or in the session. |

Routes implemented in `app/routes/tenant.py` (all `POST` routes protected by CSRF and scoped via `get_current_tenant` + `grants.get_tenant_grant_or_404`):

- `GET /tenant/access-requests` — lists all grants (`grants.list_grants_for_tenant`, running lazy expiry checks via `ensure_active`) alongside the latest deletion request.
- `POST /tenant/access-requests/{grant_id}/approve` — checks `GrantStatus.pending` and admin `PublicKey`, creates snapshot shares (`shares.create_share`), saves `grant.wrapped_key`, transitions to `approved`, and redirects to `/key`.
- `POST /tenant/access-requests/{grant_id}/reject` — checks `GrantStatus.pending` and transitions to `rejected` with an optional reason.
- `POST /tenant/access-requests/{grant_id}/revoke` — checks `GrantStatus.approved` and transitions to `revoked`, deleting share files and clearing `wrapped_key`.
- `GET /tenant/access-requests/{grant_id}/key` — checks `GrantStatus.approved` and non-null `wrapped_key`, unwraps `K`, encrypts with the admin's current `PublicKey`, and renders `tenant/show_key.html`.

## 3. Consent flow and audit trail

```
Admin                        Server                              Tenant
  │                            │                                    │
  ├─ POST /admin/access ──────►│ grant = pending                    │
  │                            │                                    │◄─ GET /tenant (banner)
  │                            │                                    │   & nav badge (pending_grants)
  │                            │◄─ GET /tenant/access-requests ─────┤
  │                            │◄─ POST .../approve ────────────────┤
  │                            │   1. verify admin PublicKey exists │
  │                            │   2. shares.create_share() -> K,wk │
  │                            │   3. store grant.wrapped_key       │
  │                            │   4. grants.transition(approved)   │
  │                            ├─ redirect .../key ────────────────►│
  │                            │◄─ GET .../key ─────────────────────┤
  │                            │   K = shares.reveal_key(id, wk)    │
  │                            │   token = asym.encrypt_key(pk, K)  │
  │                            ├─ show_key.html (copy token) ──────►│
  │                            │                                    │
  │◄─ WA/email: token ─────────┼────────────────────────────────────┤
  │                            │                                    │
  │                            │◄─ POST .../revoke (anytime) ───────┤
  │                            │   destroy_share(), wrapped_key=None│
```

Every tenant decision delegates state changes to `grants.transition`, writing to `audit_log` without personal data, `K`, or RSA tokens:

| Tenant action | Audit `action` | Outcome |
|---|---|---|
| Approve request | `approve_access` | `ok=True`, `target_id=grant.id` |
| Reject request | `reject_access` | `ok=True`, `target_id=grant.id` |
| Revoke active access | `revoke_access` | `ok=True`, `target_id=grant.id` |

## 4. UU PDP (UU No. 27/2022) compliance

The tenant-side design maps directly to data subject rights and controller/processor obligations under Indonesia's Personal Data Protection Act (**UU No. 27/2022**):

- **Explicit, informed consent (`Art. 20(2)(a)` & `Art. 16(2)`):** The admin cannot access `profile`, `ktp`, or `agreement` directly (`unwrap_dek` still raises `PermissionError`). Every access requires a specific request showing the exact document kinds and stated purpose (`grant.reason`), and only proceeds after the tenant explicitly clicks **Setujui**.
- **Right to withdraw consent (`Art. 9` & `Art. 11`):** Even after approving a 30-day grant, the tenant can revoke access at any moment via **Cabut akses**. Revocation immediately deletes the snapshot copies on disk and clears `wrapped_key`, ending access through the system.
- **Transparency & notice (`Art. 5`):** `tenant/privacy.html` retains the full history of past requests (`Disetujui`, `Ditolak`, `Dicabut`, `Kedaluwarsa`) and `show_key.html` / `privacy.html` explicitly inform the tenant that shared copies are a **snapshot** taken at approval time.
- **Right to erasure (`Art. 8`, `Art. 39(1)(d)`, `Art. 43`):** Unified on the same **Privasi data** page via "Hapus data saya", whose approval shreds both the tenant vault and all remaining shares/grants (`vault.shred_user` + `grants.purge_for_tenant`).

## 5. Tests

| Test | Checks |
|---|---|
| `tests/web/test_grant_tenant_flow.py` (7) | Privacy page renders pending grant (`Diproses` and reason); approving creates snapshot share, stores `wrapped_key`, and sets `expires_at`; rejecting transitions to `rejected`; revoking transitions to `revoked` and clears `wrapped_key`; approving an already-decided grant is refused; `count_pending_for_tenant` updates accurately; approving without an admin `PublicKey` leaves the grant `pending` and `wrapped_key=None`. |
| `tests/web/test_grant_admin_flow.py` (8) | Exercises `GET /tenant/access-requests/{id}/key` end-to-end with Ata's `asym.py` and Naura's `shares.py`, verifying the copied RSA token opens the shared documents and revoking blocks subsequent admin access with 403. |
| `tests/crypto/test_shares.py` (20) | Confirms tenant and admin routes use the real `shares.py` module and that revocation/expiry delete the snapshot files on disk. |

## 6. Limitations

- **Snapshot semantics:** Documents uploaded or updated *after* approval are not reflected in an active grant's snapshot; the admin must request a new grant if updated documents are needed.
- **Re-encryption trade-off:** Supporting `GET /tenant/access-requests/{id}/key` (so the tenant can re-copy or re-encrypt **K** if the admin rotates their RSA key) requires keeping `K` wrapped with `MASTER_KEY` on the server until expiry or revocation.
- **Post-view local copies:** Revoking access destroys server-side copies and keys immediately, but cannot delete screenshots or files the admin already downloaded during an authorized view.
- **Minor UI cleanup pending:** `app/templates/tenant/home.html` currently duplicates the room status `<p>` paragraph, and `app/routes/tenant.py` still contains a harmless `try/except ImportError` fallback to the removed `shares_stub`.
