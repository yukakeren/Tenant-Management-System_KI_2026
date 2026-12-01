# Assignment 2: Access model, grant state machine, and access control (Melvan)

Section for the Assignment 2 report. Covers `app/models.py` (`PublicKey`, `AccessGrant`,
`GrantStatus`), `app/config.py`, `app/services/grants.py`, `app/services/deletion.py`, and
`tests/web/test_grant_access.py`.

## 1. Problem

Assignment 2 requires that an admin can request access to a tenant's private onboarding
documents (`profile`, `ktp`, `agreement`), and that the tenant approves and shares a symmetric
grant key **K** encrypted with the admin's RSA public key. From an access-control standpoint,
three invariants must hold:

- **Assignment 1 boundaries must stay intact:** `keys.unwrap_dek` must continue to reject admins
  for everything except the room video (`PermissionError`).
- **Grants must be isolated and bounded:** a grant belongs strictly to one `(requester_id,
  tenant_id)` pair, has a 30-day TTL, and can be revoked at any time.
- **No orphaned access:** pending requests must not pile up per tenant, and deleting a tenant's
  account must remove all grants as well as their encrypted snapshots.

## 2. Data model and configuration

Two tables and one enum were added to `app/models.py`:

| Model / Enum | Columns / Values | Purpose |
|---|---|---|
| `GrantStatus` | `pending`, `approved`, `rejected`, `revoked`, `expired` | Allowed states in the grant lifecycle |
| `PublicKey` (`public_keys`) | `id`, `user_id` (unique FK), `pem`, `created_at` | Stores the admin's RSA-2048 public key; private key is never stored |
| `AccessGrant` (`access_grants`) | `id`, `tenant_id`, `requester_id`, `kinds`, `reason`, `status`, `reject_reason`, `requested_at`, `decided_at`, `expires_at`, `revoked_at`, `wrapped_key` | Tracks each request, decision timestamps, expiry, and `K` wrapped with `MASTER_KEY` |

Configuration in `app/config.py` and `.env.example`:

- `ACCESS_GRANT_TTL_MINUTES` (default `43200` minutes = 30 days), mapped to
  `settings.access_grant_ttl_minutes`.

## 3. Access rules and state machine (`app/services/grants.py`)

```
                       approve (sets decided_at, expires_at)
                   ┌──────────────────────────────────────────► approved
                   │                                              │    │
  create_request   │                                       revoke │    │ ensure_active()
  ──────────────► pending                                         ▼    ▼ (now > expires_at)
                   │                                           revoked  expired
                   └──────────────────────────────────────────► rejected
                       reject (sets decided_at, reject_reason)
```

Every state change goes through `grants.transition(db, grant, target_status, actor, reason)`:

- **Request creation (`create_request`):**
  - Only `Role.admin` may request access (`PermissionError` otherwise), and only `Role.tenant`
    accounts can be targeted (never self-requests).
  - Document kinds are restricted to `{"profile", "ktp", "agreement"}` (`video` is rejected
    because admins already have the legacy video route).
  - Reason is mandatory (non-empty after stripping).
  - **Single pending rule:** rejects creation if the tenant already has a `pending` grant.
- **Cross-user isolation (`get_tenant_grant_or_404`, `get_admin_grant_or_404`):**
  - Filters at the query level by `tenant_id == tenant.id` or `requester_id == admin.id` and
    raises HTTP `404` on mismatch to prevent grant ID enumeration.
  - Both helpers (and `list_grants_for_tenant` / `list_grants_for_admin`) run `ensure_active`
    before returning.
- **Lazy expiration & revocation cleanup (`ensure_active`, `transition`):**
  - When an `approved` grant is accessed past `expires_at`, `ensure_active` transitions it to
    `expired`.
  - Both `revoked` and `expired` clear `wrapped_key = None` and call `shares.destroy_share`
    to delete the encrypted snapshot files from disk.
- **Account deletion (`purge_for_tenant`):**
  - Called by `deletion.approve` right after `vault.shred_user(tenant, actor)`. Deletes every
    `AccessGrant` row for that tenant and destroys any remaining share directories.

## 4. Audit trail

Every grant lifecycle event writes to `audit_log` via `audit.log` without personal data in
`detail`:

| Action | Trigger |
|---|---|
| `request_access` | Admin creates a pending request |
| `approve_access` | Tenant approves the request |
| `reject_access` | Tenant rejects the request |
| `revoke_access` | Tenant revokes an active grant |
| `expire_access` | `ensure_active` detects `now > expires_at` |

## 5. Tests

| Test | Checks |
|---|---|
| `tests/web/test_grant_access.py` (9) | `PublicKey` & `AccessGrant` persistence; validation of requester role, target role, self-request, empty reason/kinds, and disallowed `video` kind; single pending request per tenant invariant; 404 isolation across tenants and non-admins; state transitions (`approve`, `reject`, `revoke`) and invalid transition rejection; `ensure_active` auto-expiry clearing `wrapped_key` and logging `expire_access`; `purge_for_tenant` isolating cleanup to the deleted tenant; regression check confirming `unwrap_dek(tenant, admin)` still raises `PermissionError` for `profile`, `ktp`, and `agreement`. |
| Existing `test_keys.py`, `test_access.py` | Unchanged and still passing. |

## 6. Limitations

- **Lazy expiration:** there is no background scheduler; an expired grant's `wrapped_key` and
  share files stay on disk until the grant is next queried (`ensure_active`) or the tenant
  explicitly revokes it / deletes their account.
- **One pending request per tenant globally:** if two admins existed, one admin's pending
  request would block another admin from requesting the same tenant until decided.
- **Server clock trust:** expiry compares against `datetime.now(timezone.utc)` on the app
  server.
