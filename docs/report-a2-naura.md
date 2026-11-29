# Assignment 2: Symmetric grant key and secure key storage (Naura)

Section for the Assignment 2 report. Covers `app/crypto/shares.py`, the shredding change in
`app/crypto/vault.py` and `tests/crypto/test_shares.py`.

## 1. Problem

The assignment asks that the **requested user generates a symmetric key** to share their data, and
that **symmetric keys are stored securely in the system**. In KosanKu the admin asks to see a
tenant's documents. Two things must not happen:

- The admin must never receive the tenant's DEK. The DEK opens every document of that tenant,
  for as long as the account exists, so handing it out cannot be limited or taken back.
- The new key must never sit in the database in the clear, where a database dump would expose it.

## 2. Design: a fresh grant key and snapshot copies

When the tenant approves a request, the server (running in the tenant's own session) makes a
**snapshot copy** of each requested document and encrypts it with a new random 256-bit
**grant key K**. The admin only ever gets K (RSA-encrypted, Ata's part), so a grant opens exactly
these copies and nothing else.

| Choice | Decision | Why |
|---|---|---|
| Grant key | 32 random bytes from PyCryptodome `get_random_bytes`, new for every grant | One key per grant: revoking one grant does not affect another, and two grants never share a key. |
| What K encrypts | A copy of each requested document, re-encrypted from the tenant's vault | The admin never touches the tenant's DEK. `unwrap_dek` is unchanged and still refuses the admin. |
| Copy format | The same KSK1 chunked container as Assignment 1, AES-256-GCM only | Reuses tested code. AES-GCM authenticates every 1 MiB chunk. The AES key is derived from K with HKDF-SHA256, and each chunk's nonce is a random per-file prefix plus the chunk index. |
| Binding | Every file is sealed with the context `kosanku-share|<tenant>|<grant>|<kind>` | A copy cannot be swapped with another document, another grant or another tenant: it fails authentication instead of opening. |
| Manifest | A small file, also encrypted with K, records each document's type and size | The admin page knows how to show each document (image or PDF) without storing anything in clear. |
| Missing documents | A requested document the tenant has not uploaded is skipped | The approval still works, and the admin page lists the document as missing. |
| Writing | All copies are written to a temporary folder, then moved into place in one step | If anything fails halfway, no partial copies are left on disk. |

Files on disk:

```
<STORAGE_DIR>/shares/<tenant_id>/<grant_id>/profile.aes.bin
                                            ktp.aes.bin
                                            agreement.aes.bin
                                            manifest.aes.bin
```

Functions (`app/crypto/shares.py`):

- `create_share(db, tenant, grant_id, kinds) -> (K, wrapped_key)` is called when the tenant approves. It only accepts the tenant's **own pending** grant and only the documents that were **requested**. It reads each source document through the vault, which checks the whole file first, then writes the copies.
- `reveal_key(grant_id, wrapped_key) -> K` unwraps K so the tenant's page can show the RSA-encrypted key text again.
- `verify_share`, `open_share` (whole document, verified first) and `iter_share` (chunk by chunk) open a copy with K. A wrong key, a damaged copy or a swapped copy all give the same `IntegrityError`.
- `destroy_share(tenant_id, grant_id)` and `destroy_tenant_shares(tenant_id)` delete copies.

The module never writes to the `access_grants` table. `create_share` returns `wrapped_key` and the
tenant route stores it on the grant, so this part could be built and tested before the grant
table existed.

## 3. Storing K securely

K is never stored as plain bytes. Before it is saved in `access_grants.wrapped_key`, it is
encrypted with **AES-256-GCM under `MASTER_KEY`**, the same pattern used for tenant DEKs in
Assignment 1:

```
wrapped_key = nonce (12 bytes) || AES-GCM(MASTER_KEY, K) (32 bytes) || tag (16 bytes)   = 60 bytes
AAD         = "grant|<grant_id>"
```

- A database dump without `.env` only contains wrapped keys, which cannot be opened.
- The AAD ties each wrapped key to its grant. Copying a wrapped key onto another grant row makes it fail to open.
- A changed or truncated wrapped key fails the GCM tag check instead of producing a wrong key.
- K exists in plain form only in memory: while the copies are being made, while the tenant's page shows the RSA key text, and while the admin's page opens the documents.

## 4. Revoking, expiry and deletion

| Event | What happens to the copies and K |
|---|---|
| Tenant revokes the grant | `grants.transition` calls `destroy_share`: the copies are deleted and `wrapped_key` is cleared |
| Grant expires (30 days) | Same as revoke, when the grant is next checked |
| Tenant's data is deleted | `vault.shred_user` now also calls `destroy_tenant_shares`, and `grants.purge_for_tenant` removes the grant rows |

The 3 lines added to `vault.shred_user` keep the crypto-shredding of Assignment 1 correct: without
them, a deleted tenant's copies for the admin would stay on the server.

## 5. Tests

| Test | Checks |
|---|---|
| `tests/crypto/test_shares.py` (20) | Round trip for every document, including a file larger than 2 chunks. K is stored only wrapped (60 bytes) and the copies on disk are ciphertext. Each grant gets a new K. Only the tenant's own pending grant and only requested documents can be shared, and the admin can never share. Missing documents are skipped. A share is made only once per grant. Wrong keys, 4 kinds of tampering, a tampered manifest, a document swapped inside a grant, a file sealed for another grant, and a wrapped key moved to another grant are all rejected. Ids cannot escape the share folder. Revoke and expiry (through Melvan's `grants.transition`) really delete the copies. Shredding deletes only that tenant's shares. The admin and tenant pages use the real `shares.py`, not the stub. |
| `tests/web/test_grant_tenant_flow.py`, `test_grant_admin_flow.py` | Ajil's and Ata's flows now run against the real copies: approve, show key, open documents, wrong key, revoke. |
| Existing `test_keys.py`, `test_access.py`, `test_vault.py` | Unchanged and still passing. |

## 6. Limitations

- **Snapshot, not live data.** The admin sees the documents as they were when the tenant approved. If the tenant uploads a new KTP later, the admin still sees the old copy.
- **A server attacker with the database and `MASTER_KEY` can recover K**, the same limit as tenant DEKs. Wrapping protects K against a database dump without `.env`, not against full server compromise.
- **Revoking cannot take back what was already seen.** Revoking deletes the copies and the wrapped K, but an admin who saved a document while viewing it keeps that file.
- **Deleting files is not a secure wipe** on SSDs. The protection comes from the copies being encrypted: once the copies and the wrapped K are gone, leftover sectors are unreadable ciphertext. The admin's own RSA key text could still open such leftovers, so this relies on the files really being deleted.
- **Copies use AES-GCM only**, not all three ciphers of Assignment 1. AES-GCM is the strongest of the three, and the copies only need to be readable once by the admin.
- **The stub is still in the repository.** `tenant.py`, `admin.py` and `grants.py` fall back to `shares_stub.py` if `shares.py` cannot be imported. A test now fails if the pages ever use the stub, but removing the stub entirely would be safer.
