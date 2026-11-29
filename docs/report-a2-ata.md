# Assignment 2: Asymmetric encryption and key distribution (Ata)

Section for the Assignment 2 report. Covers `app/crypto/asym.py`, the admin pages in
`app/routes/admin.py` and the admin's audit trail.

## 1. Problem

When a tenant approves an admin's request, the system creates a fresh 256-bit grant key **K**
that encrypts a snapshot copy of the requested documents (Naura's part). K has to reach the admin
**outside the system**, over WhatsApp or email, and those channels can't be trusted: a message can
be forwarded, read on a shared phone, or kept in a chat backup. So K must never travel in the clear.

## 2. Design: hybrid encryption with RSA-OAEP

| Choice | Decision | Why |
|---|---|---|
| Algorithm | RSA-2048, OAEP padding with SHA-256 (PyCryptodome `PKCS1_OAEP`) | A widely supported public-key scheme. 2048 bits is the NIST SP 800-57 minimum through 2030 (about 112-bit security). |
| Padding | OAEP, **not** PKCS#1 v1.5 | v1.5 decryption is open to Bleichenbacher's padding-oracle attack. OAEP is randomized and checks integrity: a changed ciphertext fails to decrypt instead of producing a wrong key. |
| What RSA encrypts | Only K (32 bytes), never the documents | RSA-2048 OAEP fits at most 190 bytes and is slow. This is standard hybrid encryption: RSA protects the key, AES-GCM protects the data. |
| Key text format | Base64 of the 256-byte ciphertext, **344 characters** | Short enough to paste into WhatsApp. Whitespace and line breaks added by chat apps are ignored when decrypting. |
| Who holds which key | The admin's **public** key is stored in `public_keys`. The **private** key is generated on the server, sent once as a `.pem` download (`Cache-Control: no-store`), and never written to the database, logs or session. | Anyone who reads the WhatsApp message, or a stolen database dump, gets only ciphertext they can't open. |

Functions (`app/crypto/asym.py`):

- `generate_keypair() -> (private_pem, public_pem)`
- `encrypt_key(public_pem, K) -> str` is called on the tenant's side when the key text is shown.
- `decrypt_key(private_pem, token) -> K` turns **every** failure into the same `IntegrityError`: bad base64, a malformed PEM, a public key given instead of a private key, the wrong private key, or a changed ciphertext. The admin, or an attacker, is never told which one it was. Together with OAEP, this avoids a decryption oracle.

## 3. Distribution flow

```
Admin                          Server                              Tenant
1. /admin/keypair  ---------> store public key, send private .pem once
2. /admin/access   ---------> grant = pending  ----------------->  3. sees request
                               <---------------------------------  4. approve
                               K = random 256-bit, copies encrypted with K,
                               K stored only wrapped with MASTER_KEY
                               token = RSA-OAEP(admin public key, K) --> 5. copies token,
6. paste token + choose .pem                                            sends it over WA
   /admin/access/{id}/open --> K = RSA-OAEP-decrypt(.pem, token)  (memory only)
                               verify each copy with K, show it, discard K
```

When the admin opens the documents (`POST /admin/access/{id}/open`):

1. `grants.get_admin_grant_or_404` makes sure the grant belongs to **this** admin (another admin's grant gives 404) and expires it if its time is up.
2. A grant that isn't `approved` (pending, rejected, revoked or expired) gives **403** and is audited.
3. K is decrypted in memory, then each copy is verified and opened with it. A wrong key, the wrong private key or a tampered copy all give the same **409** page and an audit row with `ok=False`.
4. The documents are shown directly in that one response: the profile as text, the KTP as an image, the agreement as an embedded PDF. K is gone after the response, so images and PDFs are sent as `data:` URIs. The response has `Cache-Control: no-store`, and its CSP allows `data:` only for images and objects on this one page. Every other page keeps `default-src 'self'`.
5. K is never put in the session, a cookie or the database, so the admin has to fill in the form again for each view. This is intentional: the access ends the moment the tenant revokes it.

## 4. Audit trail (admin steps)

| Action | When | `ok` |
|---|---|---|
| `create_keypair` | Key pair created or replaced (`detail="replaced"`) | true |
| `request_access` | Admin sends a request (logged in `grants.create_request`) | true |
| `open_shared` | Documents shown; `detail` lists the document kinds | true |
| `open_shared` | Grant not active, input too large, or the key/integrity check failed | **false** |

The audit log never contains K, the key text, the private key or personal data. It only records
the grant id, the document kinds and a fixed reason.

## 5. Tests

| Test | Checks |
|---|---|
| `tests/crypto/test_asym.py` (11) | Round trip, 2048-bit size, OAEP gives a different ciphertext each time, line-wrapped text still opens, and 7 failure cases (wrong key, tampered, not base64, truncated, public key used as private, broken PEM, empty), all with the same `IntegrityError` message |
| `tests/web/test_grant_admin_flow.py` (8) | Only the public key is stored. A request without a key pair is refused. The full flow works (request, tenant approves, admin pastes the key text from the tenant's page, documents shown, `no-store`, audited). A wrong private key and a tampered key text each give 409 with `ok=False`. Revoked and pending grants give 403. Another admin's grant gives 404. |
| Existing `test_keys.py`, `test_access.py` | Unchanged and still passing: `unwrap_dek` refuses an admin for everything except the room video. Grants never give the admin the tenant's DEK. |

## 6. Limitations

- **This protects the channel, not a compromised server.** The server keeps K wrapped with `MASTER_KEY` so the tenant can show the key text again. Someone with both the database and `MASTER_KEY` can recover K without the admin's private key. RSA protects K on WhatsApp or email and in a database dump without `.env`.
- **The public key is trusted as given.** The tenant's side uses whatever public key is stored for the admin, with no certificate or fingerprint check. A server attacker could swap in their own public key. With more time: show the key's fingerprint on both sides so it can be compared in person.
- **The private key is generated on the server** and downloaded as an unencrypted PEM file. It is only in memory for that one response, but generating it in the browser (WebCrypto) would mean the server never sees it. The file should also be protected with a passphrase.
- **Replacing the key pair** makes key texts already sent for the old key useless. The tenant has to open "Show key" again, which re-encrypts K with the new public key.
- **Large agreements** are embedded as base64 in the page, which makes the response about 33% bigger. That's fine for the KTP and PDFs we accept, but not for video. Video is excluded from grants because the admin already has a separate route for it.
