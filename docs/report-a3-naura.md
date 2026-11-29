# Assignment 3: PKI, CA and signing certificates (Naura)

Section for the Assignment 3 report. Covers `app/crypto/certs.py`, `tests/crypto/test_certs.py`
and the guide `docs/trust-ca-adobe.md`.

## 1. Problem

A digital signature only proves that *some* private key signed the PDF. To show *who* signed it,
the signer's public key must be bound to their identity by someone the verifier trusts. That
binding is an **X.509 certificate**, signed by a **certificate authority (CA)**. KosanKu needs:

- a CA that issues each tenant a signing certificate tied to their email,
- a way to check that a certificate really came from that CA and is still valid,
- a way to check that the private key a tenant uploads belongs to their certificate,
- certificates that third-party readers (Adobe, Okular) can verify once the CA is trusted.

## 2. Design: a small private CA

| Choice | Decision | Why |
|---|---|---|
| CA | **KosanKu Demo CA**, a self-signed root created automatically the first time it is needed | A real CA is out of scope for a course project (see section 6). One root is enough: there are no intermediate CAs to manage. |
| Keys | RSA-2048 for the CA and for tenants, generated with PyCryptodome | Same size as Assignment 2 and accepted by Adobe. 2048 bits is about 112-bit security. |
| Signature algorithm | `sha256WithRSAEncryption` (RSASSA-PKCS1-v1_5, SHA-256) | The most widely supported choice in PDF readers. |
| CA certificate | `basicConstraints CA=true, pathLen=0`, `keyUsage keyCertSign, cRLSign`, valid 5 years | It may only sign tenant certificates, not other CAs. |
| Tenant certificate | Subject `CN=<email>`, email in `subjectAltName`, `basicConstraints CA=false`, `keyUsage digitalSignature, nonRepudiation`, valid 1 year, random 127-bit serial, authority key identifier pointing to the CA | `nonRepudiation` marks the key for signing documents. The key identifiers help readers build the chain. A random serial makes every certificate unique. |
| Libraries | PyCryptodome generates keys, hashes and makes/checks RSA signatures. `asn1crypto` only encodes and parses the DER structure | Follows the assignment rule: a library is used for key pairs and hashing, the certificate building and checking logic is ours. |

## 3. Protecting the CA private key

The CA private key is the most valuable secret in Assignment 3: whoever holds it can issue a
certificate for any email and forge a "valid" signature.

- Stored in `<STORAGE_DIR>/ca/ca_key.pem` as **encrypted PKCS#8** (scrypt + AES-256-CBC).
- The passphrase is not typed by anyone. It is **derived from `MASTER_KEY`** with HKDF-SHA256 (`info = "kosanku/ca-key/v1"`), so a copy of the storage folder without `.env` is useless. This is the same idea as wrapping DEKs (Assignment 1) and grant keys (Assignment 2).
- The file is created with permission `600` on Linux/macOS, inside `storage/`, which is in `.gitignore`.
- Both CA files are written to a temporary folder and moved into place in one step, so a crash or two requests at the same time cannot leave a half-written or second CA.
- Tenant private keys are never stored: `issue_signing_identity` returns the key once and only the certificate is kept.

## 4. Functions (`app/crypto/certs.py`)

| Function | Does |
|---|---|
| `load_or_create_ca()` | Returns the CA key and certificate, creating them on first use. Refuses to run if the key and certificate do not match. |
| `issue_signing_identity(email)` | Creates a tenant key pair and a certificate signed by the CA. Returns `(private_pem, cert_pem)`. Refuses an invalid email. |
| `cert_matches_key(cert_pem, private_pem)` | True only if the uploaded private key belongs to this certificate. A public key, another tenant's key or junk gives False. |
| `is_issued_by_ca(cert_pem, at=None)` | True only if the certificate is signed by **our** CA key (checked with RSA, not just by name), is not the CA itself, allows `digitalSignature`, and is valid at the given time. |
| `ca_cert_pem()` | The public CA certificate, for `/ca.crt` and for verifying, without decrypting the CA key. |
| `cert_info(cert_pem)` | Serial, email and validity dates, for the `signing_certs` table. |

`cert_matches_key` and `is_issued_by_ca` never raise on bad input; they return False, so a
malformed upload cannot crash a page.

## 5. Tests

| Test | Checks |
|---|---|
| `tests/crypto/test_certs.py` (20) | The CA is created once and reused. The CA key file is encrypted, unusable without the passphrase, and mode 600 on POSIX. CA and tenant certificate fields (subject, SAN, key usage, basic constraints, key identifiers, algorithm, 2048 bits, 1-year validity). Every identity gets its own key and serial. Invalid emails are refused. Other keys, public keys and junk do not match. A certificate from **another CA using exactly our CA's name** is refused. The CA certificate itself is refused. A certificate with one changed byte is refused. Expired and not-yet-valid certificates are refused. Junk never raises. An independent X.509 library (`cryptography`) verifies our chain. |
| Manual | `openssl verify -CAfile ca_cert.pem tenant.pem` returns OK. Adobe and Okular show a valid signature after the CA is trusted (see `docs/trust-ca-adobe.md`). |
| Existing tests | All Assignment 1 and 2 tests are unchanged and still pass. |

## 6. Limitations

- **Not a legally recognized CA.** In Indonesia, a certified electronic signature needs a certificate from a PSrE (*Penyelenggara Sertifikasi Elektronik*) recognized by the government. Our Demo CA proves the mechanism only; its signatures are uncertified electronic signatures. A production system would get tenant certificates from a PSrE instead.
- **Readers must be told to trust the CA.** Until then Adobe shows "validity unknown". This is expected for a private CA.
- **No revocation.** There is no CRL or OCSP. If a tenant's private key leaks, their certificate cannot be revoked; it stays valid until it expires (1 year). The app can still refuse it because verification also checks the certificate stored for that tenant.
- **The email is not verified.** The CA trusts the email of the logged-in account; it does not send a confirmation.
- **The CA key lives on the same server** as the app, protected only by `MASTER_KEY`. Someone with full server access can issue certificates. A real CA keeps its key offline or in an HSM.
- **Changing `MASTER_KEY` locks the CA key.** The CA folder must then be deleted and a new CA created, and existing signatures show as an unknown signer.
- **File permission `600` has no effect on Windows**; there the encryption of the key file is the protection.
