# Assignment 3: Signing service, user flow, verification UI, and legal aspects (Ajil)

Section for the Assignment 3 report. Covers `app/services/signatures.py`,
`app/routes/signatures.py`, tenant and owner UI/route updates in `app/routes/tenant.py`,
`app/routes/owner.py`, `app/templates/tenant/signing_key.html`,
`app/templates/tenant/documents.html`, `app/templates/owner/_tenant_detail.html`,
`app/templates/verify.html`, `app/templates/base.html`, and `tests/web/test_sign_flow.py`.

## 1. Problem

Embedding a cryptographic signature inside a PDF (`pdfsign.py`), issuing certificates
(`certs.py`), and verifying CMS structures (`pdfverify.py`) only become usable when tenants,
owners, and admins have a safe web workflow around them:

- Tenants need a way to generate an RSA-2048 signing key pair (separate from Assignment 2's admin
  key-sharing key pair), download the private key once, and sign PDFs (`agreement`, or `ktp` when
  uploaded as a PDF) without the server ever storing the private key.
- Signature status must be computed **on the fly** whenever a document page is opened (never
  cached as a stale boolean flag in the database).
- Owners must see the signature status on the tenant detail view, and any logged-in user must be
  able to verify an arbitrary PDF via `/verify` or download the root CA certificate via `/ca.crt`.
- Error messages must not leak internal cryptographic failure details to the browser, while every
  key creation, signing attempt, and verification writes an audit entry without personal data.

## 2. User flow & verification statuses

```
TENANT                                  SERVER                                  OWNER / VERIFIER
1. GET/POST /account/signing-key  ----> certs.issue_signing_identity(email)
   (downloads .pem once, no-store)      stores cert_pem + serial in signing_certs
                                        marks prior cert replaced_at (kept for old PDFs)

2. POST /tenant/documents/{kind}  ----> encrypts PDF with 3 ciphers -> status: "Belum ditandatangani"

3. POST /tenant/documents/{kind}/sign
   (uploads .pem in memory)       ----> checks cert_matches_key(cert_pem, .pem)
                                        decrypts PDF via tenant session (vault.load_bytes)
                                        calls pdfsign.sign_pdf(...)
                                        re-encrypts signed PDF via vault.store_bytes
                                        discards .pem from memory

4. GET /tenant/documents          ----> decrypts PDF, runs verify_pdf + status_for -> "Valid"
5. GET /owner/tenants/{id}        ----> same on-demand check for PDFs -> badge "Valid"
6. POST /verify (any logged-in)   ----> verify_pdf in memory (max 10 MB, never saved) -> status badge
```

`signatures.status_for(db, subject, check)` maps every `SigCheck` to one of four fixed statuses:

| Internal status | UI badge | Meaning |
|---|---|---|
| `valid` | **Valid** | `intact=True`, `covers_whole_file=True`, issued by KosanKu Demo CA, and certificate matches `signing_certs` (for the tenant, or any registered tenant on `/verify`) |
| `invalid` | **Tidak valid** | Hash mismatch, RSA verification failed, or bytes modified/appended after signing |
| `unknown_signer` | **Penanda tangan tidak dikenal** | Mathematically intact, but certificate is not from KosanKu Demo CA or not owned by the expected tenant |
| `unsigned` | **Belum ditandatangani** | No `/Sig` signature dictionary found in the PDF |

## 3. Implementation (`services/signatures.py` and routes)

| File | Responsibility |
|---|---|
| `app/services/signatures.py` | `create_signing_key`, `status_for`, `sign_item`, `inspect_item`, `verify_uploaded_pdf`. Keeps older `SigningCert` rows with `replaced_at` when rotating keys so older signed PDFs remain valid. |
| `app/routes/signatures.py` | `GET/POST /account/signing-key` (`Role.tenant` only, `Cache-Control: no-store` on `.pem` download), `GET /ca.crt` (logged-in users), `GET/POST /verify` (logged-in users, 10 MB cap, in-memory only). |
| `app/routes/tenant.py` & `documents.html` | Evaluates `inspect_item` on page load, displays signature badges on PDFs, and handles `POST /tenant/documents/{kind}/sign` with a 16 KB PEM cap and fixed error message on rejection. |
| `app/routes/owner.py` & `_tenant_detail.html` | Computes `inspect_item` using the owner's authorized session and displays the signature badge on PDF documents in both `/owner/tenants` and `/owner/tenants/{id}`. |
| `app/main.py` & `base.html` | Registers `signatures.router` and adds navigation links (`Signing key` for tenants, `Verify PDF` for all logged-in roles). |

### Audit trail

| Action | Trigger | `ok` | `detail` (fixed text, no personal data) |
|---|---|---|---|
| `create_signing_key` | Tenant generates or replaces signing key | `True` | `""` or `"replaced"` |
| `sign_document` | Tenant signs `agreement` or PDF `ktp` | `True` / `False` | `<kind>` or `<kind>: rejected` / `<kind>: invalid key` |
| `verify_document` | Any logged-in user submits PDF on `/verify` | `True` if `valid`, else `False` | `valid`, `invalid`, `unknown_signer`, or `unsigned` |

## 4. Legal analysis (UU ITE & PP No. 71/2019)

Indonesia's electronic signature framework is governed by **UU No. 11 Tahun 2008 tentang Informasi dan Transaksi Elektronik (UU ITE)** (as amended by UU No. 19/2016 and UU No. 1/2024) and **PP No. 71 Tahun 2019 tentang Penyelenggaraan Sistem dan Transaksi Elektronik (PP PSTE)**:

### A. Validity requirements under UU ITE Pasal 11 ayat (1) (and PP 71/2019 Pasal 59 ayat (3))

Under **Pasal 11 ayat (1) UU ITE**, an electronic signature has lawful legal force and effect if it satisfies six conditions, which map directly to KosanKu's design:

| Legal requirement (Pasal 11 ayat (1) UU ITE) | How KosanKu implements it |
|---|---|
| **1. Data pembuatan terkait hanya kepada penanda tangan** *(butir a)* | Each tenant gets a unique RSA-2048 key pair and X.509 certificate binding their account email (`CN` & `subjectAltName`), recorded in `signing_certs`. |
| **2. Data pembuatan berada dalam kuasa penanda tangan saat penandatanganan** *(butir b)* | The private key `.pem` is downloaded once (`no-store`), never persisted in DB/logs/sessions, and must be explicitly supplied by the tenant on each signing request. |
| **3. Perubahan terhadap tanda tangan dapat diketahui** *(butir c)* | Modifying `/Contents` or padding invalidates the CMS DER check or `pkcs1_15` RSA signature (`Tidak valid`). |
| **4. Perubahan terhadap informasi elektronik dapat diketahui** *(butir d)* | `/ByteRange` covers the entire PDF except `/Contents`; any 1-byte edit or trailing append breaks SHA-256 `messageDigest` or `covers_whole_file` (`Tidak valid`). |
| **5. Terdapat cara untuk mengidentifikasi penanda tangan** *(butir e)* | The embedded CMS carries the X.509 certificate, verified against KosanKu Demo CA and `signing_certs` (`Valid` displays the signer email on `/verify`). |
| **6. Terdapat cara untuk menunjukkan persetujuan penanda tangan** *(butir f)* | Signing is an explicit, optional post-upload action (`POST /tenant/documents/{kind}/sign`) triggered by the tenant with their `.pem` file. |

### B. Certified vs. uncertified electronic signatures (PP No. 71/2019 Pasal 60)

**Pasal 60 ayat (2) PP No. 71/2019** distinguishes two categories of electronic signatures:

1. **Tanda Tangan Elektronik Tersertifikasi (Pasal 60 ayat (3)):** must meet **Pasal 59 ayat (3)**, use an electronic certificate issued by an Indonesian **Penyelenggara Sertifikasi Elektronik (PSrE)** recognized/registered under the ministry (Komdigi/Kominfo), and use a certified signature-creation device. It carries the strongest evidentiary weight and non-repudiation presumption in court.
2. **Tanda Tangan Elektronik Tidak Tersertifikasi (Pasal 60 ayat (4)):** created **without** using an official Indonesian PSrE. It remains legally recognized if it satisfies **Pasal 11 UU ITE**, but carries weaker evidentiary weight in a dispute because no independent accredited third party vouches for identity verification.

**Position of KosanKu Demo CA:** Although KosanKu implements full cryptographic integrity, X.509 binding, and PAdES embedding, our certificates are issued by a self-managed **KosanKu Demo CA** rather than an accredited PSrE. Therefore, under **PP No. 71/2019 Pasal 60 ayat (4)**, KosanKu's signatures are legally classified as **tanda tangan elektronik tidak tersertifikasi**. Moving to production with high-value lease agreements would require integrating an accredited Indonesian PSrE (plus RFC 3161 trusted timestamps).

## 5. Tests (`tests/web/test_sign_flow.py`)

| Test | Checks |
|---|---|
| `test_signing_key_stores_only_cert_and_no_store` | Generates key pair on `/account/signing-key`, verifies `Cache-Control: no-store` and attachment header, confirms only `cert_pem` (no private key) is stored in `signing_certs`, verifies `create_signing_key` audit row, and confirms non-tenants receive `403`. |
| `test_full_sign_download_owner_badge_and_verify` | Uploads `agreement`, checks initial `Belum ditandatangani` badge, signs with tenant `.pem`, checks `Valid` badge, verifies downloaded PDF contains `/ByteRange`, verifies owner sees `Valid` on `/owner/tenants/{id}` and `/owner/tenants`, verifies `/verify` returns `Valid` (with signer email) and `Tidak valid` after a 1-byte tamper, and confirms audit rows (`sign_document` `ok=True`, `verify_document` `ok=False`). |
| `test_wrong_tenant_key_rejected_and_reupload_resets_status` | Refuses another tenant's `.pem` (`sign_document` `ok=False`, status remains `Belum ditandatangani`), succeeds with own `.pem`, and resets status to `Belum ditandatangani` after re-uploading a new PDF. |
| `test_key_replacement_preserves_old_signature_and_signs_ktp_pdf` | Signs PDF `ktp`, replaces signing key, confirms old `SigningCert` row receives `replaced_at`, and verifies previously signed `ktp` remains `Valid`. |
| `test_unknown_signer_and_admin_isolation` | Verifies admin still cannot access tenant agreements (`404` route / `PermissionError` in `unwrap_dek`), `/ca.crt` serves the CA certificate, `/verify` returns `Belum ditandatangani` and `Penanda tangan tidak dikenal` (for a rogue CA), rejects empty/oversized uploads (`400`/`413`), and redirects unauthenticated requests (`303`). |

## 6. Limitations

- **Server-side signing step:** Because the tenant uploads their `.pem` to `POST /tenant/documents/{kind}/sign`, the private key briefly passes through server memory during that single request (it is never stored). Client-side hashing/signing (e.g., WebCrypto) would prevent the server from ever seeing the key.
- **No accredited PSrE or TSA:** KosanKu Demo CA is private to the application, and `/M` timestamps come from the app server clock rather than an RFC 3161 Time Stamping Authority.
- **On-demand decryption cost:** Verifying PDFs when `/tenant/documents` or `/owner/tenants` opens reads and decrypts each PDF (bounded by the 10 MB agreement limit). Caching should only be considered if document counts per owner grow substantially.
