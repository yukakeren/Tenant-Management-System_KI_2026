# Assignment 3: PDF signature verification, signing certificates, and threat model (Melvan)

Section for the Assignment 3 report. Covers `app/models.py` (`SigningCert`), deletion cleanup
in `app/services/grants.py`, `app/crypto/pdfverify.py`, `tests/fixtures/pdf/`, and
`tests/crypto/test_pdfverify.py`.

## 1. Problem

Signing a PDF on the server only helps if the application can independently verify that:

- the PDF actually contains a valid CMS/PKCS#7 detached signature covering the **entire** file,
- not a single byte of the document or `/Contents` padding was modified after signing,
- the cryptographic verification (`SHA-256` digest + `RSASSA-PKCS1-v1_5`) is performed by our
  own code rather than trusting a database flag or delegating verification to a PDF-signing
  library,
- malformed, truncated, or hostile uploads on `/verify` never crash the server.

## 2. Signing certificate table (`app/models.py`)

Added `SigningCert` (`signing_certs` table) with a one-to-many relationship on `User`:

| Column | Type | Purpose |
|---|---|---|
| `id` | `Integer` (PK) | Row identifier |
| `user_id` | `Integer` (FK -> `users.id`) | Tenant who owns this certificate |
| `cert_pem` | `Text` | X.509 certificate PEM issued by KosanKu Demo CA |
| `serial` | `String(64)` (indexed) | Lowercase hex serial from `certs.cert_info()` (127-bit random serials overflow 64-bit SQL integers) |
| `created_at` | `DateTime(tz)` | Issuance timestamp |
| `replaced_at` | `DateTime(tz)`, nullable | Set when a tenant regenerates their key; old rows are kept so previously signed PDFs remain recognizable |

`grants.purge_for_tenant` (called from `deletion.approve`) was extended to delete all
`SigningCert` rows belonging to a deleted tenant.

## 3. Verification pipeline (`app/crypto/pdfverify.py`)

`verify_pdf(pdf: bytes) -> SigCheck` returns an immutable `SigCheck(signed, intact,
covers_whole_file, cert_pem, signed_at)` dataclass and catches all errors on bad inputs.

| Step | What it checks | Failure outcome |
|---|---|---|
| 1. PDF structure | Requires `%PDF-` header; uses `pypdf.PdfReader(..., strict=False)` (non-crypto parsing only) to scan `/AcroForm/Fields` (recursively via `/Kids`) and page `/Annots` for signed `/Sig` dictionaries, picking the outermost signature by `ByteRange` end offset. | If unparseable: returns `signed=True, intact=False` when `%PDF-` + `/ByteRange [...]` + `/Contents` exist (corrupted signed PDF), else `signed=False`. |
| 2. `ByteRange` & gap | Validates `b0 == 0`, `l0 > 0`, `b1 > l0`, `l1 > 0`, `b1 + l1 <= len(pdf)`. Sets `covers_whole_file = (b1 + l1 == len(pdf))`. Confirms raw `pdf[l0:b1]` hex-decodes to the exact bytes of `/Contents`. | Invalid bounds or mismatch sets `intact=False` / `covers_whole_file=False`. |
| 3. Strict DER framing | Computes exact ASN.1 DER TLV length (`_der_total_length`) instead of `.rstrip(b"\x00")` (so a legitimate trailing `0x00` in an RSA signature is never stripped) and requires all remaining slot bytes in `/Contents` to be `0x00`. | Any non-zero byte in `/Contents` padding or malformed DER sets `intact=False`. |
| 4. CMS `SignedData` | Parses `ContentInfo` (`asn1crypto.cms`), enforces `signed_data`, 1 `SignerInfo`, `sha256` digest, supported RSA signature algorithm, `contentType == data`, and `messageDigest == SHA256(pdf[0:l0] \|\| pdf[b1:b1+l1])`. | Any mismatch sets `intact=False`. |
| 5. Cert binding | Matches `SignerIdentifier` (`issuer_and_serial_number` or `subject_key_identifier`) in `SignedData.certificates`. If `cmsAlgorithmProtection` or `signingCertificateV2` are present, verifies algorithm consistency and the SHA-256 hash of the matched certificate DER. | Missing/swapped cert sets `intact=False`. |
| 6. RSA signature | Re-encodes `signedAttrs` from CMS implicit `[0]` (`0xA0`) to canonical DER `SET OF` (`0x31`) via `.untag().dump()`, then verifies `pkcs1_15` SHA-256 signature with PyCryptodome against the certificate's SPKI public key. | Failed RSA check sets `intact=False`. |

## 4. Threat model

| Attack vector | How `verify_pdf` + `signatures` stops it |
|---|---|
| **Tamper 1 byte inside document** | `SHA256` over `ByteRange` differs from `messageDigest` -> `intact=False` (`"Tidak valid"`). |
| **Append trailing bytes or unsigned incremental update** | `b1 + l1 < len(pdf)` -> `covers_whole_file=False` (`"Tidak valid"`). |
| **Modify `/ByteRange` array** | Either breaks `pdf[l0:b1]` vs `/Contents` match, fails `b1 + l1 == len(pdf)`, or changes the hashed slice -> `intact=False` / `covers_whole_file=False`. |
| **Modify `/Contents` CMS or padding** | Either breaks DER length / zero-padding check, `messageDigest`, or `pkcs1_15` verification -> `intact=False`. |
| **Swap certificate in CMS** | Rejected by `SignerIdentifier` match, `signingCertificateV2` SHA-256 cert hash, and RSA verification. Re-signing completely with an attacker's key & cert produces `intact=True`, which `certs.is_issued_by_ca` and `signing_certs` ownership reject as `"unknown_signer"`. |
| **Shadow / duplicate `/Contents`** | `_gap_matches_contents` binds `pypdf`'s `/Contents` directly to the raw bytes excluded by `ByteRange`. |
| **Corrupt `xref` / `startxref` on a signed PDF** | Fallback detector distinguishes `%PDF-` + `/ByteRange` + `/Contents` from arbitrary junk so corrupted signed PDFs report `signed=True, intact=False` instead of `"unsigned"`. |
| **Malformed/DoS uploads on `/verify`** | Size capped at 10 MB at upload layer; `verify_pdf` never raises on arbitrary bytes, truncated PDFs, or non-bytes. |

## 5. Tests

| Test | Checks |
|---|---|
| `tests/crypto/test_pdfverify.py` (9) | Cross-verifies `pyHanko`-signed PDFs (fixture `pyhanko_signed.pdf`, `plain.pdf`, and PDF 1.5+ `xref_stream.pdf`) issued by `certs.py`; 1-byte tamper in both `ByteRange` slices; appended trailing bytes and unsigned incremental updates; tampering CMS DER bytes and `/Contents` zero padding; tampered `/ByteRange` bounds; swapped certificate inside CMS; multi-signature PDF picking the outermost signature; unsigned PDFs and empty `/FT /Sig` fields; junk, empty, truncated, and non-bytes inputs never raising. |
| `tests/web/test_grant_access.py` | Verifies `SigningCert` history (`replaced_at`) and deletion cleanup via `grants.purge_for_tenant`. |

## 6. Limitations

- **Outermost signature only:** `verify_pdf` evaluates the last signature covering the whole file rather than returning a list of every historical signature.
- **No timestamp authority (TSA):** `signed_at` comes from the CMS `signingTime` signed attribute set at signing time, not an RFC 3161 trusted timestamp token.
- **No CRL/OCSP:** certificate revocation is enforced only at the application layer via `signing_certs` lookup and tenant deletion, not inside third-party PDF readers.
- **Third-party reader trust:** readers such as Adobe Acrobat and Okular require importing `/ca.crt` (see `docs/trust-ca-adobe.md`) before showing a green checkmark.
