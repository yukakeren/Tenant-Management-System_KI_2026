# Assignment 3: Embedding the signature in the PDF (Ata)

Section for the Assignment 3 report. Covers `app/crypto/pdfsign.py` and
`tests/crypto/test_pdfsign.py`.

## 1. Problem

The signature must live **inside** the PDF, not in our database, so that the file still proves
who signed it after it's downloaded, emailed or opened in another program. And it has to use the
standard PDF signature format; otherwise Adobe and Okular can't check it (the extra mark).

## 2. Design: PAdES baseline B-B with an incremental update

| Choice | Decision | Why |
|---|---|---|
| Format | `/Filter /Adobe.PPKLite`, `/SubFilter /ETSI.CAdES.detached` (PAdES, ETSI EN 319 142-1) | The current standard for PDF signatures. Adobe, Okular/poppler and pyHanko all verify it. |
| Signature container | CMS SignedData (RFC 5652), detached. The content is the PDF bytes themselves. | Required by that SubFilter. It carries the signer's certificate, so a reader can check the signature without our server. |
| Algorithm | SHA-256 and RSA-2048 PKCS#1 v1.5 (`sha256WithRSAEncryption`) | Matches the certificates Naura's CA issues, and every reader supports it. |
| Signed attributes | `contentType`, `messageDigest`, `signingCertificateV2` | PAdES B-B requires these. `signingCertificateV2` binds the exact certificate (its SHA-256 hash), so the certificate can't be swapped for another one with the same key. |
| Signing time | In the signature dictionary's `/M`, **not** a CMS `signingTime` attribute | PAdES baseline forbids the `signingTime` attribute. It is not proof of time either way; only a timestamp authority (PAdES B-T) gives that. |
| Writing | **Incremental update**: append only | The original bytes stay identical. Earlier content, any earlier signatures, and the original xref remain valid. |
| Library use | PyCryptodome: SHA-256 and the RSA signature. pypdf: read and serialize PDF objects. asn1crypto: DER encoding. | Follows the assignment rule: libraries only for key generation, hashing and encryption. Choosing the byte range, building the CMS and embedding it is our own code. |

## 3. How `sign_pdf` works

```
original.pdf  |  appended incremental update
--------------+--------------------------------------------------------------------------
%PDF-1.4 ...  |  N   0 obj  << /Type /Sig /ByteRange [0 a b c] /Contents <hex …> /M … >>
...           |  N+1 0 obj  << /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /V N 0 R … >>
%%EOF         |  page obj   (same number, /Annots + widget)
              |  catalog    (same number, /AcroForm /Fields [... widget] /SigFlags 3)
              |  xref / trailer /Prev <old xref>   startxref   %%EOF
               <--------- ByteRange part 1 ---------->[ /Contents hole ]<-- part 2 -->
```

1. **Check the inputs.** The private key must match the certificate (`certs.cert_matches_key`). PDFs that are unreadable, encrypted or already signed are refused with a `ValueError`.
2. **Append the update.** New objects get numbers from the old `/Size`. The first page and the catalog (or a separate `/AcroForm` object) are rewritten under their **same** object numbers, so the new xref replaces them. Existing annotations and form fields are kept. If the original uses an **xref stream** (PDF 1.5+), the update writes an xref stream too, because readers reject mixing the two styles.
3. **Reserve the hole.** `/Contents` is written as 16 KB of hex zeros (`<000…>`), and `/ByteRange` as a fixed-width placeholder. Once the file length is known, the placeholder is overwritten with `[0 a b c]`, padded to the same width, so no offset moves.
4. **Hash.** SHA-256 over `bytes[0:a] + bytes[b:b+c]`, which is the whole file except the hole, including the trailer and `%%EOF`. Adding even one byte after signing is detected, because the byte range no longer reaches the end of the file.
5. **Sign.** The signed attributes are DER-encoded as a `SET OF` (RFC 5652 §5.4), hashed with SHA-256, and signed with RSA PKCS#1 v1.5. Then the SignerInfo and SignedData (with the certificate) are built, and the DER is hex-encoded into the hole (about 1.5 KB of the 16 KB).

## 4. Third-party verificator

| Verifier | Without trusting our CA | After trusting KosanKu Demo CA |
|---|---|---|
| **pyHanko** (independent Python library, used in the tests) | intact, valid, coverage `ENTIRE_FILE`, not trusted | intact, valid, **trusted**, coverage `ENTIRE_FILE` |
| **[Adobe Acrobat Reader](https://www.esign.ai/)** | ![](image.png) |

## 5. Tests (`tests/crypto/test_pdfsign.py`, 17)

| Test | Checks |
|---|---|
| Structure | The output starts with the exact original bytes and ends with `%%EOF`. `/ByteRange` starts at 0 and reaches the end of the file. The hole is exactly the `<…>` of `/Contents`. pypdf sees one `/Sig` field. |
| pyHanko | Valid, intact, whole-file coverage, and trusted with our CA as root. Without the CA: intact but not trusted. |
| Other PDF layouts | An xref-stream PDF (signed with an xref stream). A page with an existing annotation and an `/AcroForm` that is a separate object: both are kept and still verify. |
| poppler | `pdfsig` says "Signature is Valid" and "Total document signed" (skipped if not installed) |
| Tampering | One bit flipped before the hole, one flipped in the trailer after it, and bytes appended after `%%EOF`. pyHanko rejects all three. |
| Refusals | Another tenant's private key, an already signed PDF, an encrypted PDF, and four kinds of garbage all raise `ValueError` |

The whole module runs in about 5 seconds, because one CA and one key are shared across the tests.

## 6. Limitations

- **One signature per document.** A PDF that's already signed is refused. Countersigning (for example by the kos owner) would be another incremental update with a second field, so the format allows it, but we didn't need it.
- **No trusted timestamp (B-T) or long-term validation data (B-LT).** `/M` is the signer's claimed time. Proving when a document was signed needs an RFC 3161 timestamp authority, and checking the signature after the certificate expires needs embedded revocation data.
- **Invisible signature.** The widget has an empty rectangle, so readers show the signature in their signature panel, not as a stamp on the page.
- **The whole PDF is held in memory** while signing. That's fine for our 10 MB agreement limit.
- **The private key passes through the server** for one request. The tenant uploads the `.pem` for each signing and it's never stored, but the server could misuse it during that request. Signing in the browser (WebCrypto, hashing the byte range on the client) would avoid that.
