# Trusting the KosanKu Demo CA in Adobe Reader and Okular

KosanKu signs tenant PDFs with certificates issued by its own **KosanKu Demo CA**. PDF readers
only trust certificates from CAs on their own trust list, so before the CA is trusted a signed
PDF shows a **yellow warning** ("signature validity is unknown"). The file itself is intact; the
reader just doesn't know who issued the certificate. After the steps below the signature shows a
**green check**.

Menu names can differ slightly between versions. Take a screenshot before and after for the report.

## 1. Get the CA certificate

- From the app: open `/ca.crt` while logged in and save the file as `ca.crt`.
- Before that page exists: copy `storage/blobs/ca/ca_cert.pem` and rename the copy to `ca.crt`.

Only the **certificate** is shared. Never copy `ca_key.pem` (the CA's private key).

If a reader refuses the file, convert it to binary DER in PowerShell:

```
certutil -decode ca.crt ca.cer
```

and import `ca.cer` instead.

## 2. Adobe Acrobat Reader (Windows)

1. **Menu → Preferences** (`Ctrl+K`) → **Signatures**.
2. Under **Identities & Trusted Certificates**, click **More…**.
3. Choose **Trusted Certificates** on the left, click **Import**.
4. **Browse** to `ca.crt` (or `ca.cer`), select it, then click **Import**.
5. Back in the list, select **KosanKu Demo CA** and click **Edit Trust**.
6. Tick **Use this certificate as a trusted root**, then **OK** and close the dialogs.
7. Open a signed PDF, open the **Signatures** panel, right-click the signature and choose **Validate Signature**. It should now show a green check and "Signed by tenant…@…".

Alternative: import `ca.crt` into the Windows certificate store (double-click the file →
**Install Certificate** → **Trusted Root Certification Authorities**), then in Adobe
**Preferences → Signatures → Verification → More… → Windows Integration** tick
**Validating signatures**. Only do this on a demo machine and remove the certificate afterwards.

## 3. Okular

Okular checks signatures against an NSS certificate database (the same kind Firefox uses).

1. In Firefox: **Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import**, choose `ca.crt`, tick **Trust this CA to identify email users**, then **OK**.
2. In Okular: **Settings → Configure Backends → PDF → Signatures**, set the certificate database to that Firefox profile.
3. Reopen the signed PDF and check the signature panel.

## 4. Remove the trust after the demo

The Demo CA is not a real authority. Remove it when you are done:
Adobe **Trusted Certificates → select KosanKu Demo CA → Remove**, and in Firefox
**Authorities → KosanKu Demo CA → Delete or Distrust**.
