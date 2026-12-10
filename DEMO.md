# TrustVault acceptance demo

## Start

Local Python:

```powershell
python app.py
```

Or use Docker Compose:

```powershell
docker compose up --build
```

Visit <http://127.0.0.1:8000>.

## Owner/viewer flow

1. Create an owner account and upload a small `.txt` file. The owner dashboard
   should list it under **Owned by you**.
2. In a separate browser profile, create a viewer account. Return to the
   owner's dashboard and share the document with the viewer's registered email
   using **View**.
3. Sign in as the viewer. The document appears under **Shared with you**.
   **View** succeeds; there is no download button. A direct request to
   `/doc/<id>/download` should return HTTP 403.
4. As the owner, revoke the viewer. Reuse the same `/doc/<id>/view` URL from
   the viewer session. It should now return HTTP 403.
5. As the owner, open **Audit trail**. The upload, share, view, denied
   download, and revoke events should be present, and the page should report
   successful hash-chain verification.

## Negative and tamper checks

Run the automated security checks:

```powershell
python -m unittest discover -s tests -v
```

They also attempt share/revoke and audit access as a non-owner, check that an
admin audit reader does not get document-content access, and simulate changing
and truncating audit rows after disabling SQLite triggers. The audit page must
fail closed for either tampered history.

Use only disposable test data for manual demonstrations. The application
cannot recall a file already downloaded or captured by a user.
