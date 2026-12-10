# TrustVault threat model

## Scope and trust boundaries

Assets are user credentials and sessions, document bytes and filenames, grant
state, and the audit history. The browser is untrusted. The HTTP handler is
the authorization boundary: knowing a document ID or old URL is never enough
to read file bytes. SQLite and the private data directory are trusted to the
extent that the local host account is trusted.

The primary attacker is an authenticated user who tries to reach another
user's document, escalate a view grant to download, retain access after
revocation, change grants they do not own, or conceal actions in the audit
trail. Unauthenticated users may also try guessed document IDs and login
forms.

## Hard-gate claims and evidence

### G1 — server-side authorization

- Upload inserts a document owned by the authenticated account with no grant.
- View requests authorize only the owner or a current `view`/`download` grant.
- Download requests authorize only the owner or a current `download` grant.
- Share and revoke endpoints look up the document with both its ID and the
  authenticated `owner_id`; client-supplied IDs do not confer authority.
- File paths use random stored names and are never served as static files.
- Evidence: `test_unshared_file_and_owner_controls_are_server_enforced` and
  `test_download_grant_allows_both_access_modes_and_records_events`.

### G2 — immediate revocation

The app does not issue presigned URLs or cache document responses. It reads
current grants from SQLite for every view/download request. Revocation deletes
the grant in the database, so reusing either old URL is denied on the next
request. An already-running response or copy already obtained cannot be
recalled.

Evidence: `test_view_grant_cannot_download_and_revocation_invalidates_old_urls`
checks a working view URL, revokes the grant, and requests both old URLs again.

### G4 — owner-only control

Only the document owner can create, change, or revoke grants. A non-owner
cannot read the document audit page. An admin can inspect audit trails, but
admin role alone does not grant document-content access or grant-management
rights.

Evidence: `test_unshared_file_and_owner_controls_are_server_enforced` tries
share/revoke as a non-owner, checks audit denial, then checks that admin audit
access does not grant content access.

### G5 — tamper-evident audit

Audit entries are append-only through the app and protected by SQLite
update/delete triggers. Each entry hashes the previous entry; a separate
stored chain head detects tail truncation. The application verifies the full
chain before showing a trail or appending another entry and returns an error
instead of presenting a broken trail as valid.

Evidence: `test_audit_is_append_only_and_detects_database_tampering` checks
normal update/delete rejection, then simulates a database operator disabling
triggers and editing/truncating rows. The audit page fails closed, and the
test restores its isolated fixture afterward.

The chain head is stored in the same SQLite database. An operator able to
rewrite the database, schema, and head can forge a replacement history. This
demo does not claim non-repudiation against the host administrator. Use a
separately administered append-only log service or signed external checkpoints
for that threat.

## Other controls

- Password hashes use PBKDF2-HMAC-SHA256 with a per-user random salt.
- Session tokens are random, stored as hashes server-side, expire after 12
  hours, and are sent in HttpOnly/SameSite cookies.
- Authenticated and pre-authentication forms use CSRF tokens.
- User-controlled HTML is escaped; uploads have a 20 MB cap and cannot choose
  a filesystem path.
- Document responses use `no-store` and `nosniff`.

## Residual risks and out of scope

- Email ownership is not verified. A user can register an address they do not
  own; establish identity out of band before granting confidential access.
- The default server binds to loopback and is for local evaluation. It does
  not provide TLS, production-grade request handling, login rate limiting, or
  denial-of-service protection.
- Files are not app-encrypted at rest. Host compromise, malicious host
  administrators, stolen credentials, phishing, and backups outside the
  protected data directory are outside the app's guarantees.
- Revocation blocks future requests but cannot erase content already viewed,
  copied, screenshotted, or downloaded.
- Audit checks are integrity/tamper-evidence checks, not an external trusted
  timestamp or proof that the host operator did not replace the entire store.

## Test command

Run `python -m unittest discover -s tests -v`. The suite uses a temporary
database and local HTTP server; it does not touch the configured user data
directory.
