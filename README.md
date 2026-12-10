# TrustVault

This repository contains the original Python/SQLite demo and a React +
Express/PostgreSQL application with authentication, private document upload,
sharing, and access-event audit logging.

## Run the React + Express application

Requires Node.js 20.15 or later, Docker Compose, and a Supabase project.

1. Copy `.env.example` to `.env`. Keep the local-only database credentials for
   local development; production secrets must be set in the deployment
   environment. Set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` on the API
   only. Never prefix the service-role key with `VITE_` or put it in frontend
   configuration. `APP_ORIGIN` must exactly match the browser origin.
2. Start the isolated local PostgreSQL service:

   ```powershell
   docker compose -f docker-compose.auth.yml up -d
   ```

3. In Supabase, create a **private** bucket named `trustvault-private` (or
   change `SUPABASE_STORAGE_BUCKET`) with a 20 MiB file limit and allowed MIME
   types `application/pdf`, `image/png`, and `image/jpeg`. Do not add public
   Storage read policies for this bucket. The API checks that the bucket is
   private and has a size limit and MIME restrictions at startup. Configure
   Storage CORS for the web origin if your Supabase project restricts origins.
4. Install packages, generate Prisma Client, and apply the schema:

   ```powershell
   npm install
   npm run db:migrate
   ```

5. Start the API and Vite frontend:

   ```powershell
   npm run dev
   ```

   Open <http://localhost:5173>. Vite proxies `/api` to the Express API. The
   API reads the root `.env`; do not commit it.

The API uses a PostgreSQL-backed session and rate-limit store. Session cookies
are HttpOnly and SameSite=Lax; they are Secure and use the `__Host-` prefix in
production. Local HTTP development omits Secure so the browser can persist
the cookie. Production startup requires an HTTPS `APP_ORIGIN` and a private
Supabase bucket.

Uploads use an owner-authenticated, one-object signed upload capability. The
browser receives no Supabase service key. Supabase signed upload URLs are
temporary bearer capabilities (currently valid for two hours) restricted to
one random object key; they do not grant read access. Before creating a
document record, the API rechecks ownership of the pending upload, actual byte
count, filename, and file signature. View and download requests go through the
API and check ownership or the current share permission on every request.
`VIEW_ONLY` grants cannot download, and revoked grants stop authorizing
subsequent requests immediately. The API streams file responses from the
private bucket; no storage read URL is exposed. Owners can share with
registered email addresses, update a recipient's permission, and revoke
access. Upload, share, permission-change, revoke, view, and download actions
are recorded in PostgreSQL audit events. The migration prevents direct
audit-event updates and deletes. Each event stores its outcome and only
allowlisted request metadata (HTTP method, route template, and status); request
headers, cookies, passwords, and document contents are excluded. The
authenticated audit dashboard shows events for documents you own and your own
activity, with user, document, action, and UTC date filters. There is no
application API for editing or deleting audit events.

### API integration tests

Tests use a separate disposable `trustvault_test` database and clear its tables
before each case. The test command applies migrations to that database,
so never point `TEST_DATABASE_URL` at production or a database containing
valuable data.

```powershell
$env:TEST_DATABASE_URL = "postgresql://trustvault:trustvault-local-only@localhost:5433/trustvault_test?schema=public"
npm test
```

Tests cover authentication, document upload, sharing/access, and audit flows,
including invalid signatures, oversized files, unauthenticated uploads,
permission enforcement, owner-only share controls, access denial and metadata
logging, audit immutability, document deletion, and a request that succeeds
before revocation but is denied immediately afterward. Document integration
tests use a test storage adapter; production uses the Supabase adapter.

The TypeScript/PostgreSQL test suite must pass before the upload and sharing
modules are considered verified. It has not been run in the current
environment because Node.js/npm and Docker/PostgreSQL are unavailable.

## Run the original Python demo

The files `app.py`, `migrations/`, and `tests/test_security.py` remain the
independent Python/SQLite prototype. It requires Python 3.9 or later:

```powershell
python app.py
```

Open <http://127.0.0.1:8000>, create an account, and upload a document. New
documents are private. Share with a registered colleague by email and choose
**View** or **Download**. A download grant also permits viewing.

Run the security and flow tests:

```powershell
python -m unittest discover -s tests -v
```

The tests start an isolated local HTTP server with a temporary database and
file store. They do not use or modify `trustvault-data`.

### Python demo access model and security gates

| Gate | Enforced behavior | Regression test |
| --- | --- | --- |
| G1: server-side authorization | Every content request checks the authenticated user against document ownership or the current grant. A view grant cannot download. | `test_unshared_file_and_owner_controls_are_server_enforced`; `test_download_grant_allows_both_access_modes_and_records_events` |
| G2: immediate revocation | No signed or long-lived file links are issued. The grant is checked on every request; revoked users receive 403 for previously working view and download URLs. | `test_view_grant_cannot_download_and_revocation_invalidates_old_urls` |
| G4: owner-only control | Only the owner can share or revoke. Admins can read audit trails but do not gain access to file contents or grant controls. | `test_unshared_file_and_owner_controls_are_server_enforced` |
| G5: tamper-evident audit | Update/delete triggers, a SHA-256 chain, and a persisted chain head protect the log. The application verifies the complete chain before displaying or appending events and fails closed on mismatch. | `test_audit_is_append_only_and_detects_database_tampering` |

Audit events record actor, action, document where applicable, UTC time, and
details. The log covers signup/login, failed login, upload, share, revoke,
view, download, and denied content requests. Owners can see their document
events; admins can read any document's audit trail.

The database triggers protect against changes through normal SQL operations,
and the chain/head detect ordinary row edits and truncation. This is not a
cryptographic guarantee against an operator who can rewrite the database,
schema, and stored chain head together. For independent proof, stream audit
events to a separately administered immutable log service.

### Python demo configuration and data

Configuration comes from process environment variables; `.env.example` is a
reference and is not automatically loaded.

| Variable | Default | Purpose |
| --- | --- | --- |
| `TRUSTVAULT_HOST` | `127.0.0.1` | Listening interface |
| `TRUSTVAULT_PORT` | `8000` | Listening port |
| `TRUSTVAULT_DATA_DIR` | `./trustvault-data` | Private database and uploaded files |
| `TRUSTVAULT_ADMIN_EMAIL` | unset | Email allowed to create the initial admin account |
| `TRUSTVAULT_ADMIN_BOOTSTRAP_PASSWORD` | unset | Secret required to create that account |
| `TRUSTVAULT_COOKIE_SECURE` | unset | Set to `1` when requests arrive over HTTPS |

Set both admin variables before creating the admin account. The admin setup
key is separate from the account password. Admins can inspect audit trails but
cannot open documents unless they also receive a normal share grant.

Schema migrations are in `migrations/` and are applied on startup using
SQLite's `user_version`. Back up the database and `files/` directory together.
Uploaded files are stored under random server-side names, limited to 20 MB,
and are not encrypted by the app. Protect the data directory with OS
permissions and encrypted storage.

## Demo deployment

Docker and Docker Compose are optional for a local demo:

```powershell
docker compose up --build
```

The compose file binds the demo to `127.0.0.1:8000` and stores data in a named
volume. See [DEMO.md](./DEMO.md) for a repeatable owner/viewer/revocation demo.

The built-in server is for local evaluation, not an internet-facing
production service. For deployment, use a maintained production HTTP server,
TLS termination, `TRUSTVAULT_COOKIE_SECURE=1`, restricted host access, backup
and restore procedures, verified user identities, login rate limiting, and an
independently administered audit sink. Email addresses are not verified by
this demo; verify a colleague's identity out of band before sharing
confidential documents. A user who has already received a document can keep a
copy; revocation blocks future requests but cannot erase downloaded or
captured content.

## Project map

- `apps/api/` — Express auth/document endpoints, storage adapter and tests
- `apps/web/` — React auth forms, protected route, upload, sharing, and audit UI
- `prisma/` — PostgreSQL schema and migrations
- `docker-compose.auth.yml` — local PostgreSQL for the React/Express module
- `app.py` — HTTP routes, sessions, permissions, file handling, audit checks
- `migrations/` — ordered SQLite schema migrations
- `tests/test_security.py` — HTTP-level access-control and tamper tests
- `THREATS.md` — threat model and test mapping
- `PROMPTS.md` — AI prompt and contribution record
- `DEMO.md` — manual acceptance demo
