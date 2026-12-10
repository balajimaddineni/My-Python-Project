# TrustVault

TrustVault is a self-hosted document-sharing demo. The Python standard-library
HTTP server renders the UI and enforces authentication, authorization,
revocation, and audit checks on the server. It has no Node.js or npm
dependencies.

## Run locally

Requires Python 3.9 or later:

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

## Access model and security gates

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

## Configuration and data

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

- `app.py` — HTTP routes, sessions, permissions, file handling, audit checks
- `migrations/` — ordered SQLite schema migrations
- `tests/test_security.py` — HTTP-level access-control and tamper tests
- `THREATS.md` — threat model and test mapping
- `PROMPTS.md` — AI prompt and contribution record
- `DEMO.md` — manual acceptance demo
