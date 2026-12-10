# AI prompt and contribution record

This project was developed with AI assistance. This file records the user
requests that materially shaped the implementation; it does not claim that
the prompts alone prove security or correctness.

## Product prompt

The initial request described **TrustVault** as a secure document-sharing
system and required:

> Accounts — sign up and log in. Sessions and passwords handled server-side.

> Upload — an owner uploads a document. It is private by default.

> Share — the owner grants another user view or download access to a specific
> document.

> Access — server-side checks enforce the shared permission.

> Revoke — access stops working immediately, including through an old link or
> document ID.

> Audit trail — record upload, share, revoke, view, download, and login with
> who, what, document, and time; owners/admins can read it; the app cannot edit
> or delete it.

> My documents — list documents owned by the user and shared with them.

## Evaluation prompt

The follow-up rubric emphasized tester-reachable security (G1/G2/G4),
threat-model/test alignment, end-to-end flows, an honest `PROMPTS.md`,
engineering structure/migrations/config, and deployment/demo documentation.
It made server-side authorization, immediate revocation, owner-only control,
and a tamper-evident audit trail hard gates.

## Follow-up implementation prompts

- “fix the errors”
- The user pasted PowerShell output showing that `npm install` failed because
  `npm` was not installed. The response clarified that this standard-library
  Python app has no npm dependency.
- “yes i fixed it do it now” (the app was started and its sign-in page checked)
- “yes you can start the work”
- “can you build the entire application with the following description”
- “did you built the backend”
- The user supplied the evaluation rubric and authorized building against it:
  security/test evidence, end-to-end flows, prompt disclosure, migrations,
  configuration, deployment/demo, and hard gates G1/G2/G4/G5.

## AI-assisted work and verification

AI assistance produced the initial Python/SQLite server-rendered app and then
helped add migration tracking, security tests, threat documentation, and demo
instructions in response to the rubric. The tests are executable checks, not
claims derived from code generation. Run:

```powershell
python -m unittest discover -s tests -v
```

The tests exercise the HTTP endpoints using isolated temporary storage,
including denied access, permission levels, revocation of previously working
URLs, owner/admin controls, immutable triggers, and audit-chain edit/truncation
detection.
