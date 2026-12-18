# Project ownership verification

Project registration and authorization attestation are not proof of control. Z-yron
uses a separate, time-limited proof-of-control challenge before marking a project
verified.

## GitHub repository proof

1. Create a challenge in the authenticated project context.
2. Add the exact line `zyron-ownership=<challenge>` to
   `.well-known/zyron-ownership.txt` on the repository's default branch.
3. Request verification. Z-yron reads repository metadata from the fixed GitHub API
   host and the challenge file from the fixed GitHub Contents API.
4. The challenge is single-use and expires after 30 minutes.

Only canonical HTTPS `github.com/owner/repository` URLs are accepted. This initial
implementation verifies public repositories; private repository OAuth integration
is a separate follow-up and no personal access token is requested or stored.

## Domain proof

1. Create a challenge for a domain already present in the project's authorized targets.
2. Publish a TXT record at `_zyron-verification.<domain>` with value
   `zyron-ownership=<challenge>`.
3. Request verification. DNS is queried through the fixed Google DNS-over-HTTPS
   endpoint; arbitrary user-supplied URLs are never fetched.

## Security boundaries

- Challenges are generated with cryptographically secure randomness.
- Only SHA-256 digests are persisted; plaintext challenges are returned once.
- Verification is bound to the authenticated project owner and exact resource.
- Expired challenges cannot verify a project.
- Proof-of-control does not grant authorization to scan additional targets.
- A verified repository/domain does not automatically authorize destructive tests.


## Required migration order

After migrations 001–005, apply both new migrations in order:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/006_project_ownership.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/007_scope_project_binding.sql
```

Scope creation requires a verified project and only accepts target origins already
registered on that project. Scope snapshots are stored with the authenticated owner
and project ID. Reads and scan enqueue operations are owner-scoped; older snapshots
without an owner binding fail closed and must be recreated.
