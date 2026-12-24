# Phase 01 — Repository Cleanup & Architecture Alignment

Audit date: 2026-12-25  
Audit base: `main` at `0a06d047299fc0c6eede0c41b14efa424659e62f`

## Outcome

This audit resolves the pull-request dependency graph and records a safe merge sequence. It deliberately does not bulk-merge old branches: the root PRs were created against older versions of `main`, several are non-mergeable, and the repository has no automatic branch-update setting. Merging their stale branch tips directly would risk reintroducing old snapshots or conflicts.

## Repository snapshot

- Default branch: `main`.
- Open pull requests: **43**, all currently marked Draft.
- Existing branches before this audit branch: **57**.
- Branches with an open PR as their head: **43**.
- Additional branches without an open PR head: **13** (listed below).
- Branch protection: the inspected branch list reports these branches as unprotected.
- Automatic PR branch update: disabled at repository level.

The audit branch itself is not included in the 57-branch baseline.

## Pull-request dependency graph

### A. Quality and regression batch

```text
#7 fix(quality) ──► #8–#40 regression / test PRs
```

- #7 (`fix/ruff-modernization-two-findings`) is the root.
- #8–#40 target that root branch, not `main`.
- Safe order: rebase/replay the root change onto current `main`, validate and merge it, then retarget or consolidate the child tests against `main`.
- Do not merge the 33 child PRs independently before the root. Prefer consolidating the small regression-only PRs into a single reviewed batch after checking for duplicate test files and overlapping edits.

### B. Agent Hub and MCP

```text
#1 agent-hub runtime audit
  └─ #2 authenticated MCP STDIO
       ├─ #3 MCP client setup documentation
       └─ #4 authenticated Streamable HTTP
            └─ #5 OAuth 2.1 multi-tenant MCP resource-server support
```

- Merge/replay order: #1 → #2 → (#3 and #4) → #5.
- #3 and #4 are sibling branches based on #2; #5 depends on #4.
- Preserve the PRs' stated trust boundaries. In particular, the OAuth PR describes Z-yron as a resource server, not an authorization server.

### C. Project ownership and scope

```text
#41 project ownership + immutable scope
  └─ #42 Phase 2 architecture documentation
```

- Merge/replay order: #41 → #42.
- #42 explicitly depends on #41 and must not be merged first.

### D. Independent roots

- #10 — auth rate-limit expiry fix; base is `main`.
- #44 — complete web frontend redesign; base is `main`.
- These are independent by declared base, but still require current-main conflict resolution, CI, and product review before merge.

## Stale-base / mergeability findings

At audit time, GitHub reported the following root PRs as non-mergeable:

| PR | Head branch | Base | GitHub mergeable |
|---|---|---|---|
| #1 | `fix/agent-hub-runtime-audit` | `main` | false |
| #7 | `fix/ruff-modernization-two-findings` | `main` | false |
| #10 | `fix/auth-rate-limit-ttl` | `main` | false |
| #41 | `feature/phase1-ownership-scope-hardening` | `main` | false |
| #44 | `design/zyron-liquid-glass-command-center` | `main` | false |

The other PRs that target these roots may show as mergeable against their parent feature branch; that does **not** mean they are ready to merge into `main`. Rebase/replay each root onto the current `main` SHA, rerun tests, and re-evaluate its children after the root lands.

## Branch cleanup candidates

These 13 branches had no matching open PR head in the audit snapshot:

- `agent-hub-completion`
- `backend-rag-hardening`
- `design/zyron-scroll-fibre-experience`
- `feat/advanced-runtime-validation`
- `feat/controlled-assessment-engine`
- `feat/full-web-assessment-pipeline`
- `fix/architecture-coherence-foundation`
- `rag-evaluation-metrics`
- `rag-retrieval-evaluation`
- `runtime-validation-core`
- `security-engine-completion`
- `security-engine-runtime-posture`
- `security-runtime-integrations`

These are **orphaned from the open-PR graph**, not automatically proven disposable. Some may contain unmerged implementation work. Before deletion, compare each head with current `main`, confirm whether its changes landed elsewhere, and preserve any unique commits in a replacement PR or tag. No branch is deleted by this audit.

## Architecture alignment rules

The repository is treated as a modular monolith with explicit runtime process boundaries:

1. **Control plane:** identity, RBAC, project ownership, authorization attestations, immutable scope, policy decisions and audit records.
2. **Application/domain layer:** shared typed services and contracts; transports must not duplicate business rules.
3. **Execution plane:** durable scan/outbox and RAG workers; untrusted tools must run through the isolated sandbox boundary before production execution is claimed.
4. **Persistence:** PostgreSQL is durable source of truth; Redis is ephemeral coordination/cache only.
5. **Trust:** agent/model/tool output is untrusted input. Deterministic server policy controls scope and permissions. Findings remain potential until trusted independent verification exists.
6. **Adapters:** REST, MCP, CLI and web UI are transport/adaptor surfaces over shared application contracts.
7. **Capability truth:** a catalogue entry, UI card, adapter contract or branch name is not proof of a runnable scanner or production-ready integration.

### Current runtime status (not target-state claims)

- The API, PostgreSQL persistence/migrations, authentication/RBAC, project/scope APIs, scan queue/worker path, RAG ingestion/retrieval and Agent Hub contracts exist to varying degrees.
- The planner's operational scanner is passive HTTP metadata inspection. Advanced evidence APIs ingest observations; they do not themselves generate exploit traffic.
- Sandbox worker deployment is opt-in and the normal scan executor is not yet dispatching all scanner work through it.
- Authenticated independent collector signatures, active DAST adapters and complete controlled-staging end-to-end coverage remain incomplete.
- The frontend does not yet expose the complete project-attestation → staging-scope → advanced-evidence lifecycle.
- Therefore Z-yron remains under active development and is not production-ready.

## Required merge gate for every PR

- Base is current `main`, unless the PR is explicitly documented as a dependency child.
- Dependency parent is already merged.
- PR is not Draft and its scope is reviewed.
- Python: `uv run pytest -q` and `uv run ruff check .`.
- Web changes: `npm ci`, `npm run lint`, and `npm run build` from `apps/web`.
- Database changes: migration ordering and PostgreSQL migration tests pass.
- CI is green; external deployment-provider failures are reported separately and never represented as application CI success.
- PR description states what is implemented, what is only a contract/scaffold, and what remains unverified.

## Cleanup execution note

This audit records all known open-PR dependencies and candidate orphan branches. The available repository actions in this run support branch creation and ref updates but do not expose a branch-delete operation. Consequently, destructive branch deletion is intentionally deferred rather than simulating cleanup by moving branch refs or deleting potentially unique work. The next cleanup action must use GitHub's branch-delete operation after the orphan-branch reachability review.

## Phase status

- [x] Enumerate open Draft PRs and their head/base relationships.
- [x] Resolve and document the merge dependency order.
- [x] Identify non-mergeable root PRs and stale-base remediation.
- [x] Align repository status language and architecture boundaries with current runtime behavior.
- [x] Identify orphaned branch candidates.
- [ ] Replay and merge every feature chain after conflict resolution and CI.
- [ ] Delete only confirmed redundant orphan branches.
