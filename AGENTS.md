# AGENTS.md: nstp-transport-core

Repository-wide instructions and ordered backlog. Baseline: `da095758` (2026-12-25).

## Mission

Finish the transport core safely and make parallel agent work predictable. This file is the source of truth for all coding agents. Claude Code agent definitions live in `.claude/agents/`.

## Current state at baseline

| Check | Result |
|---|---|
| Tests (Rust 1.91) | 51 pass |
| Clippy, `-D warnings` (Rust 1.91) | Pass |
| `cargo fmt --check` | Fails on committed code; CI currently rewrites sources before checking |
| Rust 1.75 (declared minimum) | Does not build on a fresh checkout |
| `Cargo.lock`, `LICENSE` | Missing although Cargo.toml declares MIT |

Re-check these claims before relying on them; they describe the stated baseline, not necessarily the current branch. Phase 0 validation is required before this backlog advances. Formatting output is committed by the temporary bootstrap job.

## Ground rules (all agents)

1. Scope is transport. Voice and semantic processing remain simulated unless the owner approves a separate design.
2. Keep every collection bounded. Never log tokens or nonces. Never hold a mutex across `.await`. No `unsafe`.
3. Fix bugs test-first: add a failing test, then make it pass. Never delete or weaken a test to get green.
4. One backlog item per branch and pull request. Do not push directly to `main`.
5. Before handing off, run all three:
   - `cargo fmt --all -- --check`
   - `cargo clippy --all-targets --all-features -- -D warnings`
   - `cargo test --all-targets`
6. Stop and ask the owner before changing the wire format, breaking the public API, choosing a cryptographic scheme, adding a runtime dependency, or changing the license.
7. Keep documentation honest: distinguish implemented behavior, assumptions, and roadmap items. Never claim production readiness before the threat model is reviewed.
8. Each agent owns only its assigned backlog items. Coordinate shared-file changes through small PRs and review the latest base before editing.

## Current architecture constraints

- NSTP v1 frame header is 24 bytes; preserve it.
- Session and connection registries must remain bounded.
- Authentication is based on TLS-verified certificate identity mapped to application principals; caller-provided labels are not identity.
- Identity snapshots currently have a corruption checksum, not an authenticity guarantee.
- The session token is a bearer credential delivered over the TLS-protected control stream.
- Semantic/voice payload handling remains simulated; this crate is a transport experiment, not a production voice stack.

## Backlog (ordered)

Evidence labels: **Run** = reproduced by running; **Code** = found by reading source; **Roadmap** = README roadmap.

### Phase 0 — repository hygiene (build-steward)

| ID | Task | Evidence | Done when |
|---|---|---|---|
| H1 | Format the code and remove the rewriting `cargo fmt --all` step from CI | Run | `cargo fmt --all -- --check` passes and CI rejects unformatted code |
| H2 | Raise `rust-version` to 1.85 and add a CI job for it | Run | The Rust 1.85 job passes |
| H3 | Commit `Cargo.lock`, add `LICENSE`, fix the literal `\\n` in the README feature list | Code | All three are merged |

H2 note: the dependency chain `quinn-proto 0.11.19 → rand 0.10 → chacha20 → cpufeatures 0.3` requires Rust 1.85. The library builds on 1.85. Tests also need a version-aware lockfile because the newest `time` release used by tests requires Rust 1.88.

**Sequencing:** Phase 0 is isolated. Complete and merge it before starting Phase 1.

### Phase 1 — security and capacity (session-guardian)

| ID | Problem | Evidence | Done when |
|---|---|---|---|
| S1 | Anonymous participant IDs start at 1 and can collide with certificate-mapped principal IDs | Run | Anonymous and mapped ID spaces cannot collide; completed in this PR |
| S2 | A handshake already waiting when a principal is revoked can still receive a session | Run | Revocation is rechecked atomically at session allocation; completed in this PR |
| S3 | A connection can be registered after its principal was revoked and remain open | Code | Registration rejects and closes it; completed in this PR |
| S4 | `close` / `close_and_revoke` leave sessions consuming capacity until `remove_expired` | Run | Capacity is freed immediately |

### Phase 2 — data plane (data-plane-engineer)

| ID | Problem | Evidence | Done when |
|---|---|---|---|
| D1 | `AuthenticatedQuicPeer` gives the client no replay-protected frame receive path | Code | Both directions are replay-checked |
| D2 | Skipping a gap of N frames takes N `advance_missing` calls | Run | Bounded skip-ahead exists, including a far-future limit |
| D3 | `RELIABLE` has no reliable frame path and the control stream is dropped after handshake | Code | Reliable path exists, or docs explicitly state it does not |
| D4 | Disconnected or expired sessions rely on manual cleanup | Code | Cleanup is automatic or has one documented entry point |
| D5 | Session token reaches the client but is never sent with frames | Code | Owner decides whether to use it or remove it |

### Phase 3 — identity and operations (identity-ops-engineer)

| ID | Task | Evidence | Done when |
|---|---|---|---|
| I1 | Durable identity-store adapter and revocation audit log | Roadmap | Revocations survive restart |
| I2 | Prevent old snapshots from restoring revoked certificates; authenticate snapshots | Code | Rollback and tampering are rejected |
| I3 | Endpoint bootstrap, certificate rotation, secure configuration | Roadmap | Runnable mTLS server/client example works |
| I4 | Write `THREAT_MODEL.md` and harden persistence against it | Roadmap | Owner reviews the threat model |

### Phase 4 — simulation and evaluation (sim-evaluator)

| ID | Task | Evidence | Done when |
|---|---|---|---|
| E1 | Add base delay, bandwidth limit, burst loss, duplication | Roadmap | Each is seeded and tested |
| E2 | Make comparison meaningful; current rows are identical by design | Run/Roadmap | Frame sizes and rates configurable; assumptions stated |

## Agent ownership

| Agent | Owns | Main files |
|---|---|---|
| build-steward | H1–H3 | Cargo.toml, Cargo.lock, LICENSE, README, CI |
| session-guardian | S1–S4 | src/session.rs, src/handshake.rs, src/quic.rs, src/identity.rs |
| data-plane-engineer | D1–D5 | src/quic.rs, src/jitter.rs, src/codec.rs, src/peer.rs |
| identity-ops-engineer | I1–I4 | identity/persistence, examples, docs |
| sim-evaluator | E1–E2 | src/simulator.rs, examples/semantic_comparison.rs |
| reviewer | Review only | all changed files |

## Agent orchestration protocol

The files in `.claude/agents/` are executable role definitions for Claude Code subagents, not passive documentation. The parent Claude Code session is the orchestrator and must use its subagent/Task mechanism to invoke them. Select agents by the exact `name` in each file's frontmatter.

### Required assignments

For every backlog PR:

1. The parent session invokes the backlog owner listed in the table above as the implementation subagent. Give it the exact backlog ID, acceptance criteria, branch, scope, and files it may change.
2. The implementation subagent reads this file and its role definition, writes a failing regression test first, implements only the assigned item, and returns a handoff with changed files, test added, commands run, results, and unresolved risks.
3. After implementation, invoke `reviewer` as a separate subagent with the complete diff and acceptance criteria. It must not edit files. For authentication, identity, revocation, or session changes, explicitly request a security/concurrency pass covering ordering, lock boundaries, fail-closed behavior, and lifecycle edges.
4. If the change affects CI, toolchains, dependencies, formatting, or release packaging, also invoke `build-steward` for an independent build review. For data-plane changes, request a separate data-plane review from `data-plane-engineer`; for persistence/certificate operations, request an independent review from `identity-ops-engineer`; for simulation/metrics, request an independent review from `sim-evaluator`.
5. The parent session reconciles all findings, asks the implementation subagent to fix valid findings, and reruns the full required checks. Do not ask the implementation subagent to approve its own work.
6. Record each invoked role, its handoff, review verdict, and disposition of findings in the PR description or a checked-in `docs/agent-reviews/<PR-or-backlog-id>.md` review record. Never fabricate a review or label a same-session self-check as an independent subagent review.
7. The parent session owns integration and the final handoff. The repository owner still merges.

### Required role handoffs

Every subagent must return:
- **Scope:** assigned backlog ID and files inspected/changed.
- **Work:** implementation or review performed.
- **Evidence:** exact commands and results; do not claim a command ran unless it did.
- **Findings:** severity, file/line, impact, and recommended action.
- **Open risks:** anything not verified or requiring owner approval.
- **Verdict:** implementation handoff, or for `reviewer`, `APPROVE` / `CHANGES REQUIRED`.

A review verdict applies only to the exact commit reviewed. Any subsequent code change invalidates approval and requires review of the updated diff.

### Environment limitation

If the current coding environment does not expose Claude Code's subagent/Task mechanism, do not pretend the role files were invoked. Continue only with clearly labeled direct analysis, record the missing delegated review as **not run — subagent runtime unavailable**, and do not mark the multi-agent gate complete. The repository's Claude Code environment should invoke the configured subagents normally.

## Working loop

1. Select the next unblocked item in backlog order and identify its owner agent.
2. Create a dedicated branch; have the owner agent add a failing regression test before the fix.
3. Invoke the independent reviewer and any relevant specialist reviewers as described above.
4. Run the three required checks and inspect the final diff; reconcile findings and repeat review after changes.
5. Record agent participation and evidence in the PR. The repository owner merges.
6. Update this backlog in the same PR that closes the item.

## Definition of complete

- Every backlog item is closed or explicitly dropped by the owner.
- CI passes on stable and Rust 1.85 without rewriting source files.
- README security claims and roadmap match implementation.
- Threat model is reviewed. Until then, the crate remains labeled not production-ready.
