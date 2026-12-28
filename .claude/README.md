# Claude Code agent team

These role definitions are intended to be invoked as Claude Code subagents by the parent coding session. They are not separate binaries or a background worker service. The parent session coordinates them through Claude Code's subagent/Task mechanism.

## Team map

| Agent | When the parent session invokes it | Required contribution |
|---|---|---|
| `build-steward` | CI, toolchain, dependency, formatting, lockfile, licensing, or release work | Build-system changes and reproducible build evidence |
| `session-guardian` | S1–S4 and any authentication/session/revocation implementation | Test-first security implementation; concurrency and lifecycle invariants |
| `data-plane-engineer` | D1–D5 and frame, QUIC data path, jitter, or cleanup work | Bounded, replay-safe data-plane implementation and loopback evidence |
| `identity-ops-engineer` | I1–I4 and persistence, certificate rotation, endpoint bootstrap, or threat-model work | Durable identity/operations design with explicit trust boundaries |
| `sim-evaluator` | E1–E2 and simulator, metrics, or benchmark work | Seeded reproducible experiments and honest measurement assumptions |
| `reviewer` | Every PR, after implementation is complete | Independent read-only review and an explicit merge-blocking verdict |

## Invocation sequence

For each backlog item, the parent session should:

1. Read `AGENTS.md` and select the backlog owner from its ownership table.
2. Invoke that owner as an implementation subagent, passing the backlog ID, acceptance criteria, branch name, scope, and relevant files.
3. Wait for the implementation handoff. Do not treat a plan or partial response as completed implementation.
4. Invoke `reviewer` separately with the final diff and acceptance criteria. Ask for focused security/concurrency scrutiny for identity/session work.
5. Invoke the relevant specialist reviewer when the change crosses another role's domain. Keep reviewers read-only.
6. Resolve findings, rerun the required checks, and request a fresh review of the changed commit.
7. Include the roles invoked, exact reviewed commit, verdicts, finding dispositions, and test evidence in the PR.

In Claude Code, select each subagent by the exact `name` declared in its frontmatter (for example, `session-guardian` or `reviewer`) using the parent session's subagent/Task tool. The agent files' `description` fields explain when each role is appropriate.

## Handoff contract

Every implementation agent reports:
- backlog ID and scope;
- files changed and key design decisions;
- regression test added and why it fails without the fix;
- exact validation commands and their actual results;
- unresolved risks and any owner approval needed.

The reviewer reports:
- exact commit SHA reviewed;
- `APPROVE` or `CHANGES REQUIRED`;
- findings ordered by severity, each with file/line, impact, and remediation;
- tests/checks actually run, plus checks not run.

A reviewer must not edit files. The implementation agent cannot approve its own change. Approval is invalidated by any subsequent code change.

## If subagents are unavailable

Some coding integrations expose GitHub or shell access without Claude Code's subagent runtime. In that environment, the parent assistant may perform direct role-focused inspections, but must label them as direct analysis—not delegated agent work. Record delegated reviews as **not run — subagent runtime unavailable** and leave the multi-agent gate incomplete. Never invent agent invocation, independent review, or test evidence.
