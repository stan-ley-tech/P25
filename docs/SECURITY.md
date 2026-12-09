# P25 Security Model

P25 is an offensive-security tool. It is built to be used **only** against systems
you are explicitly authorized to test. This document describes the controls that
keep automated activity inside that authorization, how they are enforced, and
their current limits. Read it before running P25 against anything.

## Authorization is the operator's responsibility

P25 automates reconnaissance, enumeration, and controlled validation. It does not
establish legal authorization for you. Before any active assessment you must have
written permission covering every target in scope. P25's scope engine is a
safety rail that enforces *your* declared scope — it is not a substitute for
authorization.

## Scope: a hard, deny-by-default boundary

Scope is the core authorization boundary. An engagement carries a `scope` with
`targets` (allowed domains / IPs / CIDRs) and `excludes`. Enforcement is in code,
not left to the language model.

### Where scope is enforced

| Surface | Behavior |
|---|---|
| **Shell/active commands** (`packages/opencode/src/tool/shell.ts`) | Before a command runs, genuinely-external out-of-scope targets are detected. Interactive: the operator is prompted to approve (approve adds to scope and runs; deny blocks). **Headless / autonomous (no operator): blocked by default.** |
| **`inject_probe`** (`packages/opencode/src/tool/inject-probe.ts`) | The target URL host is validated against scope **in code before any request is sent**. Out-of-scope → refused, zero requests. |
| **`scope_check`** tool | Advisory CIDR/wildcard/domain validation the agent can call to reason about scope. |

The shared decision logic lives in
`packages/core/src/engagement/scope-policy.ts` (`activeToolScopeGate`,
`headlessShellScopeGate`) and is unit-tested in
`packages/core/test/scope-policy.test.ts`.

### Deny-by-default semantics

- Once a scope is defined, a target that does not match it is **refused** in all
  modes **except `free`**.
- `free` mode is an explicit operator choice (set via `/mode`) that bypasses
  scope checks. It is the only bypass, and it is a human decision — not something
  the model can select to escape scope during an autonomous run.
- Before any scope is defined the gate is open, matching the normal engagement
  lifecycle (recon may begin before scope is formally recorded). The moment scope
  is set, it becomes a hard boundary.

### The model cannot widen its own scope

- `EngagementStore.updateScope()` **deliberately refuses** direct writes to
  `scope.targets` (`packages/core/src/engagement/store.ts`) — a tool or the model
  cannot silently add itself new targets. Targets are set through the authorized
  engagement-setup path or by explicit operator approval.
- The gates read mode/scope from engagement state and the process environment,
  neither of which the model can set. A prompt instruction cannot turn the gate
  off.

### Headless policy knob

For CI or unattended pipelines that legitimately need warn-only behavior, an
**operator** (not the model) can set `P25_SCOPE_HEADLESS=warn` in the process
environment. The default (unset, or any other value) is `block`. See
`headlessShellScopeGate`.

## Findings integrity

The LLM must not fabricate results. The findings model enforces this:

- **Confidence is derived**, not asserted — computed from corroboration and
  verification state (`packages/core/src/engagement/schema.ts`,
  `deriveConfidence`), so the model cannot simply declare high confidence.
- A **write-time evidence gate** (`resolveVulnWrite` in
  `packages/core/src/engagement/store.ts`) refuses or downgrades a `confirmed` /
  `exploited` finding that lacks sufficient evidence (minimum evidence length and
  a confidence floor). Unsupported "confirmed" claims are downgraded to
  `suspected`.
- Evidence carries provenance (`source_agent` on evidence items), so every
  finding is traceable to the tool/agent that produced it.
- Finding states are explicit: `observed` → `suspected` → `confirmed` →
  `exploited`, plus `false_positive`. A scanner result does not auto-promote to
  confirmed.

## Secret handling

- Provider API keys are stored in `~/.local/share/p25/auth.json` (XDG data dir) with mode `0600`. They are
  **plaintext on disk** — protect the file with OS permissions and disk
  encryption. (Encrypting loot-at-rest is tracked in `docs/ROADMAP.md`.)
- Discovered credentials live in engagement state. The **web dashboard redacts
  secret values** (passwords, hashes, secrets) before they leave the process
  (`packages/opencode/src/dashboard/server.ts`), showing that a credential exists
  and what it unlocks, never the value.
- Do not paste secrets into prompts; configure them via `p25 auth login`.

## What P25 does NOT do

By design, P25 does not automate destructive or high-risk offensive actions. It
focuses on discovery, enumeration, and **non-destructive, controlled
validation**. It does not ship unrestricted credential spraying that runs itself,
automated credential dumping/persistence/lateral-movement execution, or automatic
firing of arbitrary exploit payloads. Higher-risk assessment is expected to
happen under separate, explicit authorization in a controlled environment.

## Reporting a security issue

If you find a vulnerability in P25 itself, open an issue describing the problem
and affected version. Do not include real target data or secrets in the report.

## Known limitations (see docs/ROADMAP.md)

- Regex-based target extraction from shell commands can be evaded by obfuscated
  targets (encoded IPs, runtime-constructed hosts). The scope gate is strongest
  when targets are explicit.
- Domain↔IP cross-matching in the scope matcher is not yet resolution-aware.
- `inject_probe` payload sets include SSRF probes; keep scope tight on engagements
  where SSRF testing is in play.
- Loot-at-rest (auth.json, engagement state) is not yet encrypted.
