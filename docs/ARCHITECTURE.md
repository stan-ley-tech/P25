# P25 Architecture

P25 is an AI-powered penetration-testing CLI. It is a rebranded fork of PentestCode,
which is itself a fork of OpenCode. This document describes how the codebase is
actually laid out and how the major subsystems fit together. Every claim here is
grounded in the source tree; file paths are given so they can be checked.

## Repository shape

P25 is a Bun monorepo. The workspace root (`/home/user/P25/package.json`) declares:

- `"name": "p25"`
- `"packageManager": "bun@1.3.14"`
- `workspaces` covering `packages/*`.

Packages live under `packages/` and publish under the `@p25/*` npm scope
(for example `@p25/core`, `@p25/llm`, `@p25/plugin`, `@p25/protocol`,
`@p25/script`, `@p25/http-recorder`). Imports throughout the code use these
scoped names, e.g. `import { Global } from "@p25/core/global"`.

### The main application package lives at `packages/opencode`

This is an internal detail worth calling out: the primary application package is
physically located at `packages/opencode`, a directory name inherited from
upstream OpenCode. Despite the directory name, the package itself is named `p25`
(`packages/opencode/package.json` → `"name": "p25"`, `"version": "0.2.8"`) and
ships the `p25` binary (`"bin": { "p25": "./bin/p25" }`). When reading the tree,
treat `packages/opencode` as "the P25 app package"; the folder was never renamed.

Key packages (verify against each package's `package.json`):

| Directory | Role |
|---|---|
| `packages/opencode` | The product: CLI, agents, tools, sessions, provider glue, server, dashboard. Package name `p25`. |
| `packages/core` (`@p25/core`) | Shared domain core: engagement engine, config, global paths, DB (drizzle/sqlite), skills, plugins, permissions, scope policy. |
| `packages/llm` (`@p25/llm`) | Low-level LLM protocol/provider transport layer. |
| `packages/plugin` (`@p25/plugin`) | Plugin host types (`ToolDefinition`, `ToolContext`). |
| `packages/protocol` / `packages/server` / `packages/client` | Effect HttpApi contract, server, and generated client (inherited OpenCode server surface). |
| `packages/schema` (`@p25/schema`) | Shared schemas, including `pentest-event`. |

## Runtime foundation: Effect

The codebase is written against Effect v4 (beta). Services are defined with
`Context.Service` and wired with `Layer`/`LayerNode` dependency graphs (see the
`node` exports at the bottom of most modules, e.g.
`packages/opencode/src/agent/agent.ts:755` and
`packages/opencode/src/tool/registry.ts:475`). Per-project state uses
`InstanceState` (`packages/opencode/src/effect/instance-state.ts`), a
directory-keyed scoped cache, so each open project gets its own isolated service
state. Modules follow a flat-export + self-reexport convention
(`export * as Foo from "./foo"`) rather than TypeScript namespaces; see
`packages/opencode/AGENTS.md` for the project's own module and Effect rules.

## CLI entry point

`packages/opencode/src/index.ts` builds the CLI with yargs:
`scriptName("p25")`, version from `InstallationVersion`
(`@p25/core/installation/version`). The registered subcommands
(`index.ts:83-107`) are:

`acp`, `mcp`, `tui`, `attach`, `run`, `generate`, `debug`, `skills`,
`console` (the auth/account login command, `ConsoleCommand` from
`cli/cmd/account.ts`), `providers`, `agent`, `upgrade`, `uninstall`, `serve`,
`web`, `dashboard` (alias `ui`), `models`, `stats`, `export`, `import`,
`github`, `pr`, `session`, `plugin`, `db`.

Running `p25` with no subcommand starts the interactive TUI. Each command
implementation lives in `packages/opencode/src/cli/cmd/*.ts`.

## Agents and orchestration

Agents are defined as a hardcoded record in
`packages/opencode/src/agent/agent.ts` (`agents: Record<string, Info>`,
`agent.ts:151`). There are three visible primary/subagent families plus hidden
utility agents; the default agent is `pentest`
(`agent.ts:630`, `defaultInfo()` selects `pentest` unless `default_agent` is
configured). See `docs/AGENTS.md` for the full roster and per-agent permissions.

The lead `pentest` agent dispatches work to subagents through the `task` tool
(`packages/opencode/src/tool/task.ts`). Subagents persist their findings into
shared engagement state (via `state_update`) rather than returning them only in
transcripts, which is how parallel subagents share results. User config can add,
override, or disable agents (`agent.ts:575-602`), and `p25 generate` /
`Agent.generate` can LLM-author a new agent definition (`agent.ts:676-744`).

## Tool registry

All built-in tools are registered in
`packages/opencode/src/tool/registry.ts` (initialized and listed at
`registry.ts:242-321`). Most security tools are **parsers/planners/analyzers**:
they do not execute external binaries themselves. Instead the agent runs the
binary (nmap, nuclei, etc.) through the generic `shell`/`bash` tool and pipes the
output into a parser tool. The exceptions that generate live activity themselves
are `inject_probe` (HTTP injection prober), `screenshot`, and `ensure_tools`
(which can install packages). See `docs/TOOL-INTEGRATIONS.md` for the full table.

## Engagement state engine (JSON on disk)

The engagement model is the heart of P25's pentest-specific functionality and is
implemented in `packages/core/src/engagement/` (notably `schema.ts`, `store.ts`,
`scope-matcher.ts`, `scope-policy.ts`).

Persistence is **JSON files on disk, not SQLite**. From
`packages/core/src/engagement/store.ts`:

- Root: `~/.p25/engagements/`
  (`store.ts:12`, `path.join(os.homedir(), ".p25", "engagements")`).
- Per-engagement main state: `~/.p25/engagements/<name>/state.json`
  (`store.ts:236`).
- Sidecar files in the same directory: `findings.md` (`store.ts:19`),
  `changelog.json` (`store.ts:15`), plus `decisions.json`,
  `agent-contexts.json`, `wordlists.json`.
- Pointer files (`.last`, `.selected`) track the most recent and active
  engagement for session recovery (`store.ts:260`, `:1311`).
- Writes are atomic (temp + rename) at mode `0o600`, guarded by an advisory
  lockfile; `findings.md` is size-capped.

The engagement schema (`packages/core/src/engagement/schema.ts`) models a rich
attack-knowledge graph: hosts, services, vulnerabilities, credentials (including
NTLM-hash and Kerberos-ticket fields), access, domain info, evidence items with
provenance, objectives, scope, attack steps, a typed relationship graph, live
sessions (shells/tunnels/SOCKS/port-forwards), artifacts, and changelog entries.
Finding confidence is *derived* from corroborating evidence rather than asserted,
and confirmed/exploited findings with weak evidence are refused or downgraded at
write time - the evidence gate in `store.ts`.

### SQLite / drizzle is the inherited session substrate only

`packages/core` carries a drizzle/SQLite layer (`drizzle.config.ts`,
`src/**/*.sql.ts`, migrations under `src/database/`). This persists only the
inherited OpenCode session/sync/account substrate (session, event, account,
project, share tables). **No drizzle table models the pentest engagement state** -
that lives entirely in the JSON store above. P25 therefore runs two persistence
models side by side: JSON for engagements, SQLite for the session substrate.

## Scope enforcement

Scope is intended as an authorization boundary for an offensive tool. The pure
decision logic lives in `packages/core/src/engagement/scope-policy.ts` and is
deliberately separated from the tools so it is single and testable, and cannot be
steered by an LLM instruction:

- `activeToolScopeGate()` - deny-by-default once a scope is defined; an
  out-of-scope target is blocked in all modes except `free`. Used as a hard,
  code-level gate inside `inject_probe`
  (`packages/opencode/src/tool/inject-probe.ts:628-659`) before any request is
  sent.
- `headlessShellScopeGate()` - for shell commands that reach an out-of-scope
  target when no operator is present (headless/CI). Default is `block`; an
  operator may relax a pipeline to warn-only with `P25_SCOPE_HEADLESS=warn`
  (read from the process environment, which an LLM cannot set). Enforced in
  `packages/opencode/src/tool/shell.ts:664-720`.

Scope matching itself (CIDR/IPv6/wildcard/host extraction) is in
`packages/core/src/engagement/scope-matcher.ts`. The `scope_check` tool
(`packages/opencode/src/tool/scope-check.ts`) is advisory: it reports in/out of
scope but does not itself block.

## Skills

Skills are Markdown files (`SKILL.md` with YAML frontmatter) under the repo
`skills/` tree, bundled into the binary at build time and seeded to
`~/.p25/skills/bundled` on first run. Discovery, indexing, and on-demand loading
live in `packages/core`/`packages/opencode` skill modules; dev mode discovers
from the repo `./skills` via the `skills.paths` config. See
`docs/CONFIGURATION.md`.

## Server and dashboard

The HTTP server (`packages/opencode/src/server/`, started by `p25 serve`) is an
Effect `HttpApi` largely inherited from OpenCode (sessions, workspaces, sync,
projects, events/SSE). Separately, `p25 dashboard` (alias `p25 ui`) starts a
dependency-light, **read-only** web UI over engagement state
(`packages/opencode/src/dashboard/server.ts`; default port `7325`, see
`packages/opencode/src/cli/cmd/dashboard.ts`).

## LLM providers

Two layers. `packages/llm` implements the low-level protocol transports; its
first-class providers (`packages/llm/src/providers/index.ts`) are Anthropic,
Amazon Bedrock, Azure, Cloudflare (AI Gateway + Workers AI), GitHub Copilot,
Google, OpenAI, OpenAI-Compatible, OpenRouter, and xAI. The runtime registry in
`packages/opencode/src/provider/provider.ts` resolves providers/models from the
**models.dev** catalog (`@p25/core/models-dev`). Providers such as DeepSeek,
Ollama, Together, and Groq are reached through the OpenAI-compatible path plus
the catalog, not dedicated protocol implementations. See `docs/CONFIGURATION.md`.

## Build and distribution

The single binary is produced with Bun's compiler
(`packages/opencode/script/build.ts`): `Bun.build({ compile: { ... outfile:
dist/<name>/bin/p25 } })` (`build.ts:192-199`). `--single` builds only the
current platform; `--skip-embed-web-ui` skips embedding the web UI. Skills and
(optionally) the web UI are inlined so the binary is self-contained. Archives are
packaged as `.tar.gz`/`.zip` and uploaded to GitHub Releases. See
`docs/INSTALLATION.md`.

## Fork-rename notes

Some upstream naming survives and is intentional to document rather than hide:
the application package directory is still `packages/opencode`; legacy
`OPENCODE_*` environment flags are still honored (`OPENCODE_CONFIG`,
`OPENCODE_CONFIG_DIR`, `OPENCODE_CONFIG_CONTENT`); config discovery still accepts
`opencode.jsonc`/`opencode.json` as fallbacks; and the sample config `$schema`
still points at `https://opencode.ai/config.json`
(`/home/user/P25/.p25/p25.jsonc`). These are discussed where relevant in the
Configuration doc.
