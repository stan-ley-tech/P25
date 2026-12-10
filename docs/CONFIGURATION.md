# P25 Configuration

This document covers P25's configuration files, provider/credential setup,
environment variables, and in-session slash commands.

## Configuration files and search order

Project configuration lives in a `.p25/` directory. P25 looks for config files
walking up from the working directory to the worktree root, plus a `.p25`
directory under your home directory, plus the global config directory. The
accepted file names, in priority order, are
(`packages/opencode/src/config/config.ts:140`):

1. `p25.jsonc`
2. `p25.json`
3. `opencode.jsonc`  *(legacy fallback)*
4. `opencode.json`   *(legacy fallback)*
5. `config.json`     *(legacy fallback)*

The `opencode.*` and `config.json` names are inherited-fork fallbacks that are
still honored; prefer `p25.jsonc`.

Config locations:

- **Project:** `./.p25/p25.jsonc` (and parent directories up to the worktree).
  Project config discovery is in `packages/opencode/src/config/paths.ts`
  (`directories()` walks for `.p25`).
- **Home:** `~/.p25/` is also searched.
- **Global:** the XDG config directory for the app, i.e.
  `$XDG_CONFIG_HOME/p25` (typically `~/.config/p25`), loaded as
  `Global.Path.config` (`packages/core/src/global.ts`, `app = "p25"`).

A sample project config ships at `/home/user/P25/.p25/p25.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "skills": { "paths": ["./skills"] },
  "provider": {},
  "permission": {},
  "mcp": {},
  "tools": {
    "github-triage": false,
    "github-pr-search": false
  }
}
```

> The `$schema` URL still points at `opencode.ai` - an inherited-fork artifact,
> not a P25 endpoint.

## Provider configuration

Providers and models resolve through the **models.dev** catalog
(`packages/opencode/src/provider/provider.ts`, `@p25/core/models-dev`). The
`packages/llm` layer implements first-class protocols for Anthropic, Amazon
Bedrock, Azure, Cloudflare (AI Gateway + Workers AI), GitHub Copilot, Google,
OpenAI, OpenAI-Compatible, OpenRouter, and xAI
(`packages/llm/src/providers/index.ts`). Providers like DeepSeek, Ollama,
Together, and Groq are reached via the OpenAI-compatible path plus the catalog,
not dedicated implementations.

Select a provider/model in `.p25/p25.jsonc` under the `provider` key, e.g.:

```jsonc
{
  "provider": {
    "anthropic": { "model": "claude-..." }
  }
}
```

### Managing credentials

Use the CLI rather than hand-editing secret files:

- `p25 auth login` / the `console` command - interactive key/OAuth entry.
- `p25 providers` - manage provider credentials.
- `p25 models` - list available models.

API keys are stored as **plaintext JSON** at mode `0600` in the app's data
directory: `auth.json` under `Global.Path.data`, i.e.
`$XDG_DATA_HOME/p25/auth.json` (typically `~/.local/share/p25/auth.json`)
(`packages/opencode/src/auth/index.ts:10`,
`fsys.writeJson(file, ..., 0o600)` at `:84`/`:93`). There is no OS-keychain
integration; note that keys are readable in plaintext by the owner.

## Environment variables

- **Provider API keys** are read from the usual per-provider env vars, e.g.
  `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` (resolved in
  `packages/opencode/src/provider/provider.ts`).
- **`P25_SCOPE_HEADLESS`** controls the headless shell scope policy. The default
  is `block`: when no operator is present (headless/CI) and a shell command
  reaches an out-of-scope target, it is blocked. Set `P25_SCOPE_HEADLESS=warn`
  (or `allow`) to relax a pipeline to warn-only
  (`packages/core/src/engagement/scope-policy.ts:44-47`;
  consumed in `packages/opencode/src/tool/shell.ts:717-720`). This is read from
  the process environment, which an LLM cannot set.
- **Legacy `OPENCODE_*` flags** are still honored: `OPENCODE_CONFIG`
  (explicit config file), `OPENCODE_CONFIG_DIR` (config directory), and
  `OPENCODE_CONFIG_CONTENT` (inline config), plus runtime flags such as
  `OPENCODE_PRINT_LOGS`, `OPENCODE_LOG_LEVEL`, and `OPENCODE_PURE`
  (`packages/opencode/src/index.ts:69-79`, `config/config.ts:250,403,423,473`).

## Skills configuration

Skill discovery paths are set under the `skills` key:

```jsonc
{ "skills": { "paths": ["./skills"] } }
```

In dev mode this points the loader at the repo `./skills` tree; bundled skills
are additionally seeded to `~/.p25/skills/bundled` on first run. See
`docs/ARCHITECTURE.md` (Skills) for the loading model.

## Permissions and agents

The `permission` key supplies user permission rules that are merged into every
agent's ruleset (see `docs/AGENTS.md`). The `agent` key customizes, adds, or
disables agents. The `tools` key can disable individual tools (the sample config
disables `github-triage` and `github-pr-search`).

## In-session slash commands

Within an interactive session, slash commands drive the engagement. They are
defined in `packages/opencode/src/command/index.ts` with templates under
`packages/opencode/src/command/template/pentest-*.txt`:

| Command | Purpose |
|---|---|
| `/status` | show engagement status overview |
| `/targets` | show discovered hosts and services `[filter]` |
| `/vulns` | show vulnerabilities `[severity\|host\|status]` |
| `/creds` | show captured credentials |
| `/scope` | show or update engagement scope `[targets]` |
| `/phase` | show or change pentest phase `[next\|phase_name]` |
| `/mode` | show or switch mode `[auto\|free\|guided]` |
| `/report` | generate pentest report `[format] [sections] [output_path]` |
| `/objectives` | show or manage engagement objectives |
| `/pause` | set pause behavior on findings `[never\|always\|checkpoint]` |
| `/goal` | set or check engagement goal |
| `/reflect` | post-engagement reflection |

(`/init` and `/review` are also registered, inherited general-purpose commands.)

The `/mode` values matter for scope enforcement: `free` mode is the only state
that bypasses the active-tool scope gate (see `docs/ARCHITECTURE.md`, Scope
enforcement).
