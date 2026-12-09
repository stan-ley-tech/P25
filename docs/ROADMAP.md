# P25 Roadmap & Known Limitations

This lists outstanding work and honest limitations of the current build. It
describes the state of the implementation, not aspirational features.

## Current status

P25 is a **functional testing build**: it installs, builds to a single binary,
starts, runs its CLI, enforces scope as a hard boundary, executes the real
deterministic tool pipeline (scan → parse → state → scope-gated probe → report),
persists and recovers engagement state, and ships a working read-only web
dashboard. The full autonomous multi-agent flow additionally requires an LLM
provider API key.

## Known limitations

### Scope / authorization
- **Regex target extraction is evadable.** Scope enforcement on shell commands
  relies on extracting targets from the command string
  (`packages/core/src/engagement/scope-matcher.ts`). Obfuscated targets (encoded
  IPs, runtime-constructed hostnames, uncommon URL forms) can slip past
  extraction. The gate is strongest when targets are explicit; treat it as a
  strong safety rail, not a sandbox.
- **Domain↔IP cross-matching is not resolution-aware.** A domain in scope and its
  resolved IP are not automatically treated as equivalent (and vice-versa). Add
  both forms to scope when you need them matched.
- `free` mode bypasses scope by design (operator choice). Use it deliberately.

### Secrets at rest
- Provider keys (`~/.local/share/p25/auth.json` (XDG data dir)) and engagement state (which can contain
  captured credentials) are stored **unencrypted** on disk (file mode `0600`).
  Encrypting loot-at-rest is planned. For now, rely on OS permissions and
  full-disk encryption, and treat `~/.p25` as sensitive.

### Persistence
- Engagement state is JSON files under `~/.p25/engagements/` (atomic write +
  fsync + advisory lock). The inherited SQLite/drizzle layer persists only the
  session/sync substrate from upstream; the two models coexist. Consolidating on
  one persistence model is a cleanup item. The drizzle config still carries an
  upstream author path that should be made portable.

### Inherited / dual surface
- The main app package directory is still named `packages/opencode` (internal
  detail; the product, binary, and metadata are all `p25`/`@p25/*`).
- A second, minimal CLI (`packages/cli`, binary `lildax`) exists from upstream and
  is not part of the P25 product surface; collapsing it is a cleanup item.
- Some HTTP server routes and packages are inherited OpenCode surface
  (session/sync/share/project control-plane) that is not pentest-specific and
  could be trimmed.
- `packages/identity` and `packages/containers` carry no `package.json` and are
  effectively placeholders.

### Tests
- Two inherited tool tests fail in the sandbox due to **test-infrastructure**
  resolution, not product behavior (see `docs/TESTING.md`):
  - skill-loader does not discover a skill written into a test temp directory;
  - a temp-dir tool module cannot resolve the `@p25/plugin` workspace package.
  Fixing these means improving the test fixtures' module/skill resolution.
- The security-critical active tools would benefit from more dedicated tests
  (`inject_probe` payload-by-payload, `ensure_tools`, the parser tools against
  captured real-tool output corpora).

### Providers
- The provider list is catalog-driven (models.dev via ai-sdk). Implemented
  protocol providers cover the major vendors; DeepSeek/Ollama/Together/Groq are
  reached through the OpenAI-compatible path rather than bespoke integrations.
- Connection validation, retry/timeout policy, and usage tracking vary by
  provider and are not uniformly surfaced.

## Planned work (priority order)

1. Encrypt loot-at-rest (auth.json + engagement credentials/state).
2. Strengthen scope extraction (reduce evasion surface) and add resolution-aware
   domain↔IP matching.
3. Add dedicated tests for the active tools and parsers; fix the 2 inherited
   test-infra failures.
4. Consolidate persistence (JSON vs SQLite) and make the drizzle config portable.
5. Trim inherited OpenCode surface not used by P25; collapse the dual CLI.
6. Expand the web dashboard (filters, per-finding evidence drill-down, live SSE
   instead of polling).
