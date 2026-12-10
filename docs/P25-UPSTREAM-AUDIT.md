# P25 Upstream Audit

> Independent audit of the upstream PentestCode codebase (the P25 fork point), classifying each functional domain as WORKING / PARTIAL / BROKEN / MISSING with file-level evidence. This informs the P25 rebuild priorities - above all, turning scope from an advisory check into a hard, deny-by-default authorization boundary.

# PentestCode - Upstream Source Audit (P25 Handoff)

**Subject:** `/home/user/s0ld13rr/pentestcode` - AI penetration-testing CLI, hard fork of OpenCode (anomalyco/opencode, MIT).
**Method:** Source read only (read-only reference clone, nothing modified). Claims verified against source, not README.
**Repo state:** `git HEAD 6565a0c`, version `0.2.8` (beta). Package manager `bun@1.3.14`, Effect v4 beta, TypeScript 5.8, SolidJS TUI.
**Scope of audit:** monorepo structure, CLI, agents/orchestration, engagement state, scope enforcement, LLM abstraction, security tools, findings model, HTTP server, skills, config, testing, build.

Each functional domain is tagged **WORKING / PARTIAL / BROKEN / MISSING** with file:line evidence.

---

## 1. Monorepo structure (25 packages under `packages/`)

Workspace is `packages/*` + `packages/sdk/js` (root `package.json`). Catalog pins Effect `4.0.0-beta.83`, `ai@6`, `hono@4`, `drizzle-orm@1.0.0-rc.2`, SolidJS/opentui for the TUI. Turbo orchestrates typecheck/test.

| Package | npm name | Purpose (one line) |
|---|---|---|
| `opencode` | `pentestcode` | Main app: CLI, agents, tools, sessions, server, provider glue. **The product.** Binary `pentestcode`. |
| `core` | `@pentestcode/core` | Shared domain core: engagement engine, config, DB (drizzle/sqlite), skills, plugins, permission, locations. Binary alias `opencode`. |
| `llm` | `@pentestcode/llm` | Low-level LLM protocol/provider transport layer (Anthropic/OpenAI/Gemini/Bedrock protocols, routing, framing). |
| `tui` | `@pentestcode/tui` | Terminal UI (SolidJS + opentui) rendering sessions/engagement. |
| `server` | `@pentestcode/server` | Thin Effect HttpApi server built from `protocol` (control-plane/cloud flavor). |
| `protocol` | `@pentestcode/protocol` | Effect HttpApi contract (`makeDefaultApi`) shared by server + client. |
| `schema` | `@pentestcode/schema` | Shared schemas incl. `pentest-event` event types. |
| `client` | `@pentestcode/client` | Generated API client (codegen from httpapi). |
| `sdk` / `sdk-next` | `@pentestcode/sdk*` | JS SDK (old + next-gen). |
| `plugin` | `@pentestcode/plugin` | Plugin host types/ABI (ToolDefinition, ToolContext). |
| `identity` | (no package.json) | Appears to be placeholder/empty - **no manifest**. |
| `cli` | `@pentestcode/cli` | Separate experimental CLI, bin `lildax` (Effect-based command framework + daemon). Distinct from `opencode` bin. |
| `app` | `@pentestcode/app` | Web/SolidStart app (session UI web front). 106 test files, Playwright e2e. |
| `ui` / `session-ui` | `@pentestcode/ui`, `-ui` | Shared web UI components / session viewer. |
| `containers` | (no package.json) | Container/sandbox assets. **No manifest.** |
| `function` | `@pentestcode/function` | Cloud function(s) (SST). No scripts. |
| `effect-drizzle-sqlite` | `@pentestcode/effect-drizzle-sqlite` | Effect wrapper around drizzle+sqlite (lib, with examples/migrations). |
| `effect-sqlite-node` | `@pentestcode/effect-sqlite-node` | Node sqlite driver layer for Effect. |
| `http-recorder` | `@pentestcode/http-recorder` | Record/replay Effect HTTP cassettes (test infra). |
| `httpapi-codegen` | `@pentestcode/httpapi-codegen` | Codegen for the httpapi client. |
| `script` | `@pentestcode/script` | Build/release helper scripts (no scripts field). |

**Classification: WORKING** as a structure, but **two packages (`identity`, `containers`) have no `package.json`** (verified: `find . -name package.json` omits both) - dead/placeholder dirs that should be removed or justified for P25.

---

## 2. Entry points & CLI commands - WORKING

**Entry:** `packages/opencode/src/index.ts` - yargs CLI, `scriptName("pentestcode")`, version from `InstallationVersion`. Binary resolved via `packages/opencode/bin/pentestcode`.

**Top-level subcommands registered** (`index.ts:82-105`):
`acp`, `mcp`, `tui`, `attach`, `run`, `generate`, `debug`, `skills`, `console` (account/auth login - `ConsoleCommand` from `cmd/account.ts`), `providers`, `agent`, `upgrade`, `uninstall`, `serve`, `web`, `models`, `stats`, `export`, `import`, `github`, `pr`, `session`, `plugin` (`plug.ts`), `db`.

Each lives in `packages/opencode/src/cli/cmd/*.ts`. Notable: `run.ts` (32 KB - the headless/one-shot engagement runner), `github.handler.ts` (55 KB - GitHub app/triage integration inherited from OpenCode), `mcp.ts` (27 KB), `tui.ts` (TUI launcher, likely `$0` default).

A **second CLI** exists: `packages/cli` ships bin `lildax` (`bin/lildax.cjs` is a thin spawn-forwarder) with an Effect-based command framework (`src/commands`, `src/framework`, `src/services/daemon`). Purpose overlaps `opencode`; its relationship to the shipped product is unclear.

**Caveat:** No single `default/$0` command is explicit in the grep; the TUI is the implied default. The dual-CLI situation (`pentestcode` vs `lildax`) is a fork-in-progress smell.

---

## 3. Agents & orchestration - WORKING (rich), with hardcoded coupling

**Source of truth:** `packages/opencode/src/agent/agent.ts` (761 lines). Agents are defined as a hardcoded record (`agents: Record<string, Info>`, `agent.ts:152`). Prompts are `.txt` files under `packages/opencode/src/session/prompt/` imported at `agent.ts:14-25`.

### Full agent roster

| Agent | mode | hidden | steps | Prompt file | Notable permissions |
|---|---|---|---|---|---|
| `pentest` | **primary** (default) | no | 300 | (none; uses default/system) | `*: allow` + all pentest tools; `question/plan_enter allow` (`agent.ts:152-189`) |
| `recon` | **primary** | no | 300 | recon.txt | bash/read/write/edit/web + parse tools (`:190-225`) |
| `scanner` | subagent | no | 100 | scanner.txt | bash/read/write, `edit:{"*":"deny"}`, parse tools (`:226-255`) |
| `enumerator` | subagent | no | 150 | enumerator.txt | bash/read/write/webfetch (`:256-281`) |
| `exploiter` | subagent | no | 250 | exploiter.txt | bash/read/write/edit + cred_spray/sqlmap/xss/jwt/inject (`:283-313`) |
| `reporter` | subagent | no | 50 | reporter.txt | read/write, `bash:deny`, report_gen (`:314-335`) |
| `identity` | subagent | no | 150 | identity.txt | AD/LDAP/Kerberos; cme/bloodhound/cred_spray/os_hook (`:336-362`) |
| `infrastructure` | subagent | no | 150 | infrastructure.txt | net services; nmap/nuclei/tunnel/attack_path (`:363-393`) |
| `post_exploit` | subagent | no | 250 | post-exploit.txt | lateral/priv-esc; cme/bloodhound/cred_spray/tunnel (`:395-423`) |
| `exploit_dev` | subagent | no | 250 | exploit-dev.txt | payload dev; bash/edit/os_hook (`:425-448`) |
| `critic` | subagent | no | 50 | critic.txt | **read-only** (`bash/write/edit:deny`), state_query only (`:449-471`) |
| `reflector` | subagent | no | 50 | reflector.txt | read/write, `bash/edit/state_update:deny` - writes learned skills (`:472-495`) |
| `webapp` | subagent | no | 150 | webapp.txt | OWASP; sqlmap/xss/jwt/inject/gobuster/nuclei (`:496-527`) |
| `compaction` | primary | **hidden** | - | compaction.txt | `*: deny` (`:528-542`) |
| `title` | primary | **hidden** | - | title.txt | `*: deny`, temp 0.5 (`:543-558`) |
| `summary` | primary | **hidden** | - | summary.txt | `*: deny` (`:559-573`) |

So: **3 visible primary** (pentest, recon + the default), **10 subagents**, **3 hidden utility** (compaction/title/summary). User config can add/override/disable agents (`agent.ts:575-602`) and a `generate` path LLM-authors new agents (`agent.ts:677-744`).

### Dispatch & parallel execution - WORKING

The lead `pentest` agent dispatches subagents via the **`task` tool** (`packages/opencode/src/tool/task.ts`, 56 KB - the largest tool). Mechanics verified:
- `task.txt` instructs concurrent multi-tool-use launches; for pentest/recon subagents, **background by default** with completion notifications.
- `task.ts` implements a real orchestrator: a `pump(ctx)` scheduler fills free concurrency slots from a dependency DAG (`task.ts:397-516`), per-node `assignedAgent`, a **stall-watchdog** (`task.ts:450`, `:363` - flags branches burning budget with zero new state markers), coalesced wake-ups (`task.ts:439`), and **result condensation** before injecting a subagent's final output into the coordinator context (`task.ts:119-130`, trims to head+tail ~2900 chars).
- Subagent permissions derived via `deriveSubagentSessionPermission` (`agent/subagent-permissions.ts`, imported `task.ts:10`).
- The DAG itself is the `task_graph` tool (`tool/task-graph.ts`) backed by `core/src/engagement/task-graph.ts` + `store.ts`.
- A strong behavioral invariant is injected into every subagent prompt: *"call state_update for EVERY finding IMMEDIATELY … a subagent that completes with zero state_update calls is a FAILED subagent"* (`task.ts:52`). This is the glue that makes parallel subagents share results - they persist to shared engagement state, not to transcripts.

**Weakness:** orchestration knowledge is encoded partly in prose inside `task.ts` constants and prompts rather than enforced in code; a subagent that ignores the instruction simply loses its findings silently.

---

## 4. Engagement state engine - WORKING, but **JSON-file persistence, not SQLite**

**Files:** `packages/core/src/engagement/{schema.ts (40 KB), store.ts (60 KB), context.ts, scope-matcher.ts, orchestrator.ts, task-graph.ts, reflection.ts}`.

### Persistence - JSON files on disk (NOT drizzle/SQLite)

Verified in `store.ts`:
- Root dir: `~/.pentestcode/engagements/` (`store.ts:12`, `const ENGAGEMENTS_DIR = path.join(os.homedir(), ".pentestcode", "engagements")`).
- Per-engagement main state: `~/.pentestcode/engagements/<name>/state.json` (`store.ts:236`).
- Sidecar files: `changelog.json`, `decisions.json`, `agent-contexts.json`, `wordlists.json`, `findings.md` (`store.ts:15-19`).
- Pointer files `.last`, `.selected` (`store.ts:13-14`) for session recovery / active-engagement selection.
- Writes use `atomicWriteFileSync` (temp + `fsync` + `rename`, mode `0o600`, `store.ts:22-42`) and an **advisory `O_EXCL` lockfile** with retry + stale reclaim (`withFileLock`, `store.ts:46-77`). `findings.md` has a 10 MB cap (`store.ts:20,391`).

**Session recovery: WORKING** - `.last`/`.selected` pointers + on-disk `state.json` mean an engagement survives process restarts and can be re-selected.

**Entities (`schema.ts`):** `Host` (ip/hostname/os/domain_info/services/vulns/access/notes, `:144`), `Service` (`:45`), `Vulnerability` (`:94`), `Credential` (`:109`, incl. NTLM hash/Kerberos ticket fields), `Access` (`:124`), `DomainInfo` (`:134`), `EvidenceItem` (`:58`), `Objective`/`Goal` (`:167,:399`), `Scope` (`:183`), `AttackStep` (`:156`), `TaskTreeNode` (`:191`), `Relationship`+`EntityType`+`RelationType` graph (`:227-256`), `Decision` (`:259`), `Alert` (`:281`), `LiveSession` (shell/listener/tunnel/socks/port-forward, `:300-303`), `Artifact` (exploit/loot/script/payload/wordlist, `:323-326`), `NetworkSegment` (`:340`), `ResolvedVector`/`VectorAttempt` (`:370-380`), `ChangelogEntry` (`:436`), `AgentContextSummary` (`:449`), `WordlistUsage` (`:465`). Phases: `PentestPhase` literal set (`:17`); modes `auto|free|guided` (`:27`). This is a genuinely comprehensive attack-knowledge graph.

### Drizzle / SQLite - present but for the **OpenCode session layer, not engagement**

- `packages/core/drizzle.config.ts` dialect `sqlite`, schema glob `./src/**/*.sql.ts`, out `./migration`.
- **BROKEN/STALE:** `dbCredentials.url` is hardcoded to `/home/thdxr/.local/share/opencode/opencode.db` - the upstream OpenCode author's home path, left unchanged by the fork. Harmless at runtime (used only by `drizzle-kit` dev tooling) but a clear incomplete-fork artifact.
- 38 migrations in `packages/core/src/database/migration/` (dates 2026-01 → 2026-06). Tables are OpenCode's: `session_*`, `event*`, `account*`, `project*`, `session_share`, `credential`, `workspace*` - i.e. the multi-session/sync/cloud substrate (`src/{share,event,account,project}/sql.ts`). **No drizzle table models the engagement/pentest state.**

**Net:** The pentest engagement engine is **JSON-file based**; SQLite/drizzle persists only the inherited session/sync/account substrate. Migrations exist and are current **for that substrate only**.

**Classification: WORKING** (engagement JSON store is solid with atomic writes + locking + recovery). Watch-outs: dual persistence models, stale drizzle URL, no transactional guarantee across the sidecar JSON files, home-dir global store means no project isolation.

---

## 5. Scope enforcement - PARTIAL (advisory + evadable, off in non-interactive runs)

**Files:** `packages/opencode/src/tool/scope-check.ts`, `packages/core/src/engagement/scope-matcher.ts` (286 lines), enforcement call-site in `packages/opencode/src/tool/shell.ts:662-716`.

### What works
- `scope-matcher.ts` has correct IPv4 CIDR math (`ipToInt`, `isInCidr`, `:7-35`), IPv6 CIDR via BigInt (`:68-93`), wildcard `*.domain` (`:97-103`), subdomain match (`:105-107`), URL/port host extraction (`:109-123`). `checkScope` checks excludes first, then targets (`:269-286`).
- The **`bash`/`shell` tool has a real pre-execution scope gate** (`shell.ts:662-716`): extracts targets from the command, computes out-of-scope set, and for genuinely-external targets **asks the operator** (two-button yes/no); approve adds target to scope and persists, deny blocks the command.
- Parse/active tools also scope-filter on ingest: `nmap-parse.ts:324`, `nuclei-parse.ts:196`, `sqlmap-parse.ts:294`, `gobuster-parse.ts:331`, `cme-parse.ts:251`, `bloodhound-parse.ts:440`, `cred-spray.ts:213`, `state-update.ts:153`.

### Can an LLM / operator bypass it? - **Yes, multiple ways**
1. **Non-interactive = no enforcement.** `shell.ts:682` gates on `process.stdin.isTTY === true`. Without a TTY (the `run` headless command, CI, automation) the gate **only warns and proceeds** (`shell.ts:712-714`, `"[SCOPE WARNING: … not added]"`). So the primary use case (autonomous `pentestcode run`) runs out-of-scope commands unimpeded.
2. **`free` mode disables the whole gate** (`shell.ts:671`, `engStatePre.mode !== "free"`), and empty scope disables it (`scope.targets.length > 0`). `scope_check` tool likewise returns "proceed with caution" when no scope (`scope-check.ts:34-40`).
3. **Regex target extraction is evadable.** `extractTargetsFromCommand` (`scope-matcher.ts:208-251`) only catches dotted-quad IPs, public-TLD domains, IPv6, `user@host`, UNC. It will miss decimal/hex/octal-encoded IPs (`http://0x7f...`), env-var/indirect hosts, base64/split strings, hostnames resolved at runtime, and anything under an "internal" or exotic TLD (deliberately skipped, `:167-183`). The author's own comment at `scope-matcher.ts:284` flags that domain↔IP cross-matching is a **TODO (deferred)**.
4. **Approval mutates scope permanently** (`shell.ts:706-710`) - one yes expands scope for all future commands against that target; there's no per-command re-check.
5. **`scope_check` tool is purely advisory** - it reports in/out but enforces nothing; the LLM may ignore the result.
6. **`inject-probe` has NO code-level scope gate** (see §7) despite firing real HTTP incl. SSRF payloads.

**Classification: PARTIAL.** Interactive TTY runs get a decent gate; autonomous/headless runs (the product's headline mode) get warn-only. Extraction heuristics are a soft advisory, not an authorization boundary. **This is the most important security finding for P25.**

---

## 6. LLM provider abstraction - WORKING

**Two layers.**

**(a) `packages/llm`** - low-level protocol/transport. Provider protocols implemented (`src/protocols/`): Anthropic Messages, OpenAI Chat, OpenAI Responses, OpenAI-compatible Chat, Gemini, Bedrock Converse (+ event-stream + SigV4 auth `utils/bedrock-auth.ts`). First-class providers (`src/providers/index.ts`): **Anthropic, Amazon Bedrock, Azure, Cloudflare (AI Gateway + Workers AI), GitHub Copilot, Google, OpenAI, OpenAI-Compatible, OpenRouter, xAI** (11). Routing/framing/executor under `src/route/` with HTTP + WebSocket transports.

**(b) `packages/opencode/src/provider/provider.ts`** - the runtime registry. Providers/models are resolved from the **models.dev catalog** (`ModelsDev.Service`, `provider.ts:1312-1320`), so the README's "20+ providers" is plausible via the catalog even though `llm` hardcodes 11 protocols. DeepSeek/Ollama are **not** first-class protocol providers in `llm` - they'd be reached through the OpenAI-compatible path + models.dev, so README's explicit mentions are **catalog/compat-driven, not dedicated implementations** (verify before claiming native support).

**API-key handling:**
- Stored in **plaintext JSON** at `Global.Path.data/auth.json`, mode `0o600` (`auth/index.ts:10,84,93`). No OS keychain integration.
- Provider-specific env plumbing in `provider.ts` (`ANTHROPIC`/`OPENAI` via config `apiKey`; AWS `AWS_BEARER_TOKEN_BEDROCK` `:304-337`; SAP AICORE `:564-573`; GitLab token `:603-625`). OAuth supported for OpenAI/Anthropic-style (`:603`, bearer refresh `:528`).
- **Auth login flow:** `console`/`account` command (`cmd/account.ts`, `ConsoleCommand`) + `providers` command (`cmd/providers.ts`, 18 KB) drive interactive key/OAuth entry; persisted via `Auth.set`.

**Classification: WORKING.** Weakness: plaintext key storage (no keychain), and provider breadth is catalog-dependent (don't overstate native DeepSeek/Ollama).

---

## 7. Security tools & parsers - WORKING, mix of parse-only / planners / one active prober

Tools registered in `packages/opencode/src/tool/registry.ts:30-49`. **No tool shells out to nmap/nuclei/gobuster itself** - the agent runs the binary via the generic `shell`/`bash` tool, then feeds output to a parser tool. Classification per tool:

| Tool | Type | Executes? | Expects binary / does |
|---|---|---|---|
| `nmap_parse` | **PARSER** | no | Parses nmap XML/greppable from text or file path (`nmap-parse.ts:12,275-288`). Expects operator to have run `nmap`. |
| `nuclei_parse` | PARSER | no | Parses nuclei JSONL (`nuclei-parse.ts:163-175`). |
| `gobuster_parse` | PARSER | no | Parses gobuster/feroxbuster output (`gobuster-parse.ts:287`). |
| `cme_parse` | PARSER | no | Parses CrackMapExec/NetExec output (`cme-parse.ts:192`). |
| `sqlmap_parse` | PARSER | no | Parses sqlmap JSON/console (`sqlmap-parse.ts:255-266`, uses `nodeFs.readFileSync`). |
| `bloodhound_parse` | PARSER | no | Parses BloodHound JSON into AD graph (`bloodhound-parse.ts`, 33 KB). |
| `xss_detect` | PARSER | no | Analyzes a captured `request_output` for XSS (`xss-detect.ts:8-20`); does **not** fetch. |
| `jwt_analyze` | ANALYZER | no | Decodes/analyzes a JWT string (`jwt-analyze.ts`). |
| `cred_spray` | **PLANNER** | no | Generates (host,service,command) spray plan from state; `cred-spray.txt`: *"Does NOT execute"*. Scope-filters hosts (`cred-spray.ts:213`). |
| `attack_path_suggest` | ANALYZER | no | Suggests attack paths from state graph (37 KB). |
| `os_hook` | **CHEATSHEET** | no | Returns curated command strings per OS/phase/module (`os-hook.ts` is a static `ModuleDB`; the "exec" entries are *text suggestions* like `netexec … --ntds`, not executed). |
| `tunnel_manage` | STATE/PLANNER | no | Manages tunnel/SOCKS/port-forward records in engagement state (no spawn). |
| `knowledge` | KB | no | Knowledge lookups (`core/src/knowledge`). |
| `report_gen` | GENERATOR | no | Builds report from state (reporter agent, no bash). |
| `phase_control` | STATE | no | Phase transitions (`phase-control.ts`). |
| `task_graph` | STATE | no | DAG task nodes. |
| `state_query` / `state_update` | STATE | no | Read/write engagement state (state-update 62 KB - evidence gate, dedup). |
| `scope_check` | ADVISORY | no | See §5. |
| `screenshot` | **ACTIVE** | yes | Spawns a browser/capture subprocess (`screenshot.ts`, 2 spawn hits). |
| `inject_probe` | **ACTIVE HTTP** | yes | Fires up to **120 real HTTP requests** of closed payload sets across 9 vuln classes (`inject-probe.txt`; uses `effect/unstable/http` `inject-probe.ts:2`). |
| `ensure_tools` | **ACTIVE** | yes | Checks/installs binaries: `Bun.spawn(["which", …])`, `uname`, and can run `apt/pip/pipx/go/brew` installs (`ensure-tools.ts:151-211`). |

### Missing-binary / timeout handling - WORKING
- `ensure_tools` (`ensure-tools.ts`) maintains a registry (e.g. `netexec` → pip/pipx install, `:41-43`), detects package managers via `which` probes (`:163-180`), checks presence with `which`/custom `check` (`:200-202`), optionally installs (`:211`).
- `shell.ts` has per-command timeouts (default + param, `shell.ts:645-648`), a 5-min throttle note for scans, and a per-target-host execution semaphore to serialize concurrent execs against the same host (`shell.ts:724-727`).
- `inject_probe` has hard limits: ≤120 requests, ≤30 s/request, closed payload set (`inject-probe.txt`).

### Weakness
`inject_probe` is the one tool that actively attacks over HTTP and its payload list includes **SSRF probes to cloud metadata endpoints** (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, octal/hex localhost - `inject-probe.ts:91-98`) yet the code has **no `checkScope` call** (grep shows none); it relies solely on the prompt line *"ensure the target is in scope"*. Combined with §5's non-interactive gap, an autonomous run can fire SSRF/injection payloads at out-of-scope hosts.

**Classification: WORKING** for parse/plan tools (the bulk); **PARTIAL** for the active trio (`inject_probe` unscoped; `ensure_tools` can mutate the host via package installs).

---

## 8. Findings / evidence model - WORKING (notably well-designed)

**Vulnerability** (`schema.ts:94-107`): title, service_port, `Severity` (critical/high/medium/low/info `:8`), `VulnStatus` (suspected/confirmed/exploited/false_positive `:11`), confidence, evidence (string) + `evidence_items[]`, references, `mitre_attack_id`.

**EvidenceItem** (`schema.ts:58-69`): `tool`, `command`, `output`, `timestamp`, `confidence`, `reasoning`, **`source_agent`** (provenance), `attempt_number`, `verification_status` (unverified/verified/false_positive `:55`).

**Confidence is derived, not asserted** (`deriveConfidence`, `schema.ts:77-92`): verified evidence → 0.95; all-false-positive → 0.1; base 0.5; +0.2 if ≥2 independent tools corroborate, +0.1 repeat same tool; +0.25 exploited / +0.1 confirmed / −0.15 suspected; clamped 0.1–0.95. Severity (impact) deliberately excluded from confidence (likelihood) - good modeling.

**Evidence gate on writes** (`store.ts:85-105`, `resolveVulnWrite`): a `confirmed`/`exploited` vuln with confidence ≤0.6 **and** evidence < 120 chars is **refused** (if zero evidence) or **downgraded** to `suspected` (conf ≤0.6). Prevents the LLM from asserting confirmed findings without substance.

**Dedup/merge** (`store.ts`): services merged (`mergeServices :118`), attempt logs deduped by technique (`mergeAttemptLog :134-137`), artifacts deduped by id/path (`:1031`), cross-type entity dedup noted (`:1143`, `:1218`). `findings.md` append with size cap.

**Classification: WORKING** - this is the strongest-designed subsystem (provenance, derived confidence, write-time evidence gate). Minor gap: dedup is id/path/title-based, not fuzzy; sidecar JSON files aren't transactionally consistent with `state.json`.

---

## 9. HTTP server + SSE - WORKING

**Primary server:** `packages/opencode/src/server/` - Effect `HttpApi` (`server/server.ts:7` `effect/unstable/httpapi`), OpenAPI emitted (`server.ts:67 openapi()`), served at `/openapi.json` (`packages/server/src/routes.ts:54`, `HttpApiBuilder.layer(Api, { openapiPath: "/openapi.json" })`).

**Route groups** (`server/routes/instance/httpapi/groups/`): `config, control, control-plane, event, experimental, file, global, instance, mcp, metadata, permission, project, project-copy, provider, pty, query, question, session, sync, tui, workspace` (21 groups). Matching handlers in `…/handlers/`.

**SSE:** `event` group - `GET /event` returns `text/event-stream` ("Subscribe to events", `groups/event.ts:11-28`). WebSocket support present (`websocket-tracker.ts`).

**OpenAPI/httpapi contract:** Yes - the contract is the Effect HttpApi in `packages/protocol` (`makeDefaultApi`), consumed by `packages/server` and by the generated `packages/client` (`client` has `generate`/`check:generated` scripts). `packages/opencode/test/server/httpapi-exercise/` + `script/httpapi-exercise.ts` exercise coverage/auth/effect modes (`opencode` test script `test:httpapi`).

Middleware: authorization, CORS/vary, compression, workspace-routing, instance-context, fence, proxy (`…/middleware/`). `packages/server` has an `authorization` middleware + `handlers/*` for the cloud/control-plane flavor.

**Classification: WORKING.** Note: this is largely inherited OpenCode server surface (sessions/workspaces/sync/projects) - much is not pentest-specific; relevant for "exclude from P25" scoping.

---

## 10. Skills - WORKING

**Repo skills:** `skills/` with `{phases, playbooks, services, web}` trees, each leaf a `SKILL.md` with YAML frontmatter `name` + `description` (incl. trigger hints), e.g. `skills/services/ftp/SKILL.md` → `name: svc-ftp`, triggers on port 21/vsftpd. Categories: phases (recon/enumeration/vuln-assess/exploitation/post-exploit/reporting), playbooks (ad/api/cloud/webapp/methodology/social-engineering), services (smb/ssh/ftp/database/docker-k8s/web-server/pivoting/cicd/mobile-*), web (sqli/ssrf/ssti/xxe/lfi-traversal/upload-rce/auth-bypass-idor/deserialization).

**Discovery/loading:**
- **Bundled & seeded**: build inlines skills as file imports (`script/build.ts:38,66` `with { type: "file" }`); on first run seeded to `~/.pentestcode/skills/bundled` (`skill/bundled.ts:56`). Dev mode discovers from repo `./skills` via `skills.paths` config (`bundled.ts:12-13`, and `.pentestcode/pentestcode.jsonc` sets `"skills": {"paths": ["./skills"]}`).
- **Scan/index**: `skill/index.ts` scans skill dirs via `Glob`, requires `SKILL.md` (`discovery.ts:67,104,126`), supports a remote skill index (`discovery.ts` fetch + staging + cache under `Global.Path.cache/skills`), and semver-range version checks are warn-and-load (`index.ts:81`).
- **Runtime:** `skill` tool (`tool/skill.ts`) loads a skill's content on demand; `skills` CLI command (`cmd/skills.ts`, 18 KB) + `script/skill-smoke.ts` manage/validate.

**Classification: WORKING.** Reflector agent can author new learned skills back to disk (`reflector`, `reflection.ts`).

---

## 11. Config management - WORKING (with OpenCode-flag legacy)

- Project config dir: **`.pentestcode/`** (`config/paths.ts:29,35` targets `.pentestcode`). Sample repo config `.pentestcode/pentestcode.jsonc` sets `skills.paths`, empty `provider/permission/mcp`, disables `github-triage`/`github-pr-search` tools.
- File discovery order (`config/config.ts:140`): `pentestcode.jsonc`, `pentestcode.json`, `opencode.jsonc`, `opencode.json`, `config.json` - **OpenCode names still accepted as fallback.**
- Global config: `Global.Path.config/pentestcode.jsonc` (`config.ts:262`). Walks up for `.pentestcode` dirs between cwd and home (`config/tui.ts:171-206`).
- **Legacy env flags retained:** `OPENCODE_CONFIG`, `OPENCODE_CONFIG_DIR`, `OPENCODE_CONFIG_CONTENT` (`config.ts:250,423-431,523`). Managed-config plist domain renamed to `ai.pentestcode.managed` (`config/managed.ts:8`) but env override is `OPENCODE_TEST_MANAGED_CONFIG_DIR` (`:32`).
- **Fork smell:** sample config `$schema` points to `https://opencode.ai/config.json` (`.pentestcode/pentestcode.jsonc`).

**Classification: WORKING** but carrying OpenCode naming throughout (env vars, schema URL, fallback filenames) - rename debt for P25.

---

## 12. Testing infra - WORKING (broad), uneven coverage

- **Framework:** `bun test` (root forbids running from root; per-package). `opencode` test script `bun test --timeout 30000 --only-failures`.
- **Total:** **593 `*.test.ts`** files (excl. node_modules). By package: `opencode` 254, `core` 141, `app` 106, `llm` 30, `tui` 30, `session-ui` 12, `schema` 6, `client` 4, others 1–2.
- **Pentest-specific coverage exists:** `core/test/{engagement-store, engagement-confidence, engagement-artifacts, engagement-resolved-vectors, scope-matcher, scope-matcher-extraction, shared-schema}.test.ts`; `opencode/test/tool/{cred-spray, nuclei-parse, jwt-analyze, attack-path-suggest, tunnel-manage, shell, skill, registry}.test.ts`; `opencode/test/nmap-no-fabricated-edges.test.ts`; `opencode/test/skill/scope.test.ts`; `opencode/test/tool/solo-rail.test.ts`.
- **HTTP API** exercised by `test:httpapi` (coverage/auth/effect, fail-on-missing/skip).

**Notable gaps:**
- **`packages/server`: 0 test files.**
- **No dedicated tests for several active/security tools:** `inject-probe`, `nmap-parse`, `gobuster-parse`, `cme-parse`, `sqlmap-parse`, `bloodhound-parse`, `xss-detect`, `os-hook`, `ensure-tools`, `scope-check` (the tool wrapper), `state-update`, `phase-control`, `report-gen` have no `test/tool/*.test.ts` of their own (only `nuclei-parse`, `cred-spray`, `jwt-analyze`, `attack-path-suggest`, `tunnel-manage` do). The unscoped `inject-probe` and the install-capable `ensure-tools` being untested is a P25 risk.
- Scope-matcher is well tested (`scope-matcher*.test.ts`) but the **shell.ts TTY-gated enforcement path** (§5) is not obviously covered.

**Classification: WORKING** overall; **PARTIAL** for security-critical tool coverage.

---

## 13. Build / distribution - WORKING

- **Single binary via Bun compile.** `packages/opencode/script/build.ts`: `Bun.build({ compile: { target: "bun-<os>-<arch>", outfile: "dist/<name>/bin/pentestcode" } })` (`build.ts:183-198`). Skills + web UI inlined as file imports so the binary is self-contained/air-gappable (`build.ts:38,56,66,265`). `--single` builds only current platform (`build.ts:131-137`).
- Packaged as `.tar.gz` (`build.ts:259`) / `.zip` (`build.ts:261`), uploaded to GitHub Releases via `gh release upload` (`build.ts:269`).
- **CI:** `.github/workflows/{release.yml, test.yml, typecheck.yml}`. `release.yml`: typecheck → `bun turbo test` (skippable via emergency flag) → matrix build `bun run build --single --skip-embed-web-ui` across OS/arch → upload artifacts → `gh release create --generate-notes`.
- **Install:** `install.sh` - detects os/arch/libc (incl. musl), downloads the matching release archive from `s0ld13rr/pentestcode`, installs to `~/.local/bin/pentestcode`. (A recent commit `6565a0c` fixed binary path resolution inside the archive subdir.)
- Husky + oxlint + prettier; `postinstall` runs `fix-node-pty`.

**Classification: WORKING.** Release emergency-skip-tests flag (`release.yml:11`) is a governance risk but functional.

---

## Security weaknesses (ranked)

1. **Scope is advisory, not enforced, in autonomous mode (§5).** Headless/`run`/CI (no TTY) → scope gate warns only and proceeds (`shell.ts:682,712`); `free` mode and empty scope disable it entirely. This is the core authorization control for an offensive tool and it is bypassable by design in the product's flagship mode.
2. **`inject_probe` fires real HTTP (incl. cloud-metadata SSRF payloads) with no code-level scope check (§7)** (`inject-probe.ts:91-98`, no `checkScope`). Relies on an LLM prompt instruction.
3. **Scope target-extraction is regex heuristic and evadable (§5)** - encoded IPs, runtime-resolved hosts, internal/exotic TLDs skipped; domain↔IP cross-matching is an admitted TODO (`scope-matcher.ts:284`).
4. **Operator scope-approval is sticky and coarse (§5)** - one approval permanently widens scope (`shell.ts:706`); no per-target expiry or re-confirmation.
5. **API keys stored plaintext on disk (§6)** (`auth/index.ts`, `auth.json` 0o600, no keychain). Engagement state (incl. captured credentials, NTLM hashes, Kerberos tickets - `schema.ts:109-122`) also plaintext in `~/.pentestcode/engagements/*/state.json` at 0o600, no encryption at rest.
6. **`ensure_tools` can install packages (`apt/pip/pipx/go/brew`) on the host (§7)** (`ensure-tools.ts:211`) - supply-chain/host-mutation surface, and it's untested.
7. **`os_hook` ships ready-to-run credential-dump/golden-ticket command strings (§7)** - intended, but note it's a weaponization surface; combined with `*: allow` on the primary `pentest` agent (`agent.ts:158-160`) the agent can run them with no per-command gate beyond the scope heuristic.
8. **Advisory file-lock can be force-stolen after timeout (§4)** (`store.ts:66-69` unlinks a "stale" lock and retries) - concurrent engagements could corrupt/interleave state; sidecar JSON files are not atomic as a set.

---

## Should be redesigned

- **Unify scope into a hard, code-enforced authorization boundary.** Move the check out of the interactive-only `shell.ts` branch into a mandatory pre-exec hook applied to every tool that touches the network (`shell`, `inject_probe`, `screenshot`, future active tools), enforced in all modes, with deny-by-default and an explicit, logged operator-signed scope expansion. Make `scope_check` results binding, not advisory. Replace regex extraction with resolve-then-check (DNS/pivot-aware) - the author already flagged this (`scope-matcher.ts:284`).
- **Pick one persistence model.** Either move engagement state into the existing SQLite/drizzle substrate (transactions, consistency with sessions) or keep JSON but make the sidecar files one atomic unit. Fix the stale `drizzle.config.ts` URL (`/home/thdxr/...`).
- **Secrets at rest.** Encrypt `auth.json` and engagement `state.json` (which holds harvested creds/hashes/tickets), or integrate OS keychain. For an offensive tool, loot-at-rest in a world-readable home dir is a liability.
- **Collapse the dual CLI** (`pentestcode` opencode-based vs `lildax` in `packages/cli`) - decide the shipping surface; the parallel Effect command framework looks like an in-progress migration.
- **Orchestration invariants in code, not prose.** The "subagent must call state_update or it's a failure" contract (`task.ts:52`) should be structurally enforced (e.g. reject a subagent result that recorded nothing) rather than prompt-asserted.

## Should be excluded from P25

- **Inherited OpenCode surface not needed for offensive security:** `cmd/github.handler.ts` (55 KB GitHub app/triage), `cmd/pr.ts`, `packages/{app, ui, session-ui}` (web SolidStart front-end + 106 app e2e tests), `control-plane`/`sync`/`workspace`/`project-copy` server groups and their drizzle migrations, `share` (session sharing), cloud `function`/SST, `packages/sdk` (old). These are maintenance weight and attack surface unrelated to the pentest mission.
- **Placeholder packages with no manifest:** `packages/identity`, `packages/containers` - remove or document.
- **`cli`/`lildax`** unless it is the chosen future CLI (otherwise dead weight).
- **`http-recorder`, `httpapi-codegen`, `effect-*sqlite*` example migrations** - keep only if the retained server/client contract needs them; otherwise dev-only.
- **Fork-rename debt to finish before P25:** `OPENCODE_CONFIG*` env flags, `opencode.ai/config.json` `$schema`, `opencode.json` config fallbacks, the `core` bin alias `opencode`, stale thdxr drizzle URL.

---

## Domain scorecard

| # | Domain | Status | Key evidence |
|---|---|---|---|
| 1 | Monorepo structure | WORKING | `find … package.json`; 2 dirs lack manifests |
| 2 | Entry / CLI commands | WORKING | `index.ts:82-105` (25 cmds); dual CLI `cli/bin/lildax.cjs` |
| 3 | Agents & orchestration | WORKING | `agent.ts:152-573` (16 agents); `task.ts:397-516` scheduler |
| 4 | Engagement state engine | WORKING (JSON, not SQLite) | `store.ts:12-77,236`; drizzle = session substrate only |
| 5 | Scope enforcement | **PARTIAL** | `shell.ts:662-716` TTY-only; `scope-matcher.ts:208-286` heuristic |
| 6 | LLM provider abstraction | WORKING | `llm/providers/index.ts` (11); `provider.ts:1312`; `auth.json` plaintext |
| 7 | Security tools & parsers | WORKING / PARTIAL(active) | `registry.ts:30-49`; `inject-probe` unscoped; `ensure-tools` installs |
| 8 | Findings / evidence model | WORKING | `schema.ts:58-107`; `store.ts:85-105` evidence gate |
| 9 | HTTP server + SSE | WORKING | 21 route groups; `/event` SSE; `/openapi.json` |
| 10 | Skills | WORKING | `skills/**/SKILL.md`; `skill/{bundled,discovery,index}.ts` |
| 11 | Config management | WORKING (rename debt) | `config.ts:140`; `.pentestcode/`; legacy `OPENCODE_*` |
| 12 | Testing infra | WORKING / PARTIAL(security tools) | 593 tests; `server`=0; inject-probe/ensure-tools untested |
| 13 | Build / distribution | WORKING | `build.ts:183-269` Bun compile; `release.yml`; `install.sh` |

*Audit performed read-only against source at HEAD `6565a0c`. No files modified.*
