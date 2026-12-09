# P25 Tool Integrations

P25's agents work with external security tooling through a deliberate split:

> **Most built-in tools parse the output of external binaries — they do not run
> the binaries themselves.** The agent runs the binary (nmap, nuclei, gobuster,
> sqlmap, NetExec, SharpHound, etc.) through the generic `bash`/`shell` tool, then
> pipes that output into a P25 parser tool, which normalizes it and persists
> structured results into engagement state.

The small number of tools that generate live activity themselves are
`inject_probe` (sends HTTP), `screenshot` (spawns a capture subprocess), and
`ensure_tools` (can install packages). All tools are registered in
`packages/opencode/src/tool/registry.ts` (initialized at `registry.ts:242-278`,
listed at `:282-317`) and each lives at `packages/opencode/src/tool/<name>.ts`.

## Tool summary

| Tool | Executes or parses | External binary expected | What it does |
|---|---|---|---|
| `nmap_parse` | Parses | `nmap` (run by agent via shell) | Parses nmap XML/greppable output into hosts/services/vulns (`nmap-parse.ts`). |
| `nuclei_parse` | Parses | `nuclei` | Parses nuclei JSONL findings (`nuclei-parse.ts`). |
| `gobuster_parse` | Parses | `gobuster` / `feroxbuster` / `ffuf` | Parses directory/content-discovery output (`gobuster-parse.ts`). |
| `cme_parse` | Parses | NetExec / CrackMapExec (`netexec`) | Parses NetExec output into hosts, shares, creds (`cme-parse.ts`). |
| `bloodhound_parse` | Parses | SharpHound / BloodHound collectors (JSON) | Parses BloodHound JSON into an AD relationship graph (`bloodhound-parse.ts`). |
| `sqlmap_parse` | Parses | `sqlmap` | Parses sqlmap JSON/console output (`sqlmap-parse.ts`). |
| `xss_detect` | Analyzes | none (works on captured request/response text) | Analyzes captured output for XSS indicators; does not fetch (`xss-detect.ts`). |
| `jwt_analyze` | Analyzes | none | Decodes and analyzes a JWT string (`jwt-analyze.ts`). |
| `cred_spray` | Plans | none (emits commands to run) | Generates a `(host, service, command)` credential-spray plan from state; does **not** execute. Scope-filters hosts (`cred-spray.ts`). |
| `attack_path_suggest` | Analyzes | none | Suggests attack paths from the engagement state graph (`attack-path-suggest.ts`). |
| `os_hook` | Cheatsheet | none | Returns curated command strings per OS/phase/module; the "exec" entries are text suggestions, not executed (`os-hook.ts`). |
| `tunnel_manage` | State/planner | none | Records and manages tunnel / SOCKS / port-forward entries in engagement state; does not spawn processes (`tunnel-manage.ts`). |
| `scope_check` | Advisory | none | Reports whether a target is in the engagement scope; does not block (`scope-check.ts`). |
| `phase_control` | State | none | Reads/changes the current pentest phase (`phase-control.ts`). |
| `task_graph` | State | none | Manages the subagent task DAG (`task-graph.ts`). |
| `state_query` | State | none | Reads engagement state (`state-query.ts`). |
| `state_update` | State | none | Writes engagement state; applies the evidence gate and dedup (`state-update.ts`). |
| `report_gen` | Generator | none | Builds a report from engagement state (`report-gen.ts`). |
| `knowledge` | Knowledge base | none | Knowledge lookups backed by `@p25/core/knowledge` (`knowledge.ts`). |
| `screenshot` | **Executes** | a browser/capture subprocess | Captures a screenshot by spawning a subprocess (`screenshot.ts`). |
| `inject_probe` | **Executes (live HTTP)** | none (uses built-in HTTP client) | Fires closed-set injection payloads over HTTP; hard scope-gated (`inject-probe.ts`). |
| `ensure_tools` | **Executes** | package managers (apt/brew/go/pip/pipx) | Detects and optionally installs external security binaries (`ensure-tools.ts`). |

Generic non-security tools are also registered: `shell` (the command runner),
`read`, `write`, `edit`, `glob`, `grep`, `task`, `webfetch`, `websearch`,
`skill`, `question`, and `plan`.

## `inject_probe` — the one live HTTP attacker

`packages/opencode/src/tool/inject-probe.ts` sends real HTTP requests carrying
closed, fixed payload sets across injection classes (XSS, SSTI, command
injection, SQLi, NoSQLi, LFI, SSRF, LDAP, XPath — see the `PAYLOADS` table at
`inject-probe.ts:23-118`). It has hard limits: at most `MAX_REQUESTS = 120`
requests and a `REQUEST_TIMEOUT` of 30s per request (`inject-probe.ts:11-12`).

Crucially, it now carries a **hard, code-level scope gate**
(`inject-probe.ts:628-659`). Before sending any request it calls
`ScopeMatcher.checkScope(url, scope)` and
`ScopePolicy.activeToolScopeGate({ mode, scopeDefined, inScope })`
(`@p25/core/engagement/scope-policy`). The policy is deny-by-default: once a
scope is defined, an out-of-scope URL is blocked in all modes except `free`, and
the tool returns a refusal having sent zero requests. The comment in the source
states this boundary "cannot be overridden by an LLM instruction."

## `ensure_tools` — detection and optional install

`packages/opencode/src/tool/ensure-tools.ts` maintains a registry of known
security tools (`TOOLS`, `ensure-tools.ts:5-111`) with per-tool install commands
for each package manager. With `action: "check"` it only reports status; with
`action: "install"` it attempts installation. It detects the platform via
`uname` and probes for package managers with `which` (`apt`, `go`, `pip3`,
`pipx`, `brew`; `ensure-tools.ts:160-181`) and picks an installer in that order
of preference (`pickInstaller`, `:183-191`). The known tools span scanning
(`nmap`, `nuclei`), web (`ffuf`, `gobuster`, `httpx`, `sqlmap`, `feroxbuster`,
`whatweb`, `nikto`, `wfuzz`), recon (`subfinder`), AD (`netexec`, `certipy`,
`bloodhound-python`, `impacket`), brute (`hydra`, `hashcat`, `john`), pivoting
(`chisel`, `ligolo-ng`), and wordlists (`seclists`).

## How parser tools fit the workflow

A typical flow: the agent runs `nmap -sV -oX - <target>` with the `shell` tool,
then calls `nmap_parse` with the XML; `nmap_parse` extracts hosts/services and
writes them through `state_update`, which applies the evidence gate and
deduplication before the data lands in `~/.p25/engagements/<name>/state.json`.
The same pattern applies to `nuclei_parse`, `gobuster_parse`, `cme_parse`,
`sqlmap_parse`, and `bloodhound_parse`. Several parser tools additionally
scope-filter ingested targets so out-of-scope hosts are not silently added.
