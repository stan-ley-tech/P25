# P25 Agents

P25 ships a roster of AI agents specialized for phases and disciplines of a
penetration test. Agents are defined in
`packages/opencode/src/agent/agent.ts` as a hardcoded record
(`agents: Record<string, Info>`, `agent.ts:151`). Each agent has a `mode`
(`primary` or `subagent`), an optional `hidden` flag, a step budget, an optional
prompt file, and a `permission` ruleset that controls which tools it may use.

Prompts are plain-text files: subagent/recon prompts live under
`packages/opencode/src/session/prompt/*.txt` (imported at `agent.ts:14-25`) and
the hidden utility prompts under `packages/opencode/src/agent/prompt/*.txt`. The
primary `pentest` agent has no dedicated agent-prompt file; the base system
prompt is always the pentest prompt (`packages/opencode/src/session/system.ts`
returns `PROMPT_PENTEST` from `prompt/pentest.txt`).

## Permission model

Each agent's permissions are built by merging three layers (`agent.ts:157`):
a set of `defaults` (`agent.ts:130-147`, e.g. `*: allow` for the lead,
`external_directory: ask` outside whitelisted dirs, `read` with `*.env: ask`),
the agent's own explicit rules, and the user's config (`cfg.permission`). A tool
is usable by an agent only if its permission resolves to `allow` (or `ask`).

## Default agent

The default agent is **`pentest`** (`agent.ts:630`, `defaultInfo()` falls back to
`pentest` when `default_agent` is unset). It is the lead/coordinator and holds a
broad `*: allow` permission plus explicit `allow` for every pentest tool.

## Primary agents

### `pentest` (primary, default)
- Role: primary pentesting agent; plans and executes attacks within scope,
  dispatches subagents.
- Steps: 300.
- Permissions (`agent.ts:152-189`): `*: allow` (from defaults) plus explicit
  `allow` for `question`, `plan_enter`, `state_query`, `state_update`,
  `nmap_parse`, `nuclei_parse`, `gobuster_parse`, `cme_parse`,
  `bloodhound_parse`, `scope_check`, `phase_control`, `report_gen`, `task_graph`,
  `cred_spray`, `sqlmap_parse`, `xss_detect`, `jwt_analyze`, `tunnel_manage`,
  `attack_path_suggest`, `ensure_tools`, `os_hook`, `inject_probe`, `knowledge`,
  `screenshot`. Because of `*: allow` it effectively has access to all tools,
  including `bash`, subject to the scope gates described below.

### `recon` (primary)
- Role: reconnaissance — passive and active recon, information gathering,
  attack-surface mapping.
- Prompt: `recon.txt`. Steps: 300.
- Permissions (`agent.ts:190-224`): `question`, `plan_exit`, `bash`, `read`,
  `write`, `edit`, `grep`, `glob`, `webfetch`, `websearch`, `state_query`,
  `state_update`, `nmap_parse`, `nuclei_parse`, `gobuster_parse`, `cme_parse`,
  `bloodhound_parse`, `scope_check`, `phase_control`, `ensure_tools`.

## Subagents

These are dispatched by the lead agent via the `task` tool. Each runs in an
isolated context and persists findings to shared engagement state.

### `scanner` (subagent)
- Role: port scanning, service detection, vulnerability scanning on specific
  hosts/subnets; spawned for parallel scanning.
- Prompt: `scanner.txt`. Steps: 100.
- Permissions (`agent.ts:225-254`): `bash`, `read`, `write`, `grep`, `glob`,
  **`edit: deny`**, `state_query`, `state_update`, `nmap_parse`, `nuclei_parse`,
  `gobuster_parse`, `cme_parse`, `bloodhound_parse`, `scope_check`,
  `ensure_tools`.

### `enumerator` (subagent)
- Role: deep service enumeration (SMB shares, LDAP trees, web dirs, DB schemas);
  one per service.
- Prompt: `enumerator.txt`. Steps: 150.
- Permissions (`agent.ts:255-281`): `bash`, `read`, `write`, `grep`, `glob`,
  `webfetch`, `state_query`, `state_update`, `scope_check`, `gobuster_parse`,
  `cme_parse`, `bloodhound_parse`.

### `exploiter` (subagent)
- Role: exploit a specific confirmed vulnerability in an isolated context.
- Prompt: `exploiter.txt`. Steps: 250.
- Permissions (`agent.ts:282-312`): `bash`, `read`, `write`, `edit`, `grep`,
  `glob`, `state_query`, `state_update`, `scope_check`, `cred_spray`,
  `cme_parse`, `sqlmap_parse`, `xss_detect`, `jwt_analyze`, `inject_probe`,
  `screenshot`.

### `reporter` (subagent)
- Role: generate structured pentest reports from engagement state; no command
  execution.
- Prompt: `reporter.txt`. Steps: 50.
- Permissions (`agent.ts:313-334`): `read`, `write`, `grep`, `glob`,
  **`bash: deny`**, `state_query`, `report_gen`.

### `identity` (subagent)
- Role: identity & access — AD, LDAP, Kerberos, IAM, NTLM, certificate-based
  auth attacks.
- Prompt: `identity.txt`. Steps: 150.
- Permissions (`agent.ts:335-361`): `bash`, `read`, `write`, `grep`, `glob`,
  `state_query`, `state_update`, `scope_check`, `cme_parse`, `bloodhound_parse`,
  `cred_spray`, `os_hook`.

### `infrastructure` (subagent)
- Role: network services, SNMP, IPMI, RDP, SSH, FTP, databases,
  misconfigurations.
- Prompt: `infrastructure.txt`. Steps: 150.
- Permissions (`agent.ts:362-393`): `bash`, `read`, `write`, `grep`, `glob`,
  `state_query`, `state_update`, `scope_check`, `nmap_parse`, `nuclei_parse`,
  `gobuster_parse`, `cme_parse`, `bloodhound_parse`, `cred_spray`,
  `tunnel_manage`, `attack_path_suggest`, `os_hook`.

### `post_exploit` (subagent)
- Role: lateral movement, privilege escalation, persistence, credential
  harvesting, pivoting.
- Prompt: `post-exploit.txt`. Steps: 250.
- Permissions (`agent.ts:394-423`): `bash`, `read`, `write`, `edit`, `grep`,
  `glob`, `state_query`, `state_update`, `scope_check`, `cme_parse`,
  `bloodhound_parse`, `cred_spray`, `tunnel_manage`, `attack_path_suggest`,
  `os_hook`.

### `exploit_dev` (subagent)
- Role: custom exploit development, payload generation, PoC development, bypass
  techniques.
- Prompt: `exploit-dev.txt`. Steps: 250.
- Permissions (`agent.ts:424-447`): `bash`, `read`, `write`, `edit`, `grep`,
  `glob`, `state_query`, `state_update`, `os_hook`.

### `critic` (subagent)
- Role: finding validator — checks false positives, validates evidence, assigns
  severity. Read-only.
- Prompt: `critic.txt`. Steps: 50.
- Permissions (`agent.ts:448-470`): `state_query`, `read`, `grep`, `glob`,
  `knowledge`, with **`bash: deny`, `write: deny`, `edit: deny`**.

### `reflector` (subagent)
- Role: post-engagement reflection — extracts reusable patterns and generates
  learned skill files. Read-only engagement access.
- Prompt: `reflector.txt`. Steps: 50.
- Permissions (`agent.ts:471-494`): `state_query`, `read`, `write`, `grep`,
  `glob`, `knowledge`, with **`bash: deny`, `edit: deny`, `state_update: deny`**
  (it may write skill files but not mutate engagement state).

### `webapp` (subagent)
- Role: web application security — OWASP Top 10, API security, XSS, SQLi, SSRF,
  auth flaws.
- Prompt: `webapp.txt`. Steps: 150.
- Permissions (`agent.ts:495-526`): `bash`, `read`, `write`, `edit`, `grep`,
  `glob`, `webfetch`, `state_query`, `state_update`, `scope_check`,
  `gobuster_parse`, `nuclei_parse`, `sqlmap_parse`, `xss_detect`, `jwt_analyze`,
  `inject_probe`, `screenshot`.

## Hidden utility agents

These are primary-mode but `hidden: true`, used internally by the session
machinery and not selectable as the lead agent. All three deny every tool
(`*: deny`).

| Agent | Prompt | Purpose | Permissions |
|---|---|---|---|
| `compaction` | `agent/prompt/compaction.txt` | Context compaction | `*: deny` (`agent.ts:527-540`) |
| `title` | `agent/prompt/title.txt` | Session title generation (temperature 0.5) | `*: deny` (`agent.ts:542-556`) |
| `summary` | `agent/prompt/summary.txt` | Session summarization | `*: deny` (`agent.ts:558-571`) |

## User customization

Config under the `agent` key can override any field or disable an agent
(`agent.ts:575-602`): set `disable: true` to remove it, or supply `model`,
`prompt`, `description`, `temperature`, `top_p`, `mode`, `color`, `hidden`,
`steps`, `options`, or additional `permission` rules. Unknown agent keys create
new custom agents (`mode: "all"`, `native: false`). `p25 generate` can also
LLM-author a new agent definition from a description (`agent.ts:676-744`).
