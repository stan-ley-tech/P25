# P25 Testing & Local Lab

## Running the test suites

Tests use `bun test`. Run per package (do not run `bun test` from the repo root -
it is intentionally disabled).

```bash
# core: engagement engine, scope, persistence, policy
cd packages/core && bun test

# app/tools: parsers, scope enforcement, CLI, end-to-end pipeline
cd packages/opencode && bun test
```

Typecheck the whole workspace:

```bash
bun turbo typecheck            # on a memory-constrained machine: --concurrency=1
```

## What is verified

The following suites were run and pass on Linux (bun 1.4.x):

| Suite | Result |
|---|---|
| core engagement / scope / state / agent / persistence (13 files) | 179 pass / 0 fail |
| core scope-policy (hard-gate decisions) | 9 pass / 0 fail |
| opencode tool suite (`test/tool/`, skill scope, e2e) | 313 pass / 2 fail* |
| full workspace typecheck (`bun turbo typecheck`) | 18/18 packages |
| production single-binary build + smoke test | pass (`p25 --version`) |

\* The 2 remaining failures are **inherited test-infrastructure gaps** from the
upstream fork, not product defects:
- `tool.skill > execute returns skill content block with files` - the test's
  temp-directory skill is not discovered by the skill loader in the sandbox.
- `tool.registry > preserves Zod arg descriptions from older config-scoped plugin
  packages` - a temp-dir module can't resolve the `@p25/plugin` workspace package
  from outside the repo.

Both are harness/resolution issues isolated to the test temp directories; they do
not affect the shipped tool behavior. They are tracked in `docs/ROADMAP.md`.

Tests that are environment-sensitive are guarded: the "OS denies write access"
test is skipped under root (uid 0 bypasses permission bits), and the OpenCode
code-mode `execute` test is skipped (code mode is not a P25 feature).

## End-to-end deterministic pipeline

`packages/opencode/test/p25-e2e.test.ts` exercises the real security machinery
**without an LLM**, against a live local HTTP fixture:

1. Start a local intentionally-vulnerable HTTP fixture (reflects `?q=` unsanitized).
2. Create an engagement and set an authorized scope (loopback only).
3. Run the **real `nmap` binary** against the fixture port and parse the XML into
   engagement state with `nmap_parse`; assert the host/service appears.
4. Run `inject_probe` **out of scope** → asserts it is blocked with zero requests.
5. Run `inject_probe` **in scope** against the live fixture → asserts requests are
   sent.
6. Generate a report with `report_gen` → asserts it contains the host.
7. Reload the engagement from disk → asserts hosts and scope persisted.

This proves the full data path (scan → parse → state → scope-gated active probe →
report → persistence) and the hard scope boundary end to end. `nmap` must be
installed for this test (`apt-get install -y nmap`).

## Local lab targets

P25 is meant to be practiced against intentionally-vulnerable, locally-controlled
targets - never unrelated production systems. Recommended:

- **OWASP Juice Shop** - `docker run --rm -p 3000:3000 bkimminich/juice-shop`
- **DVWA** - `docker run --rm -p 8080:80 vulnerables/web-dvwa`
- **WebGoat** - `docker run --rm -p 8081:8080 webgoat/webgoat`
- **Custom HTTP fixtures** - the e2e test's in-process fixture is the minimal
  example; any local server you control works.

Then scope the engagement to the loopback address/port and drive P25 against it.

## Manual end-to-end walkthrough (with an LLM provider)

With a provider configured (`p25 auth login`), the full agent-driven lifecycle is:

```bash
p25 auth login                       # configure a provider + key
p25                                  # start interactive TUI
# in-session:
#   create an engagement, set scope to your local lab target,
#   /scope to confirm, then ask P25 to scan & enumerate the target.
#   /status /targets /vulns /creds to inspect state, /report to generate a report.
# quit, relaunch `p25`, resume the engagement - state is restored from ~/.p25.
p25 dashboard                        # watch engagement state live in the browser
```

The agent orchestration step requires a working LLM provider API key - the one
external dependency for the full autonomous flow. The deterministic pipeline
above (and the e2e test) needs no provider.
