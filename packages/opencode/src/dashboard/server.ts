// P25 Dashboard - a landing page plus a read-only web UI over engagement state,
// behind real session authentication.
//
// It reads the same on-disk engagement store the agents write to
// (`~/.p25/engagements/<name>/state.json` plus findings.md / changelog.json),
// so it reflects live progress without coupling to the Effect runtime. Served by
// Bun.serve; no build step, no framework. Read-only by design: the UI never
// mutates engagement state, only observes it.
//
// Auth model (self-hosted, single shared secret):
//   - The operator provisions an access password via --password or the
//     P25_DASHBOARD_PASSWORD env var. If neither is set, a random token is
//     generated at startup and printed once - the server is never silently open.
//   - `/` (landing) and `/login` are public. The dashboard (`/app`) and every
//     `/api/*` route require a valid session, so the "Get started" link only
//     reaches real engagement data after sign-in - verified users only.
//   - Sessions are HMAC-signed cookies (httpOnly, SameSite=Lax) keyed by a
//     per-process secret, with an expiry. Password comparison is constant-time.

import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import * as crypto from "node:crypto"

// Where engagements are read from. Defaults to the operator's home store; can be
// pointed elsewhere (e.g. a bundled sample dir on a serverless host) via env.
// Resolved lazily (per call) so a host can set the env var after this module loads.
function engagementsDir(): string {
  return process.env["P25_ENGAGEMENTS_DIR"] || path.join(os.homedir(), ".p25", "engagements")
}
const COOKIE = "p25_session"
const SESSION_TTL_MS = 12 * 60 * 60 * 1000 // 12 hours

export interface DashboardOptions {
  readonly port?: number
  readonly hostname?: string
  /** Access password. Falls back to P25_DASHBOARD_PASSWORD, then a generated token. */
  readonly password?: string
}

export interface DashboardHandle {
  readonly port: number
  readonly hostname: string
  readonly url: string
  /** The access password in effect (so the launcher can show a generated one). */
  readonly password: string
  /** True when the password was auto-generated (no operator secret supplied). */
  readonly generated: boolean
  stop(): void
}

// ---------------------------------------------------------------- engagement IO

function safeName(name: string): string | undefined {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(name)) return undefined
  return name
}

function listEngagements(): string[] {
  try {
    if (!fs.existsSync(engagementsDir())) return []
    return fs
      .readdirSync(engagementsDir())
      .filter((entry) => {
        if (entry.startsWith(".")) return false
        try {
          return fs.statSync(path.join(engagementsDir(), entry)).isDirectory()
        } catch {
          return false
        }
      })
      .sort()
  } catch {
    return []
  }
}

function readState(name: string): any | undefined {
  const safe = safeName(name)
  if (!safe) return undefined
  try {
    return JSON.parse(fs.readFileSync(path.join(engagementsDir(), safe, "state.json"), "utf-8"))
  } catch {
    return undefined
  }
}

function readFindings(name: string): string {
  const safe = safeName(name)
  if (!safe) return ""
  try {
    return fs.readFileSync(path.join(engagementsDir(), safe, "findings.md"), "utf-8")
  } catch {
    return ""
  }
}

function readChangelog(name: string): unknown[] {
  const safe = safeName(name)
  if (!safe) return []
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(engagementsDir(), safe, "changelog.json"), "utf-8"))
    return Array.isArray(raw) ? raw : []
  } catch {
    return []
  }
}

// Redact captured secret material before it leaves the process. The dashboard
// shows that a credential exists and what it unlocks, never the secret value.
function redactCredentials(state: any): any {
  if (!state || typeof state !== "object") return state
  const creds = state.credentials
  if (creds && typeof creds === "object") {
    for (const key of Object.keys(creds)) {
      const c = creds[key]
      if (c && typeof c === "object") {
        if (typeof c.password === "string" && c.password.length) c.password = "••••••••"
        if (typeof c.hash === "string" && c.hash.length) c.hash = c.hash.slice(0, 6) + "…(redacted)"
        if (typeof c.secret === "string" && c.secret.length) c.secret = "••••••••"
      }
    }
  }
  return state
}

// ---------------------------------------------------------------------- auth

function constantTimeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a).digest()
  const hb = crypto.createHash("sha256").update(b).digest()
  return crypto.timingSafeEqual(ha, hb)
}

function makeAuth(secret: string) {
  const sign = (value: string) => crypto.createHmac("sha256", secret).update(value).digest("base64url")
  return {
    issue(): string {
      const exp = String(Date.now() + SESSION_TTL_MS)
      return `${exp}.${sign(exp)}`
    },
    verify(token: string | undefined): boolean {
      if (!token) return false
      const dot = token.indexOf(".")
      if (dot < 0) return false
      const exp = token.slice(0, dot)
      const mac = token.slice(dot + 1)
      const expected = sign(exp)
      if (mac.length !== expected.length) return false
      if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) return false
      const ts = Number(exp)
      return Number.isFinite(ts) && ts > Date.now()
    },
  }
}

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.get("cookie")
  if (!header) return {}
  const out: Record<string, string> = {}
  for (const part of header.split(";")) {
    const i = part.indexOf("=")
    if (i < 0) continue
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim())
  }
  return out
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  })
}

function html(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", ...headers } })
}

function redirect(location: string, cookie?: string): Response {
  const headers: Record<string, string> = { location }
  if (cookie) headers["set-cookie"] = cookie
  return new Response(null, { status: 302, headers })
}

function safeNext(raw: string | null): string {
  // only allow local, same-origin paths to avoid open redirects
  if (!raw || !raw.startsWith("/") || raw.startsWith("//")) return "/app"
  return raw
}

// ---------------------------------------------------------------- the server

export interface DashboardHandler {
  /** Web-standard request handler - usable by Bun.serve, a serverless function, etc. */
  readonly handler: (req: Request) => Promise<Response>
  /** The access password in effect (so callers can show a generated one). */
  readonly password: string
  /** True when the password was auto-generated (no operator secret supplied). */
  readonly generated: boolean
}

// Build the request handler without binding a socket, so it can be served by
// Bun.serve (startDashboard) or by a serverless function on a public host.
export function createHandler(opts: DashboardOptions = {}): DashboardHandler {
  const envPassword = process.env["P25_DASHBOARD_PASSWORD"]
  const supplied = opts.password || envPassword || ""
  const generated = supplied.length === 0
  const password = generated ? crypto.randomBytes(18).toString("base64url") : supplied
  // Stable secret (survives restarts) if provided, else per-process random.
  const auth = makeAuth(process.env["P25_DASHBOARD_SECRET"] || crypto.randomBytes(32).toString("hex"))

  async function handle(req: Request): Promise<Response> {
    const url = new URL(req.url)
    const p = url.pathname
    const authed = auth.verify(parseCookies(req)[COOKIE])
    // Mark session cookies Secure when the request reached us over HTTPS - directly
    // or via a TLS-terminating proxy (which sets x-forwarded-proto).
    const secureAttr =
      url.protocol === "https:" || req.headers.get("x-forwarded-proto") === "https" ? "; Secure" : ""

    // public routes
    if (p === "/favicon.svg" || p === "/favicon.ico") {
      return new Response(FAVICON_SVG, {
        status: 200,
        headers: { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=86400" },
      })
    }
    if (p === "/" || p === "/index.html") return html(LANDING_HTML)
    if (p === "/login" && req.method === "GET") {
      if (authed) return redirect(safeNext(url.searchParams.get("next")))
      return html(loginHtml(safeNext(url.searchParams.get("next")), false))
    }
    if (p === "/login" && req.method === "POST") {
      const form = await req.formData().catch(() => null)
      const pw = form ? String(form.get("password") ?? "") : ""
      const next = safeNext(form ? String(form.get("next") ?? "/app") : "/app")
      if (pw && constantTimeEqual(pw, password)) {
        const cookie = `${COOKIE}=${auth.issue()}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secureAttr}`
        return redirect(next, cookie)
      }
      return html(loginHtml(next, true), 401)
    }
    if (p === "/logout") {
      return redirect("/", `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureAttr}`)
    }

    // protected routes
    if (p === "/app" || p === "/dashboard") {
      if (!authed) return redirect(`/login?next=${encodeURIComponent("/app")}`)
      return html(DASHBOARD_HTML)
    }
    if (p.startsWith("/api/")) {
      if (!authed) return json({ error: "unauthorized" }, 401)
      const parts = p.split("/").filter(Boolean) // ["api","engagements",...]
      if (p === "/api/engagements") {
        const names = listEngagements()
        const summary = names.map((name) => {
          const s = readState(name)
          const hosts = s?.hosts ? Object.keys(s.hosts).length : 0
          let vulns = 0
          if (s?.hosts) for (const h of Object.values<any>(s.hosts)) vulns += h.vulnerabilities?.length ?? 0
          return {
            name,
            phase: s?.current_phase ?? "unknown",
            mode: s?.mode ?? "unknown",
            hosts,
            vulns,
            creds: s?.credentials ? Object.keys(s.credentials).length : 0,
            updated_at: s?.updated_at ?? null,
            goal: s?.goal?.text ?? null,
          }
        })
        return json({ engagements: summary })
      }
      if (parts[1] === "engagements" && parts[2]) {
        const name = decodeURIComponent(parts[2])
        if (parts[3] === "findings") return json({ findings: readFindings(name) })
        if (parts[3] === "changelog") return json({ changelog: readChangelog(name).slice(-200) })
        const state = readState(name)
        if (!state) return json({ error: "engagement not found" }, 404)
        return json({ state: redactCredentials(state) })
      }
      return json({ error: "not found" }, 404)
    }

    return html(LANDING_HTML, 404)
  }

  return { handler: handle, password, generated }
}

export async function startDashboard(opts: DashboardOptions = {}): Promise<DashboardHandle> {
  const hostname = opts.hostname ?? "127.0.0.1"
  const { handler, password, generated } = createHandler(opts)
  const server = Bun.serve({ port: opts.port ?? 7325, hostname, fetch: handler })
  const port: number = server.port ?? opts.port ?? 7325
  return {
    port,
    hostname,
    url: `http://${hostname === "0.0.0.0" ? "localhost" : hostname}:${port}`,
    password,
    generated,
    stop: () => server.stop(true),
  }
}

// ------------------------------------------------------------------- markup

const SHELL_CSS = /* css */ `
  :root{
    --bg:#0b0e14; --panel:#131722; --panel2:#1a1f2e; --line:#232a3b;
    --txt:#e6edf3; --dim:#8b97a8; --accent:#ff4d4f; --accent2:#4da3ff; --ok:#3fb950;
  }
  *{box-sizing:border-box}
  html,body{margin:0}
  body{background:var(--bg);color:var(--txt);
    font:15px/1.6 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
    -webkit-font-smoothing:antialiased}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  a{color:var(--accent2);text-decoration:none}
  a:hover{text-decoration:underline}
  .wrap{max-width:960px;margin:0 auto;padding:0 24px}
  .brand{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:700;letter-spacing:2px;font-size:18px;color:var(--accent)}
  .brand span{color:var(--txt)}
  .btn{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);background:var(--panel2);
    color:var(--txt);padding:10px 16px;border-radius:8px;font-weight:600;cursor:pointer;font:inherit}
  .btn:hover{border-color:#33405a;text-decoration:none}
  .btn-primary{background:var(--accent);border-color:var(--accent);color:#120405}
  .btn-primary:hover{background:#ff6163;border-color:#ff6163}
`

// P25 brand mark, served at /favicon.svg and referenced by every page. A dark
// rounded tile with the "P25" wordmark - red "P", light "25" - matching the UI.
const FAVICON_SVG = /* svg */ `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="104" fill="#0b0e14"/><rect x="12" y="12" width="488" height="488" rx="94" fill="none" stroke="#232a3b" stroke-width="14"/><text x="256" y="256" text-anchor="middle" dominant-baseline="central" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-weight="700" font-size="224" letter-spacing="-8"><tspan fill="#ff4d4f">P</tspan><tspan fill="#e6edf3">25</tspan></text></svg>`

const FAVICON_LINKS = /* html */ `<link rel="icon" type="image/svg+xml" href="/favicon.svg" />
<link rel="apple-touch-icon" href="/favicon.svg" />
<meta name="theme-color" content="#0b0e14" />`

const LANDING_HTML = /* html */ `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<title>P25 - AI Penetration Testing Platform</title>
<meta name="description" content="P25 runs a coordinator and twelve specialist security agents over one shared engagement state - reconnaissance, enumeration, exploitation and validation, inside a scope you authorize. Self-hosted and open source." />
${FAVICON_LINKS}
<style>${SHELL_CSS}
  header{border-bottom:1px solid var(--line);position:sticky;top:0;background:rgba(11,14,20,.86);backdrop-filter:blur(8px);z-index:20}
  header .wrap{display:flex;align-items:center;gap:20px;height:60px}
  header nav{margin-left:auto;display:flex;gap:22px;align-items:center;font-size:14px}
  header nav a{color:var(--dim)} header nav a:hover{color:var(--txt)}
  @media(max-width:620px){header nav a.hideSm{display:none}}
  .hero{padding:78px 0 40px}
  .eyebrow{color:var(--accent);font-size:13px;letter-spacing:2px;text-transform:uppercase;font-weight:600;margin-bottom:18px}
  h1{font-size:50px;line-height:1.08;margin:0 0 20px;letter-spacing:-1px;max-width:15ch}
  .lede{font-size:18px;color:var(--dim);max-width:62ch;margin:0 0 32px}
  .cta{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
  .rule{border:0;border-top:1px solid var(--line);margin:60px 0}
  .statband{display:flex;gap:46px;flex-wrap:wrap;margin-top:40px;padding-top:28px;border-top:1px solid var(--line)}
  .statband .n{font-size:28px;font-weight:700;color:var(--txt)}
  .statband .l{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-top:2px}
  .sec-h{color:var(--accent);font-size:13px;letter-spacing:2px;text-transform:uppercase;font-weight:600;margin:0 0 8px}
  .sec-t{font-size:28px;margin:0 0 12px;letter-spacing:-.4px}
  .sec-l{color:var(--dim);max-width:66ch;margin:0 0 28px;font-size:16px}
  .grid4{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
  .tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
  .tile h4{margin:0 0 7px;font-size:15px}
  .tile p{margin:0;color:var(--dim);font-size:13.5px}
  .agents{display:grid;grid-template-columns:repeat(auto-fill,minmax(192px,1fr));gap:12px}
  .ag{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 15px;transition:border-color .15s}
  .ag:hover{border-color:#33405a}
  .ag .nm{font-family:ui-monospace,monospace;color:var(--txt);font-weight:700;font-size:13px}
  .ag .nm b{color:var(--accent);font-weight:700}
  .ag .ro{color:var(--dim);font-size:12.5px;margin-top:4px;line-height:1.45}
  .ag .co{display:inline-block;margin-top:9px;font-size:10px;letter-spacing:1px;text-transform:uppercase;color:var(--accent2);border:1px solid var(--line);border-radius:20px;padding:1px 9px}
  .steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}
  .step{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 17px}
  .step .no{font-family:ui-monospace,monospace;color:var(--accent);font-weight:700;font-size:12px;letter-spacing:2px}
  .step h4{margin:8px 0 7px;font-size:15px}
  .step p{margin:0;color:var(--dim);font-size:13.5px}
  .pills{display:flex;flex-wrap:wrap;gap:9px}
  .pill2{border:1px solid var(--line);background:var(--panel);border-radius:8px;padding:7px 12px;font-family:ui-monospace,monospace;font-size:12.5px;color:var(--txt)}
  .term{background:#0d1017;border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-top:12px}
  .term .bar{display:flex;gap:6px;padding:11px 14px;border-bottom:1px solid var(--line)}
  .term .bar i{width:11px;height:11px;border-radius:50%;background:#2b3345;display:inline-block}
  .term pre{margin:0;padding:18px;font-family:ui-monospace,monospace;font-size:13px;line-height:1.7;overflow:auto}
  .term .c{color:var(--dim)} .term .g{color:var(--ok)} .term .r{color:var(--accent)} .term .b{color:var(--accent2)}
  .note{display:flex;gap:14px;align-items:flex-start;background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:12px;padding:18px 20px}
  .note .ic{color:var(--accent);font-size:20px;line-height:1.1}
  .note p{margin:0;color:var(--dim);font-size:14px}
  .note b{color:var(--txt)}
  .ctaband{text-align:center;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:46px 24px}
  .ctaband h3{font-size:26px;margin:0 0 10px;letter-spacing:-.3px}
  .ctaband p{color:var(--dim);margin:0 0 24px}
  footer{border-top:1px solid var(--line);margin-top:68px;padding:28px 0;color:var(--dim);font-size:13px}
  footer .wrap{display:flex;gap:16px;flex-wrap:wrap;align-items:center}
  footer .sp{margin-left:auto}
  @media(max-width:860px){.grid4{grid-template-columns:1fr 1fr}}
  @media(max-width:720px){h1{font-size:36px}.sec-t{font-size:23px}.statband{gap:30px}}
  @media(max-width:480px){.grid4{grid-template-columns:1fr}}
</style></head>
<body>
<header><div class="wrap">
  <div class="brand">P<span>25</span></div>
  <nav>
    <a class="hideSm" href="#agents">Agents</a>
    <a class="hideSm" href="#how">How it works</a>
    <a class="hideSm" href="#security">Security</a>
    <a href="https://github.com/stan-ley-tech/P25" target="_blank" rel="noopener">GitHub</a>
    <a href="/app">Dashboard</a>
  </nav>
</div></header>

<main class="wrap">
  <section class="hero">
    <div class="eyebrow">AI penetration testing · self-hosted · open source</div>
    <h1>An AI red team that stays in scope.</h1>
    <p class="lede">P25 runs a coordinator and twelve specialist security agents over one shared
      engagement state - reconnaissance, enumeration, exploitation and validation, all inside a
      boundary you authorize. Every finding is corroborated, evidence-backed, and traceable to the
      tool that produced it.</p>
    <div class="cta">
      <a class="btn btn-primary" href="/app">Get started →</a>
      <a class="btn" href="https://github.com/stan-ley-tech/P25" target="_blank" rel="noopener">View on GitHub</a>
      <a class="btn" href="https://github.com/stan-ley-tech/P25/blob/main/docs/SECURITY.md" target="_blank" rel="noopener">Security model</a>
    </div>
    <div class="statband">
      <div><div class="n">13</div><div class="l">specialist agents</div></div>
      <div><div class="n">20+</div><div class="l">LLM providers</div></div>
      <div><div class="n">30+</div><div class="l">built-in tools</div></div>
      <div><div class="n">100%</div><div class="l">self-hosted</div></div>
    </div>
  </section>

  <hr class="rule" />

  <section>
    <div class="sec-h">Why P25</div>
    <h2 class="sec-t">Built for engagements you have to defend.</h2>
    <p class="sec-l">Autonomy is only worth it if you can trust the output and contain the blast
      radius. P25 is designed around four non-negotiables.</p>
    <div class="grid4">
      <div class="tile"><h4>Hard scope boundary</h4><p>Scope is enforced in code, deny-by-default. Out-of-scope targets are refused - no model instruction can widen it.</p></div>
      <div class="tile"><h4>Evidence, not assertions</h4><p>Confidence is derived from corroboration. Unproven "confirmed" findings are downgraded automatically.</p></div>
      <div class="tile"><h4>Persistent state</h4><p>Hosts, services, findings and credentials live in one engagement that survives restarts.</p></div>
      <div class="tile"><h4>Yours to run</h4><p>Self-hosted, on your own provider keys. Captured secrets are redacted before they reach the UI.</p></div>
    </div>
  </section>

  <hr class="rule" />

  <section id="agents">
    <div class="sec-h">Specialist agents</div>
    <h2 class="sec-t">One coordinator. Twelve specialists.</h2>
    <p class="sec-l">The pentest coordinator plans the engagement and delegates to focused subagents
      that run in parallel over the shared state - the strategist-operator split that outperforms a
      single generalist loop.</p>
    <div class="agents">
      <div class="ag"><div class="nm"><b>pentest</b></div><div class="ro">Coordinator - plans the engagement, delegates, and executes directly.</div><span class="co">primary</span></div>
      <div class="ag"><div class="nm"><b>recon</b></div><div class="ro">Passive and active reconnaissance.</div><span class="co">primary</span></div>
      <div class="ag"><div class="nm"><b>scanner</b></div><div class="ro">Parallel port and vulnerability scanning.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>enumerator</b></div><div class="ro">Deep service enumeration - SMB, LDAP, web and more.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>webapp</b></div><div class="ro">OWASP Top 10, API security, XSS, SQLi, SSRF.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>exploiter</b></div><div class="ro">Targeted exploitation of confirmed weaknesses.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>identity</b></div><div class="ro">Active Directory, Kerberos, LDAP, NTLM, certificates.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>infrastructure</b></div><div class="ro">SNMP, RDP, SSH, FTP, databases, misconfigurations.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>post_exploit</b></div><div class="ro">Lateral movement, privilege escalation, persistence.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>exploit_dev</b></div><div class="ro">Custom exploits, payloads and PoC development.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>critic</b></div><div class="ro">Validates evidence and kills false positives. Read-only.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>reporter</b></div><div class="ro">Builds the report from engagement state.</div><span class="co">subagent</span></div>
      <div class="ag"><div class="nm"><b>reflector</b></div><div class="ro">Post-engagement learning - records what worked.</div><span class="co">subagent</span></div>
    </div>
  </section>

  <hr class="rule" />

  <section id="how">
    <div class="sec-h">How it works</div>
    <h2 class="sec-t">From authorization to report.</h2>
    <div class="steps">
      <div class="step"><div class="no">01</div><h4>Authorize scope</h4><p>Define targets, domains, CIDRs and exclusions. The boundary is enforced in code, deny-by-default.</p></div>
      <div class="step"><div class="no">02</div><h4>Recon & scan</h4><p>Map hosts and services. Parsers ingest nmap and nuclei output straight into engagement state.</p></div>
      <div class="step"><div class="no">03</div><h4>Delegate</h4><p>The coordinator spawns specialists in parallel for enumeration, web, identity and exploitation.</p></div>
      <div class="step"><div class="no">04</div><h4>Validate</h4><p>The critic checks corroboration and downgrades anything unproven before it becomes a finding.</p></div>
      <div class="step"><div class="no">05</div><h4>Report</h4><p>Generate a traceable report - every finding linked back to the tool and command behind it.</p></div>
    </div>
  </section>

  <hr class="rule" />

  <section>
    <div class="sec-h">Integrations</div>
    <h2 class="sec-t">Plugs into the tools you already run.</h2>
    <p class="sec-l">Built-in parsers ingest real tool output straight into engagement state - run the
      tool, P25 structures the result and routes it to the right agent.</p>
    <div class="pills">
      <span class="pill2">nmap</span><span class="pill2">nuclei</span><span class="pill2">netexec</span>
      <span class="pill2">gobuster</span><span class="pill2">feroxbuster</span><span class="pill2">ffuf</span>
      <span class="pill2">httpx</span><span class="pill2">sqlmap</span><span class="pill2">BloodHound</span>
      <span class="pill2">Impacket</span><span class="pill2">hashcat</span><span class="pill2">hydra</span>
      <span class="pill2">chisel</span><span class="pill2">ligolo</span><span class="pill2">certipy</span>
    </div>
  </section>

  <hr class="rule" />

  <section>
    <div class="mono" style="color:var(--dim);font-size:13px;margin-bottom:6px">Get going in three commands</div>
    <div class="term">
      <div class="bar"><i></i><i></i><i></i></div>
      <pre><span class="c"># connect a provider, then start an engagement</span>
<span class="g">$</span> p25 auth login
<span class="g">$</span> p25 <span class="c"># interactive - create engagement, set scope, assess your lab</span>
<span class="g">$</span> p25 dashboard <span class="c"># this UI, live and read-only</span></pre>
    </div>
  </section>

  <hr class="rule" />

  <section id="security">
    <div class="note">
      <div class="ic">⚠</div>
      <p><b>Authorized testing only.</b> P25 is built for work you are permitted to do. Scope is
        enforced deny-by-default, actions outside it are refused, and captured secrets are redacted
        before they leave the process - but you remain responsible for holding authorization for
        every target.</p>
    </div>
  </section>

  <section style="margin-top:40px">
    <div class="ctaband">
      <h3>Start your first engagement</h3>
      <p>Connect a provider, set your scope, and let the team get to work.</p>
      <div class="cta" style="justify-content:center">
        <a class="btn btn-primary" href="/app">Open the dashboard →</a>
        <a class="btn" href="https://github.com/stan-ley-tech/P25/tree/main/docs" target="_blank" rel="noopener">Read the docs</a>
      </div>
    </div>
  </section>
</main>

<footer><div class="wrap">
  <span>MIT licensed · built on OpenCode</span>
  <span class="sp">⚠ Authorized testing only - you are responsible for authorization.</span>
</div></footer>
</body></html>`

function loginHtml(next: string, error: boolean): string {
  const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c] as string))
  return /* html */ `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sign in · P25</title>
${FAVICON_LINKS}
<style>${SHELL_CSS}
  .center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
  .card{width:100%;max-width:380px;border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:28px}
  .card .brand{font-size:22px;display:block;margin-bottom:6px}
  .card h1{font-size:16px;margin:0 0 4px;font-weight:600}
  .card p{color:var(--dim);font-size:13px;margin:0 0 22px}
  label{display:block;font-size:12px;color:var(--dim);margin-bottom:7px;letter-spacing:.5px;text-transform:uppercase}
  input{width:100%;background:#0d1017;border:1px solid var(--line);border-radius:8px;color:var(--txt);
    padding:11px 13px;font:inherit;margin-bottom:16px}
  input:focus{outline:none;border-color:var(--accent2)}
  .err{color:var(--accent);font-size:13px;margin:0 0 16px;display:${error ? "block" : "none"}}
  button{width:100%}
  .back{display:block;text-align:center;margin-top:18px;color:var(--dim);font-size:13px}
</style></head>
<body><div class="center">
  <form class="card" method="POST" action="/login">
    <span class="brand">P<span style="color:var(--txt)">25</span></span>
    <h1>Sign in to the dashboard</h1>
    <p>This engagement data is restricted to verified users. Enter your access token to continue.</p>
    <p class="err">Incorrect access token. Try again.</p>
    <input type="hidden" name="next" value="${esc(next)}" />
    <label for="password">Access token</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required />
    <button class="btn btn-primary" type="submit">Sign in</button>
    <a class="back" href="/">← Back to home</a>
  </form>
</div></body></html>`
}

const DASHBOARD_HTML = /* html */ `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>P25 - Engagement Dashboard</title>
${FAVICON_LINKS}
<style>
  :root{
    --bg:#0b0e14; --panel:#131722; --panel2:#1a1f2e; --line:#232a3b;
    --txt:#e6edf3; --dim:#8b97a8; --accent:#ff4d4f; --accent2:#4da3ff;
    --crit:#ff4d4f; --high:#ff8c42; --med:#ffd166; --low:#4da3ff; --info:#8b97a8;
    --ok:#3fb950;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  header{display:flex;align-items:center;gap:16px;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
  .logo{font-weight:700;letter-spacing:2px;color:var(--accent);font-size:20px}
  .logo span{color:var(--txt)}
  .tagline{color:var(--dim);font-size:12px}
  select{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:6px 10px;font:inherit}
  main{padding:20px;max-width:1200px;margin:0 auto}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
  .card .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:1px}
  .card .v{font-size:24px;font-weight:700;margin-top:4px}
  section{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:18px;overflow:hidden}
  section h2{margin:0;padding:12px 16px;font-size:13px;letter-spacing:1px;text-transform:uppercase;color:var(--dim);border-bottom:1px solid var(--line);background:var(--panel2)}
  .body{padding:12px 16px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
  th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase}
  tr:last-child td{border-bottom:none}
  .pill{display:inline-block;padding:1px 8px;border-radius:20px;font-size:11px;font-weight:700}
  .sev-critical{background:rgba(255,77,79,.15);color:var(--crit)}
  .sev-high{background:rgba(255,140,66,.15);color:var(--high)}
  .sev-medium{background:rgba(255,209,102,.15);color:var(--med)}
  .sev-low{background:rgba(77,163,255,.15);color:var(--low)}
  .sev-info{background:rgba(139,151,168,.15);color:var(--info)}
  .st-confirmed{color:var(--crit);font-weight:700}
  .st-exploited{color:var(--accent);font-weight:700}
  .st-suspected{color:var(--med)}
  .st-observed{color:var(--dim)}
  .st-false_positive{color:var(--dim);text-decoration:line-through}
  .mono{color:var(--dim)}
  pre{white-space:pre-wrap;word-break:break-word;margin:0;color:var(--txt);font-size:12px;max-height:420px;overflow:auto}
  .empty{color:var(--dim);padding:10px 0}
  .right{margin-left:auto;display:flex;align-items:center;gap:12px}
  .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);display:inline-block}
  .muted{color:var(--dim);font-size:12px}
  a{color:var(--accent2)}
</style>
</head>
<body>
<header>
  <div class="logo">P<span>25</span></div>
  <div class="tagline">Engagement Dashboard</div>
  <div class="right">
    <span class="muted"><span class="dot"></span> live</span>
    <select id="sel"></select>
    <a class="muted" href="/logout">sign out</a>
  </div>
</header>
<main id="app"><p class="empty">Loading…</p></main>
<script>
const esc=(s)=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
let current=null;
async function getJSON(u){const r=await fetch(u);if(r.status===401){location.href="/login?next=%2Fapp";throw new Error("unauthorized");}if(!r.ok)throw new Error(r.status);return r.json();}
async function loadList(){
  const {engagements}=await getJSON("/api/engagements");
  const sel=document.getElementById("sel");
  if(!engagements.length){document.getElementById("app").innerHTML='<section><h2>No engagements</h2><div class="body"><p class="empty">Create one in the P25 CLI, then run an assessment. This page auto-refreshes.</p></div></section>';sel.innerHTML="";return;}
  const prev=current||engagements[0].name;
  sel.innerHTML=engagements.map(e=>'<option value="'+esc(e.name)+'">'+esc(e.name)+' - '+esc(e.phase)+'</option>').join("");
  current=engagements.some(e=>e.name===prev)?prev:engagements[0].name;
  sel.value=current;
  render();
}
function sevClass(s){return "sev-"+String(s||"info").toLowerCase();}
function stClass(s){return "st-"+String(s||"observed").toLowerCase();}
async function render(){
  if(!current)return;
  const app=document.getElementById("app");
  try{
    const {state}=await getJSON("/api/engagements/"+encodeURIComponent(current));
    const hosts=state.hosts||{};
    const hostArr=Object.values(hosts);
    let vulns=[];for(const h of hostArr){for(const v of (h.vulnerabilities||[])){vulns.push(Object.assign({host:h.ip||h.hostname},v));}}
    const order={critical:0,high:1,medium:2,low:3,info:4};
    vulns.sort((a,b)=>(order[(a.severity||"info").toLowerCase()]??9)-(order[(b.severity||"info").toLowerCase()]??9));
    const creds=Object.values(state.credentials||{});
    const objectives=Object.values(state.objectives||{});
    const scope=state.scope||{};
    const counts={critical:0,high:0,medium:0,low:0,info:0};
    for(const v of vulns){const k=(v.severity||"info").toLowerCase();if(k in counts)counts[k]++;}
    let html="";
    html+='<div class="cards">';
    html+=card("Phase",esc(state.current_phase||"-"));
    html+=card("Mode",esc(state.mode||"-"));
    html+=card("Hosts",hostArr.length);
    html+=card("Findings",vulns.length);
    html+=card("Credentials",creds.length);
    html+=card("Critical/High",counts.critical+" / "+counts.high);
    html+='</div>';
    if(state.goal){html+='<section><h2>Goal</h2><div class="body">'+esc(state.goal.text)+' <span class="pill '+stClass(state.goal.status)+'">'+esc(state.goal.status||"")+'</span></div></section>';}
    html+='<section><h2>Authorized Scope</h2><div class="body">';
    const inScope=[].concat(scope.targets||[],scope.domains||[],scope.ips||[],scope.cidrs||[]);
    html+='<div><b>In scope:</b> '+(inScope.length?inScope.map(esc).join(", "):'<span class="empty">none set</span>')+'</div>';
    if((scope.excludes||[]).length)html+='<div><b>Excluded:</b> '+scope.excludes.map(esc).join(", ")+'</div>';
    html+='</div></section>';
    html+='<section><h2>Hosts & Services</h2><div class="body">';
    if(!hostArr.length)html+='<p class="empty">No hosts discovered yet.</p>';
    else{html+='<table><thead><tr><th>Host</th><th>OS</th><th>Services</th></tr></thead><tbody>';
      for(const h of hostArr){const svc=(h.services||[]).map(s=>esc((s.port||"?")+"/"+(s.protocol||"tcp")+" "+(s.name||s.service||"")+(s.version?(" "+s.version):""))).join("<br>");
        html+='<tr><td>'+esc(h.ip||h.hostname||"?")+(h.hostname&&h.ip?'<br><span class="mono">'+esc(h.hostname)+'</span>':'')+'</td><td>'+esc(h.os||"-")+'</td><td>'+(svc||'<span class="mono">-</span>')+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    html+='<section><h2>Findings</h2><div class="body">';
    if(!vulns.length)html+='<p class="empty">No findings recorded.</p>';
    else{html+='<table><thead><tr><th>Severity</th><th>Title</th><th>Host</th><th>Status</th><th>Conf.</th></tr></thead><tbody>';
      for(const v of vulns){html+='<tr><td><span class="pill '+sevClass(v.severity)+'">'+esc(v.severity||"info")+'</span></td><td>'+esc(v.title||v.name||"-")+'</td><td>'+esc(v.host||"-")+'</td><td class="'+stClass(v.status)+'">'+esc(v.status||"observed")+'</td><td>'+esc(v.confidence!=null?Number(v.confidence).toFixed(2):"-")+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    html+='<section><h2>Credentials <span class="muted">(secrets redacted)</span></h2><div class="body">';
    if(!creds.length)html+='<p class="empty">No credentials captured.</p>';
    else{html+='<table><thead><tr><th>Username</th><th>Type</th><th>Domain</th><th>Value</th></tr></thead><tbody>';
      for(const c of creds){html+='<tr><td>'+esc(c.username||"-")+'</td><td>'+esc(c.type||"-")+'</td><td>'+esc(c.domain||"-")+'</td><td class="mono">'+esc(c.password||c.hash||c.secret||"-")+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    if(objectives.length){html+='<section><h2>Objectives</h2><div class="body"><table><tbody>';
      for(const o of objectives){html+='<tr><td>'+esc(o.description||o.name||"-")+'</td><td><span class="pill '+stClass(o.status)+'">'+esc(o.status||"")+'</span></td></tr>';}
      html+='</tbody></table></div></section>';}
    const {findings}=await getJSON("/api/engagements/"+encodeURIComponent(current)+"/findings");
    html+='<section><h2>findings.md</h2><div class="body"><pre>'+(findings?esc(findings):'<span class="empty">empty</span>')+'</pre></div></section>';
    html+='<p class="muted">Updated '+esc(state.updated_at||"")+' · refreshes every 5s</p>';
    app.innerHTML=html;
  }catch(e){if(e.message!=="unauthorized")app.innerHTML='<section><h2>Error</h2><div class="body"><p class="empty">Could not load engagement: '+esc(e.message)+'</p></div></section>';}
}
function card(k,v){return '<div class="card"><div class="k">'+k+'</div><div class="v">'+v+'</div></div>';}
document.getElementById("sel").addEventListener("change",e=>{current=e.target.value;render();});
loadList();
setInterval(()=>{loadList().catch(()=>{});},5000);
</script>
</body>
</html>`
