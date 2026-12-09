// P25 Dashboard — a dependency-light read-only web UI over engagement state.
//
// It reads the same on-disk engagement store the agents write to
// (`~/.p25/engagements/<name>/state.json` plus findings.md / changelog.json),
// so it reflects live progress without coupling to the Effect runtime. Served
// by Bun.serve; no build step, no framework. Read-only by design: the UI never
// mutates engagement state, only observes it.

import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"

const ENGAGEMENTS_DIR = path.join(os.homedir(), ".p25", "engagements")

export interface DashboardOptions {
  readonly port?: number
  readonly hostname?: string
}

export interface DashboardHandle {
  readonly port: number
  readonly hostname: string
  readonly url: string
  stop(): void
}

function safeName(name: string): string | undefined {
  // Engagement names are validated at creation (see EngagementStore), but the
  // dashboard accepts arbitrary path segments from the URL, so re-validate to
  // prevent traversal out of the engagements directory.
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(name)) return undefined
  return name
}

function listEngagements(): string[] {
  try {
    if (!fs.existsSync(ENGAGEMENTS_DIR)) return []
    return fs
      .readdirSync(ENGAGEMENTS_DIR)
      .filter((entry) => {
        if (entry.startsWith(".")) return false
        try {
          return fs.statSync(path.join(ENGAGEMENTS_DIR, entry)).isDirectory()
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
  const p = path.join(ENGAGEMENTS_DIR, safe, "state.json")
  try {
    return JSON.parse(fs.readFileSync(p, "utf-8"))
  } catch {
    return undefined
  }
}

function readFindings(name: string): string {
  const safe = safeName(name)
  if (!safe) return ""
  try {
    return fs.readFileSync(path.join(ENGAGEMENTS_DIR, safe, "findings.md"), "utf-8")
  } catch {
    return ""
  }
}

function readChangelog(name: string): unknown[] {
  const safe = safeName(name)
  if (!safe) return []
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(ENGAGEMENTS_DIR, safe, "changelog.json"), "utf-8"))
    return Array.isArray(raw) ? raw : []
  } catch {
    return []
  }
}

// Redact anything that looks like captured secret material before it leaves the
// process. The engagement store holds loot (passwords, hashes, tickets); the
// dashboard shows that a credential was found and what it unlocks, never the
// secret value itself.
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

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  })
}

function handle(req: Request): Response {
  const url = new URL(req.url)
  const parts = url.pathname.split("/").filter(Boolean)

  if (url.pathname === "/" || url.pathname === "/index.html") {
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8" } })
  }
  if (url.pathname === "/api/engagements") {
    const names = listEngagements()
    const summary = names.map((name) => {
      const s = readState(name)
      const hosts = s?.hosts ? Object.keys(s.hosts).length : 0
      let vulns = 0
      if (s?.hosts) for (const h of Object.values<any>(s.hosts)) vulns += (h.vulnerabilities?.length ?? 0)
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
  if (parts[0] === "api" && parts[1] === "engagements" && parts[2]) {
    const name = decodeURIComponent(parts[2])
    if (parts[3] === "findings") return json({ findings: readFindings(name) })
    if (parts[3] === "changelog") return json({ changelog: readChangelog(name).slice(-200) })
    const state = readState(name)
    if (!state) return json({ error: "engagement not found" }, 404)
    return json({ state: redactCredentials(state) })
  }
  return json({ error: "not found" }, 404)
}

export async function startDashboard(opts: DashboardOptions = {}): Promise<DashboardHandle> {
  const hostname = opts.hostname ?? "127.0.0.1"
  const server = Bun.serve({ port: opts.port ?? 7325, hostname, fetch: handle })
  const port: number = server.port ?? opts.port ?? 7325
  return {
    port,
    hostname,
    url: `http://${hostname === "0.0.0.0" ? "localhost" : hostname}:${port}`,
    stop: () => server.stop(true),
  }
}

const HTML = /* html */ `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>P25 — Engagement Dashboard</title>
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
  </div>
</header>
<main id="app"><p class="empty">Loading…</p></main>
<script>
const esc=(s)=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
let current=null;
async function getJSON(u){const r=await fetch(u);if(!r.ok)throw new Error(r.status);return r.json();}
async function loadList(){
  const {engagements}=await getJSON("/api/engagements");
  const sel=document.getElementById("sel");
  if(!engagements.length){document.getElementById("app").innerHTML='<section><h2>No engagements</h2><div class="body"><p class="empty">Create one with <code>p25</code> then <code>state_update create_engagement</code>, or run an assessment. This page auto-refreshes.</p></div></section>';sel.innerHTML="";return;}
  const prev=current||engagements[0].name;
  sel.innerHTML=engagements.map(e=>'<option value="'+esc(e.name)+'">'+esc(e.name)+' — '+esc(e.phase)+'</option>').join("");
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
    html+=card("Phase",esc(state.current_phase||"—"));
    html+=card("Mode",esc(state.mode||"—"));
    html+=card("Hosts",hostArr.length);
    html+=card("Findings",vulns.length);
    html+=card("Credentials",creds.length);
    html+=card("Critical/High",counts.critical+" / "+counts.high);
    html+='</div>';
    if(state.goal){html+='<section><h2>Goal</h2><div class="body">'+esc(state.goal.text)+' <span class="pill '+stClass(state.goal.status)+'">'+esc(state.goal.status||"")+'</span></div></section>';}
    // scope
    html+='<section><h2>Authorized Scope</h2><div class="body">';
    const inScope=[].concat(scope.domains||[],scope.ips||[],scope.cidrs||[]);
    html+='<div><b>In scope:</b> '+(inScope.length?inScope.map(esc).join(", "):'<span class="empty">none set</span>')+'</div>';
    if((scope.excludes||[]).length)html+='<div><b>Excluded:</b> '+scope.excludes.map(esc).join(", ")+'</div>';
    html+='</div></section>';
    // hosts
    html+='<section><h2>Hosts & Services</h2><div class="body">';
    if(!hostArr.length)html+='<p class="empty">No hosts discovered yet.</p>';
    else{html+='<table><thead><tr><th>Host</th><th>OS</th><th>Services</th></tr></thead><tbody>';
      for(const h of hostArr){const svc=(h.services||[]).map(s=>esc((s.port||"?")+"/"+(s.protocol||"tcp")+" "+(s.name||s.service||"")+(s.version?(" "+s.version):""))).join("<br>");
        html+='<tr><td>'+esc(h.ip||h.hostname||"?")+(h.hostname&&h.ip?'<br><span class="mono">'+esc(h.hostname)+'</span>':'')+'</td><td>'+esc(h.os||"—")+'</td><td>'+(svc||'<span class="mono">—</span>')+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    // findings
    html+='<section><h2>Findings</h2><div class="body">';
    if(!vulns.length)html+='<p class="empty">No findings recorded.</p>';
    else{html+='<table><thead><tr><th>Severity</th><th>Title</th><th>Host</th><th>Status</th><th>Conf.</th></tr></thead><tbody>';
      for(const v of vulns){html+='<tr><td><span class="pill '+sevClass(v.severity)+'">'+esc(v.severity||"info")+'</span></td><td>'+esc(v.title||v.name||"—")+'</td><td>'+esc(v.host||"—")+'</td><td class="'+stClass(v.status)+'">'+esc(v.status||"observed")+'</td><td>'+esc(v.confidence!=null?Number(v.confidence).toFixed(2):"—")+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    // credentials
    html+='<section><h2>Credentials <span class="muted">(secrets redacted)</span></h2><div class="body">';
    if(!creds.length)html+='<p class="empty">No credentials captured.</p>';
    else{html+='<table><thead><tr><th>Username</th><th>Type</th><th>Domain</th><th>Value</th></tr></thead><tbody>';
      for(const c of creds){html+='<tr><td>'+esc(c.username||"—")+'</td><td>'+esc(c.type||"—")+'</td><td>'+esc(c.domain||"—")+'</td><td class="mono">'+esc(c.password||c.hash||c.secret||"—")+'</td></tr>';}
      html+='</tbody></table>';}
    html+='</div></section>';
    // objectives
    if(objectives.length){html+='<section><h2>Objectives</h2><div class="body"><table><tbody>';
      for(const o of objectives){html+='<tr><td>'+esc(o.description||o.name||"—")+'</td><td><span class="pill '+stClass(o.status)+'">'+esc(o.status||"")+'</span></td></tr>';}
      html+='</tbody></table></div></section>';}
    // findings.md
    const {findings}=await getJSON("/api/engagements/"+encodeURIComponent(current)+"/findings");
    html+='<section><h2>findings.md</h2><div class="body"><pre>'+(findings?esc(findings):'<span class="empty">empty</span>')+'</pre></div></section>';
    html+='<p class="muted">Updated '+esc(state.updated_at||"")+' · refreshes every 5s</p>';
    app.innerHTML=html;
  }catch(e){app.innerHTML='<section><h2>Error</h2><div class="body"><p class="empty">Could not load engagement: '+esc(e.message)+'</p></div></section>';}
}
function card(k,v){return '<div class="card"><div class="k">'+k+'</div><div class="v">'+v+'</div></div>';}
document.getElementById("sel").addEventListener("change",e=>{current=e.target.value;render();});
loadList();
setInterval(()=>{loadList().catch(()=>{});},5000);
</script>
</body>
</html>`
