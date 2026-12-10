# P25 dashboard — Vercel (serverless) deployment

Runs the dashboard as a Vercel Function at `p25.stanley.co.ke`
(Vercel project `p25-dashboard`, team AeS). Production alias:
`p25-dashboard.vercel.app`.

## DNS (Cloudflare, zone `stanley.co.ke`)

| Type | Name | Target | Proxy |
|------|------|--------|-------|
| CNAME | `p25` | `cname.vercel-dns.com` | **DNS only (grey cloud)** |

Grey-cloud is required so Vercel can serve its own TLS certificate.

Because Vercel is serverless (no persistent `~/.p25`), this deployment reads a
**bundled sample engagement** (`sample-engagements/`) so the signed-in dashboard
shows representative data. The sample is clearly labelled and is **not** real
assessment data. For real engagements, run the dashboard locally (`p25 dashboard`)
or on an always-on host that has your engagement store.

## Layout

| File | Purpose |
|------|---------|
| `api/index.ts` | Adapts the dashboard's `createHandler()` (Web `Request`→`Response`) to Vercel's Node function signature. |
| `server.ts` | Re-export shim → `packages/opencode/src/dashboard/server` (single source of truth). |
| `vercel.json` | Routes every path to the function; bundles the sample dir. |
| `sample-engagements/` | Demo engagement shown to signed-in users. |

## Project settings (Vercel)

- Root directory: `deploy/vercel`, with "source files outside root" enabled (the
  shim imports from the monorepo).
- Framework preset: none. No build step; no npm dependencies (node built-ins only).
- Env: `P25_DASHBOARD_PASSWORD` (access token), `P25_DASHBOARD_SECRET` (stable
  session-signing secret).

## Auth

`/` (landing) and `/login` are public; `/app` and `/api/*` require the access
token. Sessions are HMAC-signed, httpOnly, `Secure` cookies.
