# P25 dashboard - container deployment

The dashboard (`packages/opencode/src/dashboard/server.ts`) is normally run
locally with `p25 dashboard`. These files package it as a container so it can run
on any always-on host (a VM, a container platform, etc.).

## What's here

| File | Purpose |
|------|---------|
| `Dockerfile` | Minimal `oven/bun` image running `entry.ts`. |
| `entry.ts` | Binds `0.0.0.0:$PORT`, reads auth config from env. |
| `.dockerignore` | Keeps the build context tiny. |

`server.ts` is **not** vendored here; copy it from the monorepo into the build
context before building so there is one source of truth:

```bash
cp ../../packages/opencode/src/dashboard/server.ts ./server.ts
docker build -t p25-dashboard .
```

## Runtime configuration (env)

| Var | Meaning |
|-----|---------|
| `PORT` | Listen port (default `8080`). |
| `P25_DASHBOARD_PASSWORD` | Access token. **Required in production.** |
| `P25_DASHBOARD_SECRET` | Optional stable HMAC secret so sessions survive restarts. |

## Important notes

- **Data:** the dashboard reads `~/.p25/engagements` on its own host. A fresh
  server shows "No engagements" until P25 is run (or its engagement data synced)
  on that host. This is expected.
- **TLS:** put the container behind a TLS-terminating reverse proxy that sets
  `x-forwarded-proto: https`; the server marks the session cookie `Secure`
  accordingly. Do **not** expose it over plain HTTP.

## Run

```bash
docker run -p 8080:8080 \
  -e P25_DASHBOARD_PASSWORD="$(openssl rand -base64 18)" \
  -e P25_DASHBOARD_SECRET="$(openssl rand -hex 32)" \
  p25-dashboard
```
