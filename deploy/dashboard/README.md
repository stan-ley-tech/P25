# P25 dashboard — public deployment

The dashboard (`packages/opencode/src/dashboard/server.ts`) is normally run
locally with `p25 dashboard`. These files package it as a container for an
always-on public host — currently **AWS App Runner** at `p25.stanley.co.ke`.

## What's here

| File | Purpose |
|------|---------|
| `Dockerfile` | Minimal `oven/bun` image running `entry.ts`. |
| `entry.ts` | Binds `0.0.0.0:$PORT`, reads auth config from env. |
| `buildspec.yml` | AWS CodeBuild spec: copy `server.ts` in, build, push to ECR. |
| `.dockerignore` | Keeps the build context tiny. |

`server.ts` is **not** vendored here; the CI step copies it from the monorepo at
build time so there is one source of truth.

## Runtime configuration (env)

| Var | Meaning |
|-----|---------|
| `PORT` | Listen port (App Runner sets/expects `8080`). |
| `P25_DASHBOARD_PASSWORD` | Access token. **Required in production.** |
| `P25_DASHBOARD_SECRET` | Optional stable HMAC secret so sessions survive restarts. |

## Important notes

- **Data:** the dashboard reads `~/.p25/engagements` on its own host. A fresh
  server shows "No engagements" until P25 is run (or its engagement data synced)
  on that host. This is expected.
- **TLS:** App Runner terminates TLS and forwards `x-forwarded-proto: https`;
  the server sets the session cookie `Secure` accordingly. Do **not** expose this
  over plain HTTP.
- **Cloudflare:** `stanley.co.ke`'s zone is on Cloudflare. For App Runner custom
  domains the records must be **DNS-only (grey cloud)** — App Runner serves its
  own certificate and proxied (orange-cloud) records break validation.

## Deploy pipeline (driven via the AWS API)

1. ECR repo `p25-dashboard`.
2. CodeBuild project (privileged, `aws/codebuild/standard:7.0`) runs `buildspec.yml`.
3. App Runner service from the ECR image, port `8080`, env token + secret.
4. Associate custom domain `p25.stanley.co.ke`; add the returned CNAME + cert
   validation records at Cloudflare (DNS-only).
