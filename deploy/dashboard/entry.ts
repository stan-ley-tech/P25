// Container entrypoint for the P25 dashboard on a public always-on host
// (e.g. AWS App Runner). Binds 0.0.0.0 and reads the port from $PORT.
//
// server.ts is copied in next to this file at build time from
// packages/opencode/src/dashboard/server.ts (see buildspec.yml) so there is a
// single source of truth for the dashboard logic.
//
// Auth is driven entirely by env:
//   P25_DASHBOARD_PASSWORD  access token (required in production; if unset the
//                           server generates one and logs it — fine for a smoke
//                           test, not for a real deploy)
//   P25_DASHBOARD_SECRET    optional HMAC secret so sessions survive restarts
import { startDashboard } from "./server"

const port = Number(process.env.PORT) || 8080
const handle = await startDashboard({ port, hostname: "0.0.0.0" })

if (handle.generated) {
  console.warn(
    "[p25-dashboard] WARNING: no P25_DASHBOARD_PASSWORD set — generated a one-time token:",
    handle.password,
  )
} else {
  console.log("[p25-dashboard] access token loaded from P25_DASHBOARD_PASSWORD")
}
console.log(`[p25-dashboard] listening on 0.0.0.0:${handle.port}`)
