import { Effect } from "effect"
import { UI } from "../ui"
import { effectCmd } from "../effect-cmd"
import open from "open"

// `p25 dashboard` - launch the read-only web dashboard over engagement state.
// Decoupled from the Effect HttpApi server: it reads ~/.p25/engagements
// directly, so it works standalone and needs no project InstanceContext.
export const DashboardCommand = effectCmd({
  command: "dashboard",
  aliases: ["ui"],
  describe: "start the P25 web dashboard (read-only engagement view)",
  instance: false,
  builder: (yargs) =>
    yargs
      .option("port", { type: "number", describe: "port to listen on", default: 7325 })
      .option("hostname", { type: "string", describe: "hostname to bind", default: "127.0.0.1" })
      .option("password", {
        type: "string",
        describe: "access token for the dashboard (else P25_DASHBOARD_PASSWORD, else auto-generated)",
      })
      .option("open", { type: "boolean", describe: "open a browser window", default: true }),
  handler: Effect.fn("Cli.dashboard")(function* (args) {
    const { startDashboard } = yield* Effect.promise(() => import("../../dashboard/server"))
    const handle = yield* Effect.promise(() =>
      startDashboard({
        port: args.port as number,
        hostname: args.hostname as string,
        password: args.password as string | undefined,
      }),
    )
    UI.empty()
    UI.println(UI.logo("  "))
    UI.empty()
    UI.println(UI.Style.TEXT_INFO_BOLD + "  P25 dashboard:     ", UI.Style.TEXT_NORMAL, handle.url)
    UI.println(UI.Style.TEXT_DIM + "  Reads ~/.p25/engagements · read-only · secrets redacted")
    if (handle.generated) {
      UI.empty()
      UI.println(UI.Style.TEXT_WARNING_BOLD + "  Access token:      ", UI.Style.TEXT_NORMAL, handle.password)
      UI.println(
        UI.Style.TEXT_DIM + "  No P25_DASHBOARD_PASSWORD set - generated one for this run. Sign in at /login.",
      )
    } else {
      UI.empty()
      UI.println(UI.Style.TEXT_DIM + "  Sign in at /login with your configured access token.")
    }
    UI.empty()
    // Open the landing page, not the gated app, so the operator sees the sign-in flow.
    if (args.open as boolean) open(handle.url).catch(() => {})
    yield* Effect.never
  }),
})
