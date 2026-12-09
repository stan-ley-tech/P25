import { createMemo, createSignal, Match, onCleanup, onMount, Show, Switch } from "solid-js"
import { useTheme } from "../../context/theme"
import { useSync } from "../../context/sync"
import { useDirectory } from "../../context/directory"
import { useConnected } from "../../component/use-connected"
import { createStore } from "solid-js/store"
import { useRoute } from "../../context/route"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { homedir } from "node:os"

interface EngagementStatus {
  name: string
  phase: string
  hosts: number
  vulns: number
  creds: number
}

const ENGAGEMENTS_DIR = join(homedir(), ".pentestcode", "engagements")

function readEngagementStatus(): EngagementStatus | undefined {
  try {
    const lastPath = join(ENGAGEMENTS_DIR, ".last")
    if (!existsSync(lastPath)) return undefined
    const name = readFileSync(lastPath, "utf-8").trim()
    if (!name) return undefined
    const statePath = join(ENGAGEMENTS_DIR, name, "state.json")
    if (!existsSync(statePath)) return undefined
    const raw = JSON.parse(readFileSync(statePath, "utf-8"))
    const hosts = raw.hosts ? Object.keys(raw.hosts).length : 0
    let vulns = 0
    let creds = raw.credentials ? Object.keys(raw.credentials).length : 0
    if (raw.hosts) {
      for (const h of Object.values(raw.hosts) as any[]) {
        vulns += h.vulns?.length ?? 0
      }
    }
    return { name, phase: raw.current_phase ?? "recon", hosts, vulns, creds }
  } catch {
    return undefined
  }
}

export function Footer() {
  const { theme } = useTheme()
  const sync = useSync()
  const route = useRoute()
  const mcp = createMemo(() => Object.values(sync.data.mcp).filter((x) => x.status === "connected").length)
  const mcpError = createMemo(() => Object.values(sync.data.mcp).some((x) => x.status === "failed"))
  const lsp = createMemo(() => Object.keys(sync.data.lsp))
  const permissions = createMemo(() => {
    if (route.data.type !== "session") return []
    return sync.data.permission[route.data.sessionID] ?? []
  })
  const directory = useDirectory()
  const connected = useConnected()

  const [engagement, setEngagement] = createSignal<EngagementStatus | undefined>(readEngagementStatus())

  const [store, setStore] = createStore({
    welcome: false,
  })

  onMount(() => {
    const timeouts: ReturnType<typeof setTimeout>[] = []

    function tick() {
      if (connected()) return
      if (!store.welcome) {
        setStore("welcome", true)
        timeouts.push(setTimeout(() => tick(), 5000))
        return
      }

      if (store.welcome) {
        setStore("welcome", false)
        timeouts.push(setTimeout(() => tick(), 10_000))
        return
      }
    }
    timeouts.push(setTimeout(() => tick(), 10_000))

    const pollInterval = setInterval(() => {
      setEngagement(readEngagementStatus())
    }, 8000)

    onCleanup(() => {
      timeouts.forEach(clearTimeout)
      clearInterval(pollInterval)
    })
  })

  return (
    <box flexDirection="row" justifyContent="space-between" gap={1} flexShrink={0}>
      <box gap={2} flexDirection="row" flexShrink={1} overflow="hidden">
        <text fg={theme.textMuted}>{directory()}</text>
        <Show when={engagement()}>
          {(eng) => (
            <text fg={theme.text}>
              <span style={{ fg: theme.accent }}>[{eng().name}]</span>{" "}
              <span style={{ fg: theme.textMuted }}>{eng().phase}</span>{" "}
              {eng().hosts}H {eng().vulns}V {eng().creds}C
            </text>
          )}
        </Show>
      </box>
      <box gap={2} flexDirection="row" flexShrink={0}>
        <Switch>
          <Match when={store.welcome}>
            <text fg={theme.text}>
              Get started <span style={{ fg: theme.textMuted }}>/connect</span>
            </text>
          </Match>
          <Match when={connected()}>
            <Show when={permissions().length > 0}>
              <text fg={theme.warning}>
                <span style={{ fg: theme.warning }}>△</span> {permissions().length} Permission
                {permissions().length > 1 ? "s" : ""}
              </text>
            </Show>
            <text fg={theme.text}>
              <span style={{ fg: lsp().length > 0 ? theme.success : theme.textMuted }}>•</span> {lsp().length} LSP
            </text>
            <Show when={mcp()}>
              <text fg={theme.text}>
                <Switch>
                  <Match when={mcpError()}>
                    <span style={{ fg: theme.error }}>⊙ </span>
                  </Match>
                  <Match when={true}>
                    <span style={{ fg: theme.success }}>⊙ </span>
                  </Match>
                </Switch>
                {mcp()} MCP
              </text>
            </Show>
            <text fg={theme.textMuted}>/status</text>
          </Match>
        </Switch>
      </box>
    </box>
  )
}
