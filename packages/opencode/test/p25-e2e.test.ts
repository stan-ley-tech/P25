// P25 end-to-end deterministic pipeline test.
//
// Exercises the real security machinery without an LLM: a live local HTTP
// target is scanned with the real nmap binary, the XML is parsed into
// engagement state, the active injection prober is gated by scope (blocked
// out-of-scope, allowed in-scope against the live server), a report is
// generated from the resulting state, and persistence survives a fresh store.
//
// The LLM only decides WHICH tool to call; every tool below does its real work
// here with no model involved, so this proves the end-to-end data path.

import { describe, expect } from "bun:test"
import { Effect, Layer } from "effect"
import { FetchHttpClient } from "effect/unstable/http"
import { LayerNode } from "@p25/core/effect/layer-node"
import { EngagementStore } from "@p25/core/engagement/store"
import { EventV2Bridge } from "@/event-v2-bridge"
import { FSUtil } from "@p25/core/fs-util"
import { Truncate } from "@/tool/truncate"
import { Config } from "@/config/config"
import { Agent } from "../src/agent/agent"
import { Plugin } from "../src/plugin"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { CrossSpawnSpawner } from "@p25/core/cross-spawn-spawner"
import { NmapParseTool } from "../src/tool/nmap-parse"
import { InjectProbeTool } from "../src/tool/inject-probe"
import { ReportGenTool } from "../src/tool/report-gen"
import { testEffect } from "./lib/effect"
import { testInstanceStoreLayer } from "./fixture/fixture"
import * as os from "node:os"
import * as fs from "node:fs"
import * as path from "node:path"

const layer = Layer.mergeAll(
  LayerNode.compile(
    LayerNode.group([
      CrossSpawnSpawner.node,
      FSUtil.node,
      Plugin.node,
      Truncate.node,
      Config.node,
      Agent.node,
      RuntimeFlags.node,
      EngagementStore.node,
      EventV2Bridge.node,
    ]),
  ),
  testInstanceStoreLayer,
  FetchHttpClient.layer,
)
const it = testEffect(layer)

const ctx: any = {
  sessionID: "ses_e2e",
  messageID: "msg_e2e",
  callID: "",
  agent: "pentest",
  abort: AbortSignal.any([]),
  messages: [],
  metadata: () => Effect.void,
  ask: () => Effect.void,
}

// A tiny intentionally-vulnerable local fixture: /search reflects `q`
// unsanitised (reflected-XSS surface) so inject_probe has something real to hit.
function startFixture(): { port: number; stop: () => void } {
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch(req) {
      const url = new URL(req.url)
      if (url.pathname === "/search") {
        const q = url.searchParams.get("q") ?? ""
        return new Response(`<html><body>Results for ${q}</body></html>`, {
          headers: { "content-type": "text/html" },
        })
      }
      return new Response("P25 lab fixture", { headers: { "content-type": "text/plain" } })
    },
  })
  return { port: server.port as number, stop: () => server.stop(true) }
}

function nmapXml(port: number): string {
  const r = Bun.spawnSync(["nmap", "-oX", "-", "-Pn", "-p", String(port), "127.0.0.1"])
  return r.stdout.toString()
}

const ENG = "p25-e2e-" + process.pid
const engDir = path.join(os.homedir(), ".p25", "engagements", ENG)

describe("P25 end-to-end deterministic pipeline", () => {
  it.instance(
    "scan -> parse -> scope-gated probe -> report -> persist",
    Effect.fn(function* () {
      const store = yield* EngagementStore.Service
      const fixture = startFixture()
      try {
        // 1. Engagement + authorized scope (loopback only). Scope targets are set
        // through the authorized state path (save), not updateScope - the store
        // deliberately refuses direct `targets` writes to prevent self-widening.
        const created = yield* store.create(ENG)
        yield* store.save({ ...created, scope: { ...created.scope, targets: ["127.0.0.1"], excludes: [] } })

        // 2. Real nmap scan of the live fixture port -> parse into state.
        const xml = nmapXml(fixture.port)
        expect(xml).toContain("<nmaprun")
        const nmap = yield* (yield* NmapParseTool).init().pipe(
          Effect.flatMap((t) => t.execute({ input: xml, format: "xml", auto_update: true }, ctx)),
        )
        expect(nmap.output.length).toBeGreaterThan(0)
        const afterScan = yield* store.get()
        expect(afterScan?.hosts["127.0.0.1"]).toBeDefined()

        // 3a. inject_probe OUT of scope -> hard block, zero requests sent.
        const blocked = yield* (yield* InjectProbeTool).init().pipe(
          Effect.flatMap((t) =>
            t.execute(
              { method: "GET", url: "http://10.10.10.10/search?q=x", vuln_types: ["xss"] as any },
              ctx,
            ),
          ),
        )
        expect(blocked.title).toContain("blocked")
        expect((blocked.metadata as any).requests_sent).toBe(0)

        // 3b. inject_probe IN scope against the live fixture -> requests are sent.
        const probed = yield* (yield* InjectProbeTool).init().pipe(
          Effect.flatMap((t) =>
            t.execute(
              {
                method: "GET",
                url: `http://127.0.0.1:${fixture.port}/search?q=test`,
                vuln_types: ["xss"] as any,
                auto_update: false,
              },
              ctx,
            ),
          ),
        )
        expect((probed.metadata as any).requests_sent).toBeGreaterThan(0)

        // 4. Report generation from the real state.
        const report = yield* (yield* ReportGenTool).init().pipe(
          Effect.flatMap((t) => t.execute({ format: "markdown" }, ctx)),
        )
        expect(report.output).toContain("127.0.0.1")

        // 5. Persistence: a fresh load reads the same engagement back from disk.
        const reloaded = yield* store.load(ENG)
        expect(reloaded?.hosts["127.0.0.1"]).toBeDefined()
        expect(reloaded?.scope.targets).toContain("127.0.0.1")
      } finally {
        fixture.stop()
        try {
          fs.rmSync(engDir, { recursive: true, force: true })
        } catch {}
      }
    }),
    30000,
  )
})
