import { run as runTui, type TuiInput } from "@p25/tui"
import { Global } from "@p25/core/global"
import { AppNodeBuilder } from "@p25/core/effect/app-node-builder"
import { Effect } from "effect"

export function run(input: TuiInput) {
  return runTui(input).pipe(Effect.provide(AppNodeBuilder.build(Global.node)))
}
