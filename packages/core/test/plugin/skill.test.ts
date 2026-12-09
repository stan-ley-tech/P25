import { describe, expect } from "bun:test"
import { Effect } from "effect"
import { AppNodeBuilder } from "@p25/core/effect/app-node-builder"
import { SkillPlugin } from "@p25/core/plugin/skill"
import { SkillV2 } from "@p25/core/skill"
import { testEffect } from "../lib/effect"
import { host } from "./host"

const it = testEffect(AppNodeBuilder.build(SkillV2.node))

describe("SkillPlugin.Plugin", () => {
  it.effect("registers the built-in customize-p25 skill", () =>
    Effect.gen(function* () {
      const skill = yield* SkillV2.Service
      yield* SkillPlugin.Plugin.effect(host({ skill: { ...skill, reload: skill.reload } }))

      expect(yield* skill.list()).toContainEqual(
        expect.objectContaining({
          name: "customize-p25",
          description: expect.stringContaining("p25's own configuration"),
        }),
      )
    }),
  )
})
