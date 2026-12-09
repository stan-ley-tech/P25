/// <reference path="../markdown.d.ts" />

export * as SkillPlugin from "./skill"

import { define } from "./internal"
import { Effect } from "effect"
import { AbsolutePath } from "../schema"
import { SkillV2 } from "../skill"
import customizePentestcodeContent from "./skill/customize-p25.md" with { type: "text" }

export const CustomizePentestcodeContent = customizePentestcodeContent

export const Plugin = define({
  id: "skill",
  effect: Effect.fn(function* (ctx) {
    yield* ctx.skill.transform((draft) => {
      draft.source(
        SkillV2.EmbeddedSource.make({
          type: "embedded",
          skill: SkillV2.Info.make({
            name: "customize-p25",
            description:
              "Use ONLY when the user is editing or creating p25's own configuration: p25.json, p25.jsonc, files under .p25/, or files under ~/.config/p25/. Also use when creating or fixing p25 agents, subagents, commands, skills, plugins, MCP servers, or permission rules. Do not use for the user's own application code, or for any project that is not configuring p25 itself.",
            location: AbsolutePath.make("/builtin/customize-p25.md"),
            content: CustomizePentestcodeContent,
          }),
        }),
      )
    })
  }),
})
