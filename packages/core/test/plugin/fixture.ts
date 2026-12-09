import { AgentV2 } from "@p25/core/agent"
import { AISDK } from "@p25/core/aisdk"
import { Catalog } from "@p25/core/catalog"
import { CommandV2 } from "@p25/core/command"
import { Credential } from "@p25/core/credential"
import { AppNodeBuilder } from "@p25/core/effect/app-node-builder"
import { LayerNodePlatform } from "@p25/core/effect/app-node-platform"
import { LayerNode } from "@p25/core/effect/layer-node"
import { EventV2 } from "@p25/core/event"
import { FileSystem } from "@p25/core/filesystem"
import { FSUtil } from "@p25/core/fs-util"
import { Integration } from "@p25/core/integration"
import { Location } from "@p25/core/location"
import { Npm } from "@p25/core/npm"
import { PluginV2 } from "@p25/core/plugin"
import { Reference } from "@p25/core/reference"
import { SkillV2 } from "@p25/core/skill"
import { Effect, Layer } from "effect"
import { tempLocationLayer } from "../fixture/location"

const npmLayer = Layer.succeed(
  Npm.Service,
  Npm.Service.of({
    add: () => Effect.succeed({ directory: "", entrypoint: undefined }),
    install: () => Effect.void,
    which: () => Effect.succeed(undefined),
  }),
)

export const PluginTestLayer = AppNodeBuilder.build(
  LayerNode.group([
    FileSystem.node,
    FSUtil.node,
    Location.node,
    Npm.node,
    Credential.node,
    EventV2.node,
    LayerNodePlatform.httpClient,
    PluginV2.node,
    AgentV2.node,
    AISDK.node,
    Catalog.node,
    CommandV2.node,
    Integration.node,
    Reference.node,
    SkillV2.node,
  ]),
  [
    [Location.node, tempLocationLayer],
    [Npm.node, npmLayer],
  ],
)
