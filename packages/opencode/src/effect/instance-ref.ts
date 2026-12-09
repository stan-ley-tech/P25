import { Context } from "effect"
import type { InstanceContext } from "@/project/instance-context"
import type { WorkspaceV2 } from "@p25/core/workspace"

export const InstanceRef = Context.Reference<InstanceContext | undefined>("~p25/InstanceRef", {
  defaultValue: () => undefined,
})

export const WorkspaceRef = Context.Reference<WorkspaceV2.ID | undefined>("~p25/WorkspaceRef", {
  defaultValue: () => undefined,
})
