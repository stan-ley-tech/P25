export * as File from "./file"

import { Revert } from "@p25/schema/revert"

export const Diff = Revert.FileDiff
export type Diff = typeof Diff.Type
