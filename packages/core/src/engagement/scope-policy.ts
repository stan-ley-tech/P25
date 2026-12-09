// Scope authorization policy — pure decision functions shared by every tool
// that can send traffic to a target. Keeping the policy here (not inline in each
// tool) makes it a single, testable authorization boundary. These functions take
// already-computed facts (the mode, whether a scope is defined, whether the
// target matched) and return a decision; they never read ambient state, so they
// cannot be steered by an LLM instruction.
//
// Design: deny-by-default once a scope exists. If the operator has defined a
// scope, a target that does not match it is refused in all modes except `free`
// (an explicit operator choice). Before any scope is defined the gate is open,
// matching the normal engagement lifecycle (recon can begin before scope is
// formally recorded); the moment scope is set it becomes a hard boundary.

export type ActiveToolScopeDecision = "allow" | "block"
export type HeadlessShellScopeDecision = "warn" | "block"

export interface ActiveToolScopeInput {
  /** Engagement mode (auto | guided | free). `free` is the only bypass. */
  readonly mode: string
  /** Whether the engagement has at least one scope target defined. */
  readonly scopeDefined: boolean
  /** Whether the target matched the scope (from ScopeMatcher.checkScope). */
  readonly inScope: boolean
}

/**
 * Hard gate for an active tool (inject_probe, and any tool that fires payloads
 * itself). Deny-by-default: once a scope is defined, an out-of-scope target is
 * blocked unless the operator chose `free` mode.
 */
export function activeToolScopeGate(input: ActiveToolScopeInput): ActiveToolScopeDecision {
  if (input.mode === "free") return "allow"
  if (!input.scopeDefined) return "allow"
  return input.inScope ? "allow" : "block"
}

/**
 * Gate for shell commands that reach a genuinely-external out-of-scope target
 * when NO operator is present to approve (headless / autonomous run). Scope is
 * an authorization boundary, so the default is to block; an operator may opt a
 * pipeline into warn-only via P25_SCOPE_HEADLESS=warn (read from the process
 * environment, which an LLM cannot set).
 */
export function headlessShellScopeGate(policyEnv: string | undefined): HeadlessShellScopeDecision {
  const p = (policyEnv ?? "block").toLowerCase()
  return p === "warn" || p === "allow" ? "warn" : "block"
}

export * as ScopePolicy from "./scope-policy"
