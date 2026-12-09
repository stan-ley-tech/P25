import { describe, expect, test } from "bun:test"
import { ScopePolicy } from "../src/engagement/scope-policy"

describe("activeToolScopeGate (hard gate for active tools, e.g. inject_probe)", () => {
  test("blocks an out-of-scope target once a scope is defined, in guided mode", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "guided", scopeDefined: true, inScope: false }),
    ).toBe("block")
  })

  test("blocks an out-of-scope target in auto (autonomous) mode — no LLM bypass", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "auto", scopeDefined: true, inScope: false }),
    ).toBe("block")
  })

  test("allows an in-scope target", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "auto", scopeDefined: true, inScope: true }),
    ).toBe("allow")
  })

  test("free mode is the only bypass (explicit operator choice)", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "free", scopeDefined: true, inScope: false }),
    ).toBe("allow")
  })

  test("open gate before any scope is defined (normal lifecycle)", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "auto", scopeDefined: false, inScope: false }),
    ).toBe("allow")
  })

  test("deny-by-default: unknown/empty mode still blocks out-of-scope when scope defined", () => {
    expect(
      ScopePolicy.activeToolScopeGate({ mode: "", scopeDefined: true, inScope: false }),
    ).toBe("block")
  })
})

describe("headlessShellScopeGate (no operator present)", () => {
  test("defaults to block when env unset", () => {
    expect(ScopePolicy.headlessShellScopeGate(undefined)).toBe("block")
  })

  test("blocks on any unrecognized value (deny-by-default)", () => {
    expect(ScopePolicy.headlessShellScopeGate("block")).toBe("block")
    expect(ScopePolicy.headlessShellScopeGate("strict")).toBe("block")
    expect(ScopePolicy.headlessShellScopeGate("")).toBe("block")
  })

  test("only an explicit operator opt-in relaxes to warn", () => {
    expect(ScopePolicy.headlessShellScopeGate("warn")).toBe("warn")
    expect(ScopePolicy.headlessShellScopeGate("WARN")).toBe("warn")
    expect(ScopePolicy.headlessShellScopeGate("allow")).toBe("warn")
  })
})
