import { describe, expect, test, beforeEach, afterEach } from "bun:test"
import * as fs from "node:fs"
import * as path from "node:path"
import * as os from "node:os"
import {
  atomicWriteFileSync,
  withFileLock,
  resolveVulnWrite,
  validateEngagementName,
  CONFIRMED_EVIDENCE_MIN_LENGTH,
} from "../src/engagement/store"

const TMP_DIR = path.join(os.tmpdir(), `engagement-store-test-${process.pid}`)

beforeEach(() => {
  fs.mkdirSync(TMP_DIR, { recursive: true })
})

afterEach(() => {
  fs.rmSync(TMP_DIR, { recursive: true, force: true })
})

describe("atomicWriteFileSync", () => {
  test("writes file with correct content", () => {
    const p = path.join(TMP_DIR, "test.json")
    atomicWriteFileSync(p, '{"hello":"world"}')
    expect(fs.readFileSync(p, "utf-8")).toBe('{"hello":"world"}')
  })

  test("overwrites existing file atomically", () => {
    const p = path.join(TMP_DIR, "overwrite.json")
    atomicWriteFileSync(p, "original")
    atomicWriteFileSync(p, "replaced")
    expect(fs.readFileSync(p, "utf-8")).toBe("replaced")
  })

  test("leaves no temp files on success", () => {
    const p = path.join(TMP_DIR, "clean.json")
    atomicWriteFileSync(p, "data")
    const files = fs.readdirSync(TMP_DIR)
    expect(files).toEqual(["clean.json"])
  })

  test("sets file permissions", () => {
    const p = path.join(TMP_DIR, "perms.json")
    atomicWriteFileSync(p, "data", { mode: 0o600 })
    const stat = fs.statSync(p)
    expect(stat.mode & 0o777).toBe(0o600)
  })

  test("does not corrupt file on content that looks like binary", () => {
    const p = path.join(TMP_DIR, "unicode.json")
    const content = '{"emoji":"🔒","cjk":"测试"}'
    atomicWriteFileSync(p, content)
    expect(fs.readFileSync(p, "utf-8")).toBe(content)
  })
})

describe("withFileLock", () => {
  test("executes function and returns result", () => {
    const p = path.join(TMP_DIR, "locktest.json")
    atomicWriteFileSync(p, "data")
    const result = withFileLock(p, () => 42)
    expect(result).toBe(42)
  })

  test("removes lockfile after success", () => {
    const p = path.join(TMP_DIR, "lockclean.json")
    atomicWriteFileSync(p, "data")
    withFileLock(p, () => {})
    expect(fs.existsSync(`${p}.lock`)).toBe(false)
  })

  test("removes lockfile after error", () => {
    const p = path.join(TMP_DIR, "lockerr.json")
    atomicWriteFileSync(p, "data")
    try {
      withFileLock(p, () => {
        throw new Error("boom")
      })
    } catch {}
    expect(fs.existsSync(`${p}.lock`)).toBe(false)
  })

  test("propagates errors from function", () => {
    const p = path.join(TMP_DIR, "lockprop.json")
    atomicWriteFileSync(p, "data")
    expect(() =>
      withFileLock(p, () => {
        throw new Error("test error")
      }),
    ).toThrow("test error")
  })

  test("reclaims stale lock after timeout", () => {
    const p = path.join(TMP_DIR, "stalelock.json")
    atomicWriteFileSync(p, "data")
    fs.writeFileSync(`${p}.lock`, "99999999", { flag: "wx" })
    const result = withFileLock(p, () => "reclaimed", { timeoutMs: 100, retryMs: 10 })
    expect(result).toBe("reclaimed")
  })
})

describe("resolveVulnWrite", () => {
  test("allows suspected vulns unconditionally", () => {
    const vuln = { title: "XSS", status: "suspected" as const }
    expect(resolveVulnWrite(vuln as any).action).toBe("write")
  })

  test("allows confirmed vuln with sufficient evidence", () => {
    const evidence = "A".repeat(CONFIRMED_EVIDENCE_MIN_LENGTH + 1)
    const vuln = {
      title: "SQLi",
      status: "confirmed" as const,
      evidence,
      evidence_items: [
        { tool: "sqlmap", verification_status: "verified" },
      ],
    }
    expect(resolveVulnWrite(vuln as any).action).toBe("write")
  })

  test("refuses confirmed vuln with no evidence at all", () => {
    const vuln = {
      title: "SQLi",
      status: "confirmed" as const,
      evidence: "",
    }
    const decision = resolveVulnWrite(vuln as any)
    expect(decision.action).toBe("refuse")
  })

  test("downgrades confirmed vuln with thin evidence", () => {
    const vuln = {
      title: "SQLi",
      status: "confirmed" as const,
      evidence: "some short evidence",
    }
    const decision = resolveVulnWrite(vuln as any)
    expect(decision.action).toBe("downgrade")
    if (decision.action === "downgrade") {
      expect(decision.vuln.status).toBe("suspected")
      expect(decision.vuln.confidence).toBeLessThanOrEqual(0.6)
    }
  })

  test("allows exploited vuln with verified evidence items", () => {
    const vuln = {
      title: "RCE",
      status: "exploited" as const,
      evidence: "got shell",
      evidence_items: [
        { tool: "manual", verification_status: "verified" },
      ],
    }
    expect(resolveVulnWrite(vuln as any).action).toBe("write")
  })
})

describe("validateEngagementName", () => {
  test("accepts valid names", () => {
    expect(validateEngagementName("test-engagement")).toBe("test-engagement")
    expect(validateEngagementName("MyLab_01")).toBe("MyLab_01")
    expect(validateEngagementName("a")).toBe("a")
    expect(validateEngagementName("corp.local.2024")).toBe("corp.local.2024")
  })

  test("rejects directory traversal", () => {
    expect(() => validateEngagementName("../etc")).toThrow()
    expect(() => validateEngagementName("foo/bar")).toThrow()
    expect(() => validateEngagementName("../../passwd")).toThrow()
  })

  test("rejects empty string", () => {
    expect(() => validateEngagementName("")).toThrow()
  })

  test("rejects names starting with dot", () => {
    expect(() => validateEngagementName(".hidden")).toThrow()
  })

  test("rejects names starting with hyphen", () => {
    expect(() => validateEngagementName("-flag")).toThrow()
  })

  test("rejects names with null bytes", () => {
    expect(() => validateEngagementName("test\0evil")).toThrow()
  })

  test("rejects names longer than 64 chars", () => {
    expect(() => validateEngagementName("a".repeat(65))).toThrow()
  })

  test("accepts 64-char name", () => {
    const name = "a" + "b".repeat(63)
    expect(validateEngagementName(name)).toBe(name)
  })
})
