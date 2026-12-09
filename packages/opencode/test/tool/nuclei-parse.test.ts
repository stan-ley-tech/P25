import { describe, expect, test } from "bun:test"
import {
  parseNucleiLines,
  normalizeSeverity,
  extractCveId,
  looksLikeFilePath,
  formatOutput,
} from "@/tool/nuclei-parse"

function nucleiLine(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    "template-id": "tech-detect",
    info: { name: "Technology Detection", severity: "info", tags: ["tech"], reference: [] },
    type: "http",
    host: "http://10.0.0.1",
    "matched-at": "http://10.0.0.1/",
    ip: "10.0.0.1",
    port: "80",
    "matcher-name": "nginx",
    "matcher-status": true,
    timestamp: "2026-01-01T00:00:00Z",
    ...overrides,
  })
}

describe("normalizeSeverity", () => {
  test("maps known severities", () => {
    expect(normalizeSeverity("critical")).toBe("critical")
    expect(normalizeSeverity("HIGH")).toBe("high")
    expect(normalizeSeverity("Medium")).toBe("medium")
    expect(normalizeSeverity("low")).toBe("low")
    expect(normalizeSeverity("info")).toBe("info")
  })

  test("defaults unknown to info", () => {
    expect(normalizeSeverity("unknown")).toBe("info")
    expect(normalizeSeverity("")).toBe("info")
    expect(normalizeSeverity(undefined)).toBe("info")
  })
})

describe("extractCveId", () => {
  test("extracts CVE from template-id when cve tag present", () => {
    expect(extractCveId("cve-2024-1234", ["cve", "rce"])).toBe("CVE-2024-1234")
  })

  test("returns undefined without cve tag", () => {
    expect(extractCveId("cve-2024-1234", ["rce"])).toBeUndefined()
  })

  test("returns undefined for non-CVE template-id", () => {
    expect(extractCveId("tech-detect", ["cve"])).toBeUndefined()
  })

  test("handles mixed case cve tag", () => {
    expect(extractCveId("cve-2023-44487", ["CVE", "dos"])).toBe("CVE-2023-44487")
  })
})

describe("looksLikeFilePath", () => {
  test("detects absolute path", () => {
    expect(looksLikeFilePath("/tmp/nuclei.json")).toBe(true)
  })

  test("detects relative path", () => {
    expect(looksLikeFilePath("./results.jsonl")).toBe(true)
  })

  test("detects home-relative path", () => {
    expect(looksLikeFilePath("~/scans/nuclei.txt")).toBe(true)
  })

  test("detects .json extension", () => {
    expect(looksLikeFilePath("results.json")).toBe(true)
  })

  test("does not match JSON content", () => {
    expect(looksLikeFilePath('{"template-id":"test"}')).toBe(false)
  })
})

describe("parseNucleiLines", () => {
  test("parses a single valid finding", () => {
    const findings = parseNucleiLines(nucleiLine())
    expect(findings).toHaveLength(1)
    expect(findings[0]!.templateId).toBe("tech-detect")
    expect(findings[0]!.title).toBe("Technology Detection")
    expect(findings[0]!.severity).toBe("info")
    expect(findings[0]!.ip).toBe("10.0.0.1")
    expect(findings[0]!.port).toBe(80)
    expect(findings[0]!.matchedAt).toBe("http://10.0.0.1/")
    expect(findings[0]!.matcherName).toBe("nginx")
    expect(findings[0]!.scanType).toBe("http")
  })

  test("parses multiple findings", () => {
    const lines = [
      nucleiLine({ "template-id": "tech-detect", ip: "10.0.0.1" }),
      nucleiLine({
        "template-id": "cve-2024-1234",
        info: { name: "Critical RCE", severity: "critical", tags: ["cve", "rce"], reference: ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"] },
        ip: "10.0.0.2",
        port: "443",
      }),
    ].join("\n")
    const findings = parseNucleiLines(lines)
    expect(findings).toHaveLength(2)
    expect(findings[0]!.severity).toBe("info")
    expect(findings[1]!.severity).toBe("critical")
    expect(findings[1]!.vulnId).toBe("CVE-2024-1234")
    expect(findings[1]!.references).toEqual(["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"])
  })

  test("deduplicates by ip:template-id:port", () => {
    const lines = [
      nucleiLine(),
      nucleiLine(),
    ].join("\n")
    const findings = parseNucleiLines(lines)
    expect(findings).toHaveLength(1)
  })

  test("keeps different ports as separate findings", () => {
    const lines = [
      nucleiLine({ port: "80" }),
      nucleiLine({ port: "8080" }),
    ].join("\n")
    const findings = parseNucleiLines(lines)
    expect(findings).toHaveLength(2)
  })

  test("returns empty array for empty input", () => {
    expect(parseNucleiLines("")).toHaveLength(0)
    expect(parseNucleiLines("\n\n")).toHaveLength(0)
  })

  test("skips malformed JSON lines gracefully", () => {
    const lines = [
      "not json at all",
      "{broken json",
      nucleiLine(),
      "another bad line",
    ].join("\n")
    const findings = parseNucleiLines(lines)
    expect(findings).toHaveLength(1)
  })

  test("skips lines without template-id", () => {
    const noTemplate = JSON.stringify({ host: "http://10.0.0.1", ip: "10.0.0.1" })
    const lines = [noTemplate, nucleiLine()].join("\n")
    const findings = parseNucleiLines(lines)
    expect(findings).toHaveLength(1)
  })

  test("assigns nuclei- prefix vulnId for non-CVE templates", () => {
    const findings = parseNucleiLines(nucleiLine({ "template-id": "apache-detect" }))
    expect(findings[0]!.vulnId).toBe("nuclei-apache-detect")
  })

  test("assigns CVE vulnId when cve tag and cve template-id", () => {
    const line = nucleiLine({
      "template-id": "cve-2023-44487",
      info: { name: "HTTP/2 Rapid Reset", severity: "high", tags: ["cve", "dos"] },
    })
    const findings = parseNucleiLines(line)
    expect(findings[0]!.vulnId).toBe("CVE-2023-44487")
  })

  test("uses template-id as title when info.name is empty", () => {
    const line = nucleiLine({
      "template-id": "custom-check",
      info: { severity: "medium", tags: [] },
    })
    const findings = parseNucleiLines(line)
    expect(findings[0]!.title).toBe("custom-check")
  })

  test("handles missing ip and port gracefully", () => {
    const line = nucleiLine({ ip: undefined, port: undefined })
    const findings = parseNucleiLines(line)
    expect(findings).toHaveLength(1)
    expect(findings[0]!.ip).toBe("")
    expect(findings[0]!.port).toBe(0)
  })

  test("severity mapping through full pipeline", () => {
    const severities = ["critical", "high", "medium", "low", "info"]
    for (const sev of severities) {
      const line = nucleiLine({
        "template-id": `test-${sev}`,
        info: { name: `Test ${sev}`, severity: sev, tags: [] },
      })
      const findings = parseNucleiLines(line)
      expect(findings[0]!.severity).toBe(sev)
    }
  })
})

describe("formatOutput", () => {
  test("reports zero findings", () => {
    const output = formatOutput([], false)
    expect(output).toContain("0 findings")
    expect(output).toContain("not updated")
  })

  test("groups by severity", () => {
    const findings = parseNucleiLines(
      [
        nucleiLine({
          "template-id": "crit-1",
          info: { name: "Critical Bug", severity: "critical", tags: [] },
          ip: "10.0.0.1",
        }),
        nucleiLine({
          "template-id": "info-1",
          info: { name: "Info Finding", severity: "info", tags: [] },
          ip: "10.0.0.2",
        }),
      ].join("\n"),
    )
    const output = formatOutput(findings, true)
    expect(output).toContain("[CRITICAL] (1)")
    expect(output).toContain("[INFO] (1)")
    expect(output).toContain("Auto-updated engagement state: 2 vulnerabilities")
  })

  test("auto_updated false shows not-updated message", () => {
    const findings = parseNucleiLines(nucleiLine())
    const output = formatOutput(findings, false)
    expect(output).toContain("not updated")
  })

  test("singular vulnerability text for 1 finding", () => {
    const findings = parseNucleiLines(nucleiLine())
    const output = formatOutput(findings, true)
    expect(output).toContain("1 vulnerability")
    expect(output).not.toContain("vulnerabilities")
  })
})
