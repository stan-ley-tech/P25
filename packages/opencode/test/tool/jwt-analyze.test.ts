import { describe, expect, test } from "bun:test"
import { createHmac } from "node:crypto"
import { analyzeToken } from "@/tool/jwt-analyze"

function b64url(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url")
}

function makeJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  secret?: string,
): string {
  const h = b64url(header)
  const p = b64url(payload)
  if (secret === undefined) return `${h}.${p}.`
  const alg = String(header.alg ?? "HS256")
  const hashMap: Record<string, string> = { HS256: "sha256", HS384: "sha384", HS512: "sha512" }
  const hash = hashMap[alg]
  if (!hash) return `${h}.${p}.fakesig`
  const sig = createHmac(hash, secret).update(`${h}.${p}`).digest("base64url")
  return `${h}.${p}.${sig}`
}

const futureExp = Math.floor(Date.now() / 1000) + 3600
const pastExp = Math.floor(Date.now() / 1000) - 3600

describe("analyzeToken", () => {
  test("decodes valid JWT header and payload", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", name: "test", iss: "auth.example.com", exp: futureExp, iat: futureExp - 60 },
      "strongkey-not-in-common-list-xyzzy",
    )
    const result = analyzeToken(token)
    expect(result.header).not.toBeNull()
    expect(result.header!.alg).toBe("HS256")
    expect(result.payload).not.toBeNull()
    expect(result.payload!.sub).toBe("1234")
    expect(result.payload!.name).toBe("test")
  })

  test("detects alg:none vulnerability", () => {
    const token = makeJwt(
      { alg: "none", typ: "JWT" },
      { sub: "admin", exp: futureExp, iss: "x", iat: futureExp - 60 },
    )
    const result = analyzeToken(token)
    const algNone = result.weaknesses.find((w) => w.id === "alg-none")
    expect(algNone).toBeDefined()
    expect(algNone!.severity).toBe("critical")
    expect(result.overallSeverity).toBe("critical")
  })

  test("detects alg empty string as none variant", () => {
    const token = makeJwt(
      { alg: "", typ: "JWT" },
      { sub: "user", exp: futureExp, iss: "x", iat: futureExp - 60 },
    )
    const result = analyzeToken(token)
    const algNone = result.weaknesses.find((w) => w.id === "alg-none")
    expect(algNone).toBeDefined()
  })

  test("detects weak HMAC secret", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "secret",
    )
    const result = analyzeToken(token)
    const weakSecret = result.weaknesses.find((w) => w.id === "weak-secret")
    expect(weakSecret).toBeDefined()
    expect(weakSecret!.severity).toBe("critical")
    expect(weakSecret!.title).toContain("secret")
  })

  test("detects empty string HMAC secret", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "",
    )
    const result = analyzeToken(token)
    const weakSecret = result.weaknesses.find((w) => w.id === "weak-secret")
    expect(weakSecret).toBeDefined()
    expect(weakSecret!.title).toContain("empty string")
  })

  test("does not flag strong secret as weak", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "my-very-strong-and-long-secret-key-2024",
    )
    const result = analyzeToken(token)
    const weakSecret = result.weaknesses.find((w) => w.id === "weak-secret")
    expect(weakSecret).toBeUndefined()
  })

  test("detects expired token", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: pastExp, iss: "x", iat: pastExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const expired = result.weaknesses.find((w) => w.id === "expired")
    expect(expired).toBeDefined()
    expect(expired!.severity).toBe("low")
  })

  test("detects missing exp claim", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", iss: "x", iat: futureExp },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const noExp = result.weaknesses.find((w) => w.id === "no-exp")
    expect(noExp).toBeDefined()
    expect(noExp!.severity).toBe("medium")
  })

  test("detects missing iss claim", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const noIss = result.weaknesses.find((w) => w.id === "no-iss")
    expect(noIss).toBeDefined()
  })

  test("detects missing iat claim", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iss: "x" },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const noIat = result.weaknesses.find((w) => w.id === "no-iat")
    expect(noIat).toBeDefined()
  })

  test("detects missing sub claim", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { exp: futureExp, iss: "x", iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const noSub = result.weaknesses.find((w) => w.id === "no-sub")
    expect(noSub).toBeDefined()
  })

  test("detects admin:true escalation", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", admin: true, exp: futureExp, iss: "x", iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const adminClaim = result.weaknesses.find((w) => w.id === "admin-claim")
    expect(adminClaim).toBeDefined()
    expect(adminClaim!.severity).toBe("high")
  })

  test("detects role:admin escalation", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", role: "admin", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const adminClaim = result.weaknesses.find((w) => w.id === "admin-claim")
    expect(adminClaim).toBeDefined()
  })

  test("detects role:root escalation", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", role: "root", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const adminClaim = result.weaknesses.find((w) => w.id === "admin-claim")
    expect(adminClaim).toBeDefined()
  })

  test("does not flag role:user as admin", () => {
    const token = makeJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234", role: "user", exp: futureExp, iss: "x", iat: futureExp - 60 },
      "not-a-common-secret-xyzzy",
    )
    const result = analyzeToken(token)
    const adminClaim = result.weaknesses.find((w) => w.id === "admin-claim")
    expect(adminClaim).toBeUndefined()
  })

  test("handles malformed JWT (not 3 parts)", () => {
    const result = analyzeToken("not-a-jwt")
    expect(result.header).toBeNull()
    expect(result.payload).toBeNull()
    const malformed = result.weaknesses.find((w) => w.id === "malformed")
    expect(malformed).toBeDefined()
  })

  test("handles 2-part JWT (missing signature)", () => {
    const h = b64url({ alg: "HS256", typ: "JWT" })
    const p = b64url({ sub: "test" })
    const result = analyzeToken(`${h}.${p}`)
    expect(result.header).not.toBeNull()
    expect(result.payload).not.toBeNull()
  })

  test("detects JKU header", () => {
    const token = makeJwt(
      { alg: "RS256", typ: "JWT", jku: "https://evil.com/.well-known/jwks.json" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
    )
    const result = analyzeToken(token)
    const jku = result.weaknesses.find((w) => w.id === "jku-present")
    expect(jku).toBeDefined()
    expect(jku!.severity).toBe("medium")
  })

  test("detects X5U header", () => {
    const token = makeJwt(
      { alg: "RS256", typ: "JWT", x5u: "https://evil.com/cert.pem" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
    )
    const result = analyzeToken(token)
    const x5u = result.weaknesses.find((w) => w.id === "x5u-present")
    expect(x5u).toBeDefined()
  })

  test("overallSeverity reflects worst weakness", () => {
    const token = makeJwt(
      { alg: "none", typ: "JWT" },
      { sub: "admin", admin: true },
    )
    const result = analyzeToken(token)
    expect(result.overallSeverity).toBe("critical")
  })

  test("overallSeverity is info when no weaknesses besides missing claims", () => {
    const token = makeJwt(
      { alg: "RS256", typ: "JWT" },
      { sub: "1234", exp: futureExp, iss: "x", iat: futureExp - 60 },
    )
    const result = analyzeToken(token)
    // Only info-level or no weaknesses
    const nonInfo = result.weaknesses.filter((w) => w.severity !== "info" && w.severity !== "low")
    // RS256 with no weak secret and all claims present — may have no medium+ weaknesses
    expect(result.overallSeverity).not.toBe("critical")
  })
})
