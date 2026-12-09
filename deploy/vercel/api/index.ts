// Vercel serverless entry for the P25 dashboard.
//
// The dashboard's request logic (packages/opencode/src/dashboard/server.ts) is a
// Web-standard (Request) => Response handler. Here we adapt it to Vercel's Node
// function signature and point its engagement store at a bundled sample dir, so
// the public, token-gated dashboard shows representative (non-real) data.
import type { IncomingMessage, ServerResponse } from "node:http"
import * as path from "node:path"

let handlerPromise: Promise<(req: Request) => Promise<Response>> | null = null
function getHandler() {
  if (!handlerPromise) {
    handlerPromise = (async () => {
      // Read engagements from the bundled sample dir (absolute, resolved at runtime).
      process.env.P25_ENGAGEMENTS_DIR ||= path.join(process.cwd(), "sample-engagements")
      const { createHandler } = await import("../server")
      return createHandler().handler
    })()
  }
  return handlerPromise
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(c as Buffer))
    req.on("end", () => resolve(Buffer.concat(chunks)))
    req.on("error", reject)
  })
}

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const handle = await getHandler()

  const host = (req.headers["x-forwarded-host"] as string) || req.headers.host || "localhost"
  const proto = (req.headers["x-forwarded-proto"] as string) || "https"
  const url = `${proto}://${host}${req.url || "/"}`

  const headers = new Headers()
  for (const [k, v] of Object.entries(req.headers)) {
    if (v == null) continue
    if (Array.isArray(v)) for (const vv of v) headers.append(k, vv)
    else headers.set(k, v)
  }

  const method = (req.method || "GET").toUpperCase()
  const hasBody = method !== "GET" && method !== "HEAD"
  const raw = hasBody ? await readBody(req) : undefined
  const request = new Request(url, { method, headers, body: raw && raw.length ? raw : undefined })

  const response = await handle(request)

  res.statusCode = response.status
  const setCookies: string[] =
    typeof (response.headers as any).getSetCookie === "function" ? (response.headers as any).getSetCookie() : []
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie") return
    res.setHeader(key, value)
  })
  if (setCookies.length) res.setHeader("set-cookie", setCookies)

  const buf = Buffer.from(await response.arrayBuffer())
  res.end(buf)
}
