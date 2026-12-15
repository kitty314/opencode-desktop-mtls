import https from "node:https"
import { readFile, stat } from "node:fs/promises"
import { createHash, parsePKCS12 } from "node:crypto"
import { createSecureContext } from "node:tls"
import { isUnauthorizedError, OpenCode } from "@opencode/client"
import { ConnectionError } from "./config.js"

function relayAgent(options) {
  const agent = new https.Agent(options)
  const pending = new Set()
  const { createConnection, destroy } = agent
  agent.createConnection = function (...args) {
    const socket = createConnection.apply(this, args)
    if (socket) {
      pending.add(socket)
      socket.once("close", () => pending.delete(socket))
    }
    return socket
  }
  agent.destroy = function () {
    for (const socket of pending) socket.destroy()
    pending.clear()
    destroy.call(this)
  }
  return agent
}

async function certificate(path, passphrase, signal) {
  let pfx
  try {
    if (!(await stat(path)).isFile()) throw new Error()
    pfx = await readFile(path, { signal })
  } catch {
    throw new ConnectionError("证书文件不可读取，请检查路径和访问权限。")
  }
  try {
    const { privateKey, certificate, additionalCertificates } = parsePKCS12(pfx, { passphrase })
    const key = privateKey.export({ type: "pkcs8", format: "pem" })
    const cert = [certificate, ...additionalCertificates].map((item) => item.toString()).join("\n")
    const fingerprint = createHash("sha256").update(pfx).digest("base64url")
    pfx.fill(0)
    return { fingerprint, secureContext: createSecureContext({ key, cert }) }
  } catch {
    pfx.fill(0)
    throw new ConnectionError("无法打开 PKCS#12 文件，请检查证书并输入正确的证书口令。", "auth")
  }
}

// The host SDK builds every URL; only its transport differs, so both the
// probe and a pairing exchange use the exact TLS agent and proxy policy.
function transport(agent, onStatus) {
  return async (url, init) => {
    const signal = init.signal
    signal?.throwIfAborted()
    const request = https.request(url, {
      agent, method: init.method, headers: Object.fromEntries(init.headers), signal,
    })
    let abort
    try {
      const response = await new Promise((resolve, reject) => {
        if (signal) {
          abort = () => reject(signal.reason)
          signal.addEventListener("abort", abort, { once: true })
        }
        request.on("error", reject) // Aborting can also emit after the response headers.
        request.once("response", resolve)
        request.end()
      })
      onStatus?.(response.statusCode)
      const chunks = []
      let size = 0
      for await (const chunk of response) {
        size += chunk.length
        if (size > 1024 * 1024) throw new Error("oversized response")
        chunks.push(chunk)
      }
      return new Response(Buffer.concat(chunks), {
        status: response.statusCode,
        headers: { "content-type": response.headers["content-type"] ?? "" },
      })
    } finally {
      if (abort) signal?.removeEventListener("abort", abort)
      request.destroy()
    }
  }
}

async function redeem(upstream, code, agent, signal) {
  try {
    const session = await OpenCode.make({ baseUrl: upstream.href, fetch: transport(agent) })
      .server.connect({ code }, { signal: AbortSignal.any([signal, AbortSignal.timeout(5_000)]) })
    return session.token
  } catch (error) {
    if (isUnauthorizedError(error)) {
      throw new ConnectionError("配对链接已过期或已被使用。", "auth")
    }
    throw new ConnectionError("无法访问配对链接，请检查网络和证书后重试。")
  }
}

async function probe(upstream, agent, authorization, signal) {
  let status
  const api = OpenCode.make({
    baseUrl: upstream.href,
    headers: authorization ? { authorization } : undefined,
    fetch: transport(agent, (code) => { status = code }),
  })
  try {
    const info = await api.server.info({ signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]) })
    if (typeof info?.version !== "string" || !info.version) throw new Error("missing server version")
  } catch {
    if (status === 401 || status === 403) {
      throw new ConnectionError("远程服务器拒绝认证，请检查 OpenCode 密码及证书权限。", "auth")
    }
    if (status === 200) throw new ConnectionError("未收到有效的 OpenCode V2 服务器信息，请检查地址和路径前缀。")
    if (status) throw new ConnectionError(`连接测试返回 HTTP ${status}，请检查服务器地址及路径前缀。`)
    throw new ConnectionError("HTTPS 连接测试失败，请检查网络、代理、证书信任和主机名后重试。")
  }
}

// Probe with a candidate agent without touching the running listener. The
// caller acquires or creates the listener only after its own slow work.
export async function probeRelay(config, credentials, signal) {
  const upstream = new URL(config.url)
  const { passphrase } = credentials
  const { fingerprint, secureContext } = await certificate(config.certPath, passphrase, signal)
  let agent
  try {
    agent = relayAgent({
      secureContext,
      rejectUnauthorized: true,
      keepAlive: true,
      proxyEnv: Object.fromEntries(
        ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"]
          .filter((key) => process.env[key] !== undefined)
          .map((key) => [key, process.env[key]]),
      ),
    })
    if (config.pairing) {
      // The token is the server password for this connection. Store it in the
      // credentials the caller persists after the probe succeeds.
      config.pairing.token ??= await redeem(upstream, config.pairing.code, agent, signal)
      credentials.password = config.pairing.token
      signal.throwIfAborted()
    }
    const authorization = credentials.password
      ? "Basic " + Buffer.from(`opencode:${credentials.password}`).toString("base64")
      : undefined
    await probe(upstream, agent, authorization, signal)
    return {
      fingerprint,
      attach: (listener) => listener.attach(upstream, agent, fingerprint),
      discard: () => agent.destroy(),
    }
  } catch (error) {
    agent?.destroy()
    throw error
  }
}
