import http from "node:http"
import https from "node:https"
import { randomBytes } from "node:crypto"
import { once } from "node:events"

// Compare the whole first segment. Only the suffix is an upstream request
// target; never resolve a caller-controlled URL against the configured origin.
export function upstreamPath(target, gate, base) {
  if (!target.startsWith(gate)) return
  const suffix = target.slice(gate.length)
  if (suffix && suffix[0] !== "/" && suffix[0] !== "?") return
  const path = suffix.split("?", 1)[0]
  const segments = path.replace(/%2e/ig, ".").replace(/%2f|%5c|\\/ig, "/")
  if (target.includes("#") || segments.startsWith("//") || /(?:^|\/)\.\.?(?:\/|$)/.test(segments)) return
  return base + (path ? suffix : "/" + suffix)
}

function endToEnd(headers) {
  const result = { ...headers }
  for (const name of String(headers.connection ?? "").split(",")) delete result[name.trim().toLowerCase()]
  for (const name of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]) delete result[name]
  return result
}

function reply(response, upstream) {
  const headers = endToEnd(upstream.headers)
  headers["referrer-policy"] = "no-referrer"
  try {
    response.writeHead(upstream.statusCode, headers)
  } catch {
    upstream.destroy()
    if (response.headersSent) response.destroy()
    else if (!response.destroyed) response.writeHead(502).end()
    return
  }
  response.flushHeaders()
  upstream.on("error", () => response.destroy())
  upstream.pipe(response)
}

function rejectUpgrade(socket, status) {
  socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
}

function switchProtocols(client, remote, response, clientHead, remoteHead) {
  const headers = endToEnd(response.headers)
  let handshake = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
  for (const [name, values] of Object.entries(headers)) {
    for (const value of [].concat(values)) handshake += `${name}: ${value}\r\n`
  }
  client.write(handshake + "\r\n")
  if (clientHead.length) remote.write(clientHead)
  if (remoteHead.length) client.write(remoteHead)
  remote.on("error", () => client.destroy())
  // pipe() drains queued bytes on a clean FIN. Destroy only on abrupt close.
  client.once("close", () => { if (!client.readableEnded) remote.destroy() })
  remote.once("close", () => { if (!remote.readableEnded) client.destroy() })
  client.pipe(remote)
  remote.pipe(client)
}

export async function listenRelay(signal) {
  const sockets = new Set()
  let target

  function track(socket) {
    sockets.add(socket)
    socket.on("error", () => socket.destroy())
    socket.once("close", () => sockets.delete(socket))
  }

  function request(current, input, path, upgrade = false) {
    const headers = endToEnd(input.headers)
    // A browser's Referer can contain the local capability path.
    delete headers.referer
    headers.host = current.upstream.host
    if (upgrade) {
      headers.connection = "Upgrade"
      headers.upgrade = "websocket"
    } else if (input.headers["transfer-encoding"]) {
      // Node unframes the incoming chunks. Reframe even for methods such as
      // DELETE for which ClientRequest would otherwise assume no request body.
      headers["transfer-encoding"] = input.headers["transfer-encoding"]
    }
    return https.request(current.upstream, {
      agent: current.agent, method: input.method, path, headers, signal: current.lifetime.signal,
    })
  }

  const server = http.createServer((input, output) => {
    const current = target
    const path = current && upstreamPath(input.url, current.gate, current.base)
    if (!path) {
      output.writeHead(403).end()
      return
    }
    const outgoing = request(current, input, path)
    outgoing.on("error", () => {
      if (output.headersSent) output.destroy()
      else if (!output.destroyed) output.writeHead(502).end()
    })
    outgoing.on("response", (response) => reply(output, response))
    input.on("error", () => outgoing.destroy())
    output.once("close", () => {
      if (!output.writableFinished) outgoing.destroy()
    })
    input.pipe(outgoing)
  })

  server.on("upgrade", (input, client, head) => {
    const current = target
    const path = current && upstreamPath(input.url, current.gate, current.base)
    if (!path) return rejectUpgrade(client, 403)
    if (input.method !== "GET" || input.headers.upgrade?.toLowerCase() !== "websocket") {
      return rejectUpgrade(client, 400)
    }
    const outgoing = request(current, input, path, true)
    client.once("close", () => outgoing.destroy())
    outgoing.on("error", () => {
      if (!client.destroyed && !client.writableEnded) rejectUpgrade(client, 502)
    })
    outgoing.on("response", (response) => {
      // The gateway declined the upgrade. Return its ordinary HTTP response.
      if (client.destroyed) {
        response.destroy()
        return
      }
      const output = new http.ServerResponse(input)
      output.shouldKeepAlive = false
      output.assignSocket(client)
      output.once("finish", () => client.end())
      reply(output, response)
    })
    outgoing.on("upgrade", (response, remote, remoteHead) => {
      if (client.destroyed || response.headers.upgrade?.toLowerCase() !== "websocket") {
        remote.destroy()
        if (!client.destroyed) rejectUpgrade(client, 502)
        return
      }
      track(remote) // Upgraded sockets no longer belong to the HTTPS Agent.
      switchProtocols(client, remote, response, head, remoteHead)
    })
    outgoing.end()
  })

  server.on("connection", track)

  function stopSockets() {
    target?.lifetime.abort()
    target?.agent.destroy()
    target = undefined
    for (const socket of sockets) socket.destroy()
  }

  const close = () => {
    stopSockets()
    if (server.listening) server.close()
  }

  const attach = (upstream, agent, fingerprint) => {
    stopSockets()
    target = {
      upstream, agent, fingerprint,
      gate: "/" + randomBytes(32).toString("base64url"),
      base: upstream.pathname.replace(/\/+$/, ""),
      lifetime: new AbortController(),
    }
  }

  try {
    signal.throwIfAborted()
    const ready = once(server, "listening", { signal })
    server.listen({ host: "127.0.0.1", port: 0 })
    await ready
    const port = server.address().port
    return {
      attach,
      retire: stopSockets,
      close,
      get active() {
        return Boolean(target)
      },
      uses: (fingerprint) => target?.fingerprint === fingerprint,
      get url() {
        return target ? `http://127.0.0.1:${port}${target.gate}` : undefined
      },
    }
  } catch (error) {
    close()
    throw error
  }
}
