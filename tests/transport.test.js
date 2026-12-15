import { after, before, describe, it, test } from "node:test"
import assert from "node:assert/strict"
import http from "node:http"
import https from "node:https"
import net from "node:net"
import { createHash } from "node:crypto"
import { once } from "node:events"
import { getCACertificates, setDefaultCACertificates } from "node:tls"
import { fileURLToPath } from "node:url"
import { OpenCode } from "@opencode/client"
import { createPersistentPtyClient } from "@opencode/client/solid"
import { listenRelay, upstreamPath } from "../src/forward.js"
import { probeRelay } from "../src/relay.js"
import { needsPki, testPki } from "./pki.js"

test("HTTP and upgrade targets require a complete capability segment and stay under the base path", () => {
  const path = (target) => upstreamPath(target, "/secret", "/tenant")
  assert.equal(path("/secret"), "/tenant/")
  assert.equal(path("/secret?q=one&q=two"), "/tenant/?q=one&q=two")
  assert.equal(path("/secret/new/%2Ffile?x=..%2F"), "/tenant/new/%2Ffile?x=..%2F")
  for (const target of ["/", "/secreti/api", "https://elsewhere", "/secret//elsewhere", "/secret/a/../outside",
    "/secret/%2e%2e/outside", "/secret/a%2f..%2Foutside", "/secret/a\\..\\outside"]) {
    assert.equal(path(target), undefined)
  }
})

function request(url, options = {}, body) {
  const transport = new URL(url).protocol === "https:" ? https : http
  return new Promise((resolve, reject) => {
    const req = transport.request(url, { signal: AbortSignal.timeout(5000), ...options }, resolve)
    req.once("error", reject)
    req.end(body)
  })
}

async function body(response) {
  const chunks = []
  for await (const chunk of response) chunks.push(chunk)
  return Buffer.concat(chunks)
}

async function listen(server) {
  server.listen(0, "127.0.0.1")
  await once(server, "listening")
  return server.address().port
}

const inputFrame = Buffer.from([0x82, 0x82, 1, 2, 3, 4, 0x40, 0x40]) // masked "AB"
const outputFrame = Buffer.from([0x82, 2, 0x41, 0x42])

async function terminal(url, earlyFrame = false) {
  const { host, port, pathname, search } = new URL(url)
  const socket = net.connect(Number(port), "127.0.0.1")
  socket.setTimeout(5000, () => socket.destroy(new Error("WebSocket timeout")))
  try {
    await once(socket, "connect")
    const handshake = Buffer.from(`GET ${pathname}${search} HTTP/1.1\r\nHost: ${host}\r\n` +
      "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n" +
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: terminal\r\n\r\n")
    socket.write(earlyFrame ? Buffer.concat([handshake, inputFrame]) : handshake)
    let data = Buffer.alloc(0), sent = earlyFrame
    for await (const chunk of socket) {
      data = Buffer.concat([data, chunk])
      const end = data.indexOf("\r\n\r\n")
      if (end < 0) continue
      const headers = data.subarray(0, end).toString()
      if (!headers.includes("101 Switching Protocols")) return { headers }
      if (!sent) {
        socket.write(inputFrame)
        sent = true
      }
      const frames = data.subarray(end + 4)
      if (frames.length >= outputFrame.length * 2) return { headers, frames }
    }
    throw new Error("Incomplete upgrade")
  } finally {
    socket.destroy()
  }
}

describe("local gateway requiring a client certificate", { skip: needsPki && "requires OpenSSL or MTLS_TEST_PKI_DIR" }, () => {
  let pki, gateway, port, config, savedCAs
  const observed = []
  const sockets = new Set()
  const env = new Map()
  const basic = "Basic " + Buffer.from("opencode:remote-password").toString("base64")
  const paired = "Basic " + Buffer.from("opencode:paired-token").toString("base64")
  const credentials = { passphrase: "test-only", password: "remote-password" }
  let stream
  const start = async (record = config, creds = credentials) => {
    const signal = new AbortController().signal
    const probe = await probeRelay(record, creds, signal)
    const listener = await listenRelay(signal)
    probe.attach(listener)
    return listener
  }

  before(async () => {
    savedCAs = getCACertificates("default")
    pki = testPki()
    setDefaultCACertificates([...savedCAs, pki.ca.toString()])
    for (const key of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"]) {
      env.set(key, process.env[key])
      delete process.env[key]
    }
    gateway = https.createServer({ ca: pki.ca, key: pki.key, cert: pki.cert, requestCert: true, rejectUnauthorized: true })
    gateway.on("connection", (socket) => {
      sockets.add(socket)
      socket.once("close", () => sockets.delete(socket))
    })
    gateway.on("request", async (req, res) => {
      observed.push({ url: req.url, headers: req.headers, method: req.method, authorized: req.socket.authorized })
      const authorized = () => req.headers.authorization === basic || req.headers.authorization === paired
      if (req.url === "/tenant/auth/connect/pair-code") {
        res.setHeader("content-type", "application/json")
        return res.end(JSON.stringify({ token: "paired-token" }))
      }
      if (req.url === "/tenant/auth/connect/expired") {
        res.writeHead(401, { "content-type": "application/json" })
        return res.end(JSON.stringify({ _tag: "UnauthorizedError", message: "Pairing link expired or already used" }))
      }
      if (req.url === "/tenant/api/info") {
        if (!authorized()) return res.writeHead(401).end()
        res.setHeader("content-type", "application/json")
        return res.end(JSON.stringify({ version: "2.4.4" }))
      }
      if (req.url === "/tenant/events") {
        if (!authorized()) return res.writeHead(401).end()
        stream = res
        res.writeHead(200, { "content-type": "text/event-stream" })
        res.write("data: first\n\n")
        return
      }
      if (req.url.startsWith("/tenant/api/session?")) {
        if (!authorized()) return res.writeHead(401).end()
        return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ data: [{ id: "ses_test" }] }))
      }
      if (req.url === "/tenant/api/experimental/persistent-pty/pty_test/connect-token") {
        if (!authorized()) return res.writeHead(401).end()
        if (req.headers["x-opencode-ticket"] !== "1") return res.writeHead(400).end()
        return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ data: { ticket: "allowed" } }))
      }
      res.writeHead(201, { "content-type": "application/octet-stream", connection: "x-private", "x-private": "hop" })
      req.pipe(res)
    })
    gateway.on("upgrade", (req, socket, head) => {
      observed.push({ url: req.url, headers: req.headers, authorized: req.socket.authorized })
      if (!req.url.includes("ticket=allowed")) {
        socket.end("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        return
      }
      const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64")
      const protocol = req.headers["sec-websocket-protocol"] === "terminal" ? "Sec-WebSocket-Protocol: terminal\r\n" : ""
      const handshake = Buffer.from("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n${protocol}\r\n`)
      socket.write(Buffer.concat([handshake, outputFrame]))
      let received = head
      const answer = () => { if (received.equals(inputFrame)) socket.write(outputFrame) }
      socket.on("data", (chunk) => { received = Buffer.concat([received, chunk]); answer() })
      socket.on("error", () => socket.destroy())
      answer()
    })
    port = await listen(gateway)
    config = { url: `https://127.0.0.1:${port}/tenant`, certPath: pki.path }
  })

  after(() => {
    gateway?.close()
    for (const socket of sockets) socket.destroy()
    for (const [key, value] of env) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    setDefaultCACertificates(savedCAs)
    pki?.clean()
  })

  it("streams arbitrary methods, binary bodies, repeated query keys and end-to-end headers", async () => {
    const relay = await start()
    const url = relay.url
    try {
      const bytes = Buffer.from([0, 1, 224, 255])
      const response = await request(relay.url + "/unknown/%2F?x=1&x=2", {
        method: "PATCH", headers: {
          host: "not-the-gateway", authorization: "Bearer from-host", referer: relay.url,
          "proxy-authorization": "local", connection: "x-once", "x-once": "local", "x-extra": "yes",
        },
      }, bytes)
      assert.equal(response.statusCode, 201)
      assert.deepEqual(await body(response), bytes)
      assert.equal(response.headers["x-private"], undefined)
      const last = observed.at(-1)
      assert.equal(last.method, "PATCH")
      assert.equal(last.url, "/tenant/unknown/%2F?x=1&x=2")
      assert.equal(last.headers.host, `127.0.0.1:${port}`)
      assert.equal(last.headers.authorization, "Bearer from-host")
      assert.equal(last.headers["x-extra"], "yes")
      assert.ok(last.authorized)
      for (const name of ["referer", "proxy-authorization", "x-once"]) assert.equal(last.headers[name], undefined)
    } finally {
      relay.close()
    }
    await assert.rejects(request(url))
  })

  it("passes the caller's authentication through without adding the configured password", async () => {
    const relay = await start()
    try {
      const missing = await request(relay.url + "/api/info")
      assert.equal(missing.statusCode, 401)
      await body(missing)
      assert.equal(observed.at(-1).headers.authorization, undefined)

      const wrong = await request(relay.url + "/api/info", { headers: { authorization: "Bearer wrong" } })
      assert.equal(wrong.statusCode, 401)
      await body(wrong)
      assert.equal(observed.at(-1).headers.authorization, "Bearer wrong")

      const correct = await request(relay.url + "/api/info", { headers: { authorization: basic } })
      assert.equal(correct.statusCode, 200)
      assert.equal((await body(correct)).toString(), '{"version":"2.4.4"}')
      assert.equal(observed.at(-1).headers.authorization, basic)
    } finally {
      relay.close()
    }
  })

  it("redeems a pairing link before probing the server, not under the link path", async () => {
    const relay = await start({ ...config, pairing: { code: "pair-code" } }, { passphrase: "test-only" })
    try {
      const [pairing, info] = observed.slice(-2)
      assert.equal(pairing.url, "/tenant/auth/connect/pair-code")
      assert.equal(pairing.headers.authorization, undefined)
      assert.equal(info.url, "/tenant/api/info")
      assert.equal(info.headers.authorization, paired)
      assert.ok(observed.every((call) => !call.url.includes("/auth/connect/pair-code/api/info")))
      const response = await request(relay.url + "/api/info", { headers: { authorization: paired } })
      assert.equal((await body(response)).toString(), '{"version":"2.4.4"}')
    } finally {
      relay.close()
    }
    await assert.rejects(
      start({ ...config, pairing: { code: "expired" } }, { passphrase: "test-only" }),
      /配对链接已过期/,
    )
  })

  it("reuses a redeemed pairing token without redeeming the code again", async () => {
    const record = { ...config, pairing: { code: "pair-code" } }
    const signal = new AbortController().signal
    const first = await probeRelay(record, { passphrase: "test-only" }, signal)
    first.discard()
    assert.equal(record.pairing.token, "paired-token")
    const connects = observed.filter((call) => call.url === "/tenant/auth/connect/pair-code").length
    const second = await probeRelay(record, { passphrase: "test-only" }, signal)
    second.discard()
    assert.equal(observed.filter((call) => call.url === "/tenant/auth/connect/pair-code").length, connects)
    assert.equal(observed.at(-1).url, "/tenant/api/info")
    assert.equal(observed.at(-1).headers.authorization, paired)
  })

  it("delivers SSE before the upstream ends and closes a live stream on disposal", { timeout: 8000 }, async () => {
    const relay = await start()
    try {
      const response = await request(relay.url + "/events", { headers: { authorization: basic } })
      assert.equal(response.statusCode, 200)
      const [first] = await once(response, "data")
      assert.equal(first.toString(), "data: first\n\n")
      assert.equal(stream.writableEnded, false)
      const closed = new Promise((resolve) => stream.once("close", resolve))
      relay.close()
      await closed
    } finally {
      relay.close()
    }
  })

  it("requires the same local credential on HTTP and WebSocket, before contacting upstream", async () => {
    const relay = await start()
    try {
      const calls = observed.length
      const origin = new URL(relay.url).origin
      const response = await request(origin + "/api/info")
      assert.equal(response.statusCode, 403)
      await body(response)
      assert.match((await terminal(origin + "/wrong/pty?ticket=allowed")).headers, / 403 /)
      assert.equal(observed.length, calls)
    } finally {
      relay.close()
    }
  })

  it("returns 502 for an unwritable upstream status on HTTP and rejected upgrades", async (t) => {
    const relay = await start()
    t.after(() => relay.close())
    const send = https.request
    let upstream
    const badStatus = t.mock.method(https, "request", (...args) =>
      send(...args).prependOnceListener("response", (res) => {
        res.statusCode = 99
        upstream = res
      }))

    const options = { headers: { authorization: basic } }
    const response = await request(relay.url + "/events", options)
    assert.equal(response.statusCode, 502)
    assert.equal((await body(response)).length, 0)
    assert.ok(upstream.destroyed)
    assert.match((await terminal(relay.url + "/pty?ticket=expired")).headers, / 502 /)

    badStatus.mock.restore()
    const info = await request(relay.url + "/api/info", options)
    assert.equal((await body(info)).toString(), '{"version":"2.4.4"}')
  })

  it("forwards terminal tickets, subprotocol, both handshake heads, and another connection", async () => {
    const relay = await start()
    try {
      for (const early of [false, true]) {
        const result = await terminal(relay.url + "/pty/connect?ticket=allowed&cursor=12", early)
        assert.match(result.headers, /sec-websocket-protocol: terminal/i)
        assert.deepEqual(result.frames, Buffer.concat([outputFrame, outputFrame]))
        assert.equal(observed.at(-1).url, "/tenant/pty/connect?ticket=allowed&cursor=12")
        assert.equal(observed.at(-1).headers.authorization, undefined)
      }
      assert.match((await terminal(relay.url + "/pty?ticket=expired")).headers, / 401 /)
    } finally {
      relay.close()
    }
  })

  it("supports the unmodified Desktop SDK's session list and ticketed terminal URL", { timeout: 8000 }, async () => {
    const relay = await start()
    let socket
    try {
      const anonymous = OpenCode.make({ baseUrl: relay.url })
      await assert.rejects(anonymous.server.info())
      const api = OpenCode.make({ baseUrl: relay.url, headers: { authorization: basic } })
      assert.equal((await api.server.info()).version, "2.4.4")
      assert.deepEqual((await api.session.list({ limit: 1 })).data, [{ id: "ses_test" }])
      const pty = createPersistentPtyClient(api, { url: relay.url })
      socket = await pty.connect({ ptyID: "pty_test", cursor: 10, attachmentID: "test-attachment" })
      const frame = await new Promise((resolve, reject) => {
        socket.addEventListener("message", (event) => resolve(event.data), { once: true })
        socket.addEventListener("error", () => reject(new Error("terminal handshake failed")), { once: true })
      })
      assert.deepEqual(Buffer.from(frame), Buffer.from("AB"))
      const target = new URL(observed.at(-1).url, config.url)
      assert.equal(target.pathname, "/tenant/api/experimental/persistent-pty/pty_test/connect")
      assert.equal(target.searchParams.get("ticket"), "allowed")
      assert.equal(target.searchParams.get("attachment_id"), "test-attachment")
      assert.equal(target.searchParams.get("cursor"), "10")
    } finally {
      socket?.close()
      relay.close()
    }
  })

  it("retires a listener without releasing its port", async () => {
    const relay = await start()
    const url = relay.url
    try {
      relay.retire()
      const retired = await request(url + "/api/info", { headers: { authorization: basic } })
      assert.equal(retired.statusCode, 403)
      await body(retired)
      const stillBound = await request(url + "/api/info")
      assert.equal(stillBound.statusCode, 403)
      await body(stillBound)
    } finally {
      relay.close()
    }
    await assert.rejects(request(url))
  })

  it("rotates the gate on update and can discard or reattach the candidate", async () => {
    const relay = await start()
    const url = relay.url
    const port = new URL(url).port
    const signal = new AbortController().signal
    const get = (target) => request(target + "/api/info", { agent: false, headers: { authorization: basic } })
    try {
      const discarded = await probeRelay(config, credentials, signal)
      discarded.discard()
      const still = await get(url)
      assert.equal(still.statusCode, 200)
      await body(still)

      const forced = await probeRelay(config, credentials, signal)
      forced.attach(relay)
      const rotated = relay.url
      assert.equal(new URL(rotated).port, port)
      assert.notEqual(rotated, url)
      const old = await get(url)
      assert.equal(old.statusCode, 403)
      await body(old)
      const fresh = await get(rotated)
      assert.equal(fresh.statusCode, 200)
      await body(fresh)

      relay.retire()
      const retired = await get(rotated)
      assert.equal(retired.statusCode, 403)
      await body(retired)
      const reattached = await probeRelay(config, credentials, signal)
      reattached.attach(relay)
      const revived = relay.url
      assert.equal(new URL(revived).port, port)
      assert.notEqual(revived, rotated)
      const revivedResponse = await get(revived)
      assert.equal(revivedResponse.statusCode, 200)
      await body(revivedResponse)
    } finally {
      relay.close()
    }
  })

  it("revalidates the certificate on reconnect without interrupting a healthy listener", async () => {
    const relay = await start()
    try {
      const count = observed.length
      const probe = await probeRelay(config, credentials, new AbortController().signal)
      assert.ok(relay.uses(probe.fingerprint))
      probe.discard()
      assert.equal(observed.length, count + 1)
      const response = await request(relay.url + "/api/info", { headers: { authorization: basic } })
      assert.equal(response.statusCode, 200)
      await body(response)
    } finally {
      relay.close()
    }
  })

  it("rejects missing/wrong credentials, invalid PKCS#12, untrusted issuers and mismatched hostnames", async () => {
    await assert.rejects(request(config.url + "/api/info", { ca: pki.ca, agent: false }))
    await assert.rejects(start(config, { ...credentials, passphrase: "wrong" }), /PKCS#12/)
    await assert.rejects(start({ ...config, certPath: fileURLToPath(import.meta.url) }), /PKCS#12/)
    await assert.rejects(start({ ...config, certPath: pki.path + ".missing" }), /不可读取/)
    await assert.rejects(start(config, { ...credentials, password: "" }), /拒绝认证/)
    await assert.rejects(start(config, { ...credentials, password: "wrong" }), /拒绝认证/)
    await assert.rejects(start({ ...config, url: config.url.replace("127.0.0.1", "localhost") }), /HTTPS/)
    setDefaultCACertificates(savedCAs)
    try {
      await assert.rejects(start(), /HTTPS/)
    } finally {
      setDefaultCACertificates([...savedCAs, pki.ca.toString()])
    }
  })

  it("does not trust a CA carried by the client PKCS#12", async (t) => {
    if (!pki.extra) return t.skip("requires OpenSSL to build the extra CA")
    const extra = https.createServer({ key: pki.extra.key, cert: pki.extra.cert }, (req, res) => {
      res.setHeader("content-type", "application/json")
      res.end(JSON.stringify({ version: "2.4.4" }))
    })
    const extraPort = await listen(extra)
    let relay
    try {
      relay = await start({ ...config, certPath: pki.extra.path })
      relay.close()
      relay = undefined
      await assert.rejects(async () => {
        relay = await start({ ...config, certPath: pki.extra.path, url: `https://127.0.0.1:${extraPort}/tenant` })
        assert.fail("trusted a CA carried by the client PKCS#12")
      }, /HTTPS/)
    } finally {
      relay?.close()
      extra.close()
      extra.closeAllConnections()
    }
  })

  it("aborts a pending proxy CONNECT or TLS handshake when canceled", { timeout: 5000 }, async () => {
    for (const established of [false, true]) {
      const sockets = new Set()
      const received = Promise.withResolvers()
      const closed = Promise.withResolvers()
      const proxy = net.createServer((socket) => {
        sockets.add(socket)
        let replied = false
        socket.on("data", () => {
          if (!established) return received.resolve()
          if (!replied) {
            replied = true
            socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
            return
          }
          received.resolve()
        })
        socket.once("close", () => {
          sockets.delete(socket)
          closed.resolve()
        })
        socket.on("error", () => {})
      })
      const proxyPort = await listen(proxy)
      process.env.HTTPS_PROXY = `http://127.0.0.1:${proxyPort}`
      const controller = new AbortController()
      try {
        const pending = probeRelay(config, credentials, controller.signal)
        await received.promise
        const started = Date.now()
        controller.abort()
        await assert.rejects(pending, /HTTPS 连接测试失败/)
        await closed.promise
        assert.ok(Date.now() - started < 1000)
        assert.equal(sockets.size, 0)
      } finally {
        delete process.env.HTTPS_PROXY
        for (const socket of sockets) socket.destroy()
        proxy.close()
      }
    }
  })

  it("uses CONNECT for HTTPS_PROXY and bypasses it for NO_PROXY", async () => {
    const proxy = http.createServer()
    const tunnels = new Set()
    const targets = []
    proxy.on("connect", (request, client, head) => {
      targets.push(request.url)
      if (request.url !== `127.0.0.1:${port}`) return client.destroy()
      const remote = net.connect(port, "127.0.0.1", () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        if (head.length) remote.write(head)
        remote.pipe(client)
        client.pipe(remote)
      })
      tunnels.add(client)
      client.on("close", () => { tunnels.delete(client); remote.destroy() })
      remote.on("error", () => client.destroy())
    })
    process.env.HTTPS_PROXY = `http://127.0.0.1:${await listen(proxy)}`
    try {
      const proxied = await start()
      try {
        assert.equal((await body(await request(proxied.url + "/api/info", { headers: { authorization: basic } }))).toString(), '{"version":"2.4.4"}')
        assert.match((await terminal(proxied.url + "/pty?ticket=allowed")).headers, / 101 /)
      } finally {
        proxied.close()
      }
      const count = targets.length
      assert.ok(count > 0)
      assert.ok(targets.every((target) => target === `127.0.0.1:${port}`))
      process.env.NO_PROXY = "127.0.0.1"
      const direct = await start()
      direct.close()
      assert.equal(targets.length, count)
    } finally {
      delete process.env.HTTPS_PROXY
      delete process.env.NO_PROXY
      proxy.close()
      for (const socket of tunnels) socket.destroy()
    }
  })
})
