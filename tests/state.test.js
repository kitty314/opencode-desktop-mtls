import test from "node:test"
import assert from "node:assert/strict"
import { resolve } from "node:path"
import { Connections } from "../src/connections.js"
import { configuration, ConnectionError } from "../src/config.js"
import { passphraseVault } from "../src/vault.js"

const input = {
  name: "团队", url: "https://work.example/code", certPath: resolve("work.p12"),
  passphrase: "cert secret",
}

function keyring() {
  const secrets = new Map()
  return {
    isAsyncEncryptionAvailable: async () => true,
    async encryptStringAsync(secret) {
      const bytes = Buffer.from(`opaque-${secrets.size}`)
      secrets.set(bytes.toString(), secret)
      return bytes
    },
    async decryptStringAsync(bytes) {
      if (!secrets.has(bytes.toString())) throw new Error("locked")
      return { result: secrets.get(bytes.toString()), shouldReEncrypt: false }
    },
  }
}

function fixture(retireMs = 30_000) {
  const storage = { value: [], set(value) { this.value = structuredClone(value) } }
  const key = keyring()
  const vault = passphraseVault(key, "darwin")
  const relays = []
  const open = async (config, credentials, signal) => {
    const expected = config.certPath.endsWith("other.pfx") ? "new secret" : input.passphrase
    if (credentials.passphrase !== expected) throw new ConnectionError("证书口令错误", "auth")
    if (config.pairing) {
      if (config.pairing.code !== "pair-code") throw new ConnectionError("配对链接已失效", "auth")
      config.pairing.token ??= "paired token"
      credentials.password = config.pairing.token
    }
    if (config.url.includes("private") && credentials.password !== "remote secret") {
      throw new ConnectionError("拒绝认证", "auth")
    }
    return {
      fingerprint: config.certPath,
      discard() {},
      attach(relay) {
        relay.certPath = config.certPath
        relay.gate += 1
        relay.url = `http://127.0.0.1:${relay.port}/gate-${relay.gate}`
        relay.active = true
        relay.retired = false
      },
    }
  }
  const listen = async () => {
    const relay = {
      port: 4321 + relays.length,
      gate: relays.length,
      url: `http://127.0.0.1:${4321 + relays.length}/gate-${relays.length}`,
      certPath: undefined,
      active: false,
      closed: false,
      retired: false,
      uses(fingerprint) {
        return this.certPath === fingerprint
      },
      retire() {
        this.active = false
        this.retired = true
      },
      close() {
        this.active = false
        this.closed = true
      },
    }
    relays.push(relay)
    return relay
  }
  const start = (connector = open, listener = listen) => new Connections({
    store: storage, vault, open: connector, listen: listener, retireMs, changed() {},
  })
  return { storage, key, vault, relays, open, listen, start }
}

async function immediate(promise) {
  let timer
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("操作被阻塞")), 200)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

test("configuration pins HTTPS and stores only normalized metadata", () => {
  const config = { ...input, name: " ", url: " https://code.example:9443/tenant/ ", certPath: resolve("TEAM.PFX") }
  assert.deepEqual(configuration(config), {
    name: "code.example:9443", url: "https://code.example:9443/tenant", certPath: config.certPath,
  })
  assert.equal(configuration({ ...input, url: " https://CODE.example:443/tenant/ " }).url, "https://code.example/tenant")
  for (const url of ["", "http://remote", "https://user:pass@remote", "https://remote/?key=x", "https://remote/#a"]) {
    assert.throws(() => configuration({ ...input, url }), ConnectionError)
  }
  for (const certPath of ["relative.p12", resolve("client.pem")]) {
    assert.throws(() => configuration({ ...input, certPath }), ConnectionError)
  }
})

test("pairing links are reduced to their server address before probing", () => {
  assert.deepEqual(configuration({
    ...input, name: "", url: "https://code.example:9443/tenant/auth/connect/one-time_code",
  }), {
    name: "code.example:9443", url: "https://code.example:9443/tenant", certPath: input.certPath,
    pairing: { code: "one-time_code" },
  })
  assert.throws(() => configuration({ ...input, url: "http://code.example/auth/connect/code" }), /HTTPS/)
})

test("Linux uses only an available, identified sync keyring; macOS and Windows use async", async () => {
  for (const backend of ["basic_text", "unknown", undefined, "unexpected"]) {
    const vault = passphraseVault({ isEncryptionAvailable: () => true, getSelectedStorageBackend: () => backend }, "linux")
    assert.equal(await vault.available(), false)
    await assert.rejects(vault.encrypt("secret"), /系统密钥库/)
  }
  const linux = {
    isEncryptionAvailable: () => true, getSelectedStorageBackend: () => "kwallet6",
    encryptString: () => Buffer.from([255]), decryptString: () => "secret",
  }
  const vault = passphraseVault(linux, "linux")
  assert.equal(await vault.encrypt("secret"), "/w==")
  assert.deepEqual(await vault.decrypt("/w=="), { result: "secret", shouldReEncrypt: false })
  linux.isEncryptionAvailable = () => false
  await assert.rejects(vault.decrypt("/w=="), /原密文仍保留/)
  for (const platform of ["win32", "darwin"]) {
    const native = passphraseVault(keyring(), platform)
    const ciphertext = await native.encrypt("cert secret")
    assert.equal((await native.decrypt(ciphertext)).result, "cert secret")
    await assert.rejects(native.decrypt("not base64!"))
  }
})

test("remembered secrets unlock on restart and rotate only after successful validation", async () => {
  const f = fixture()
  const first = f.start()
  const id = await first.save(input)
  assert.equal(id, input.url)
  const record = f.storage.value[0]
  assert.deepEqual(Object.keys(record).sort(), ["certPath", "ciphertext", "name", "url"])
  assert.doesNotMatch(JSON.stringify(record), /cert secret|gate-|127\.0\.0\.1/)
  assert.doesNotMatch(JSON.stringify(first.snapshot()), /opaque|ciphertext|cert secret/)
  first.close()
  assert.ok(f.relays[0].closed)
  const decrypt = f.key.decryptStringAsync
  f.key.decryptStringAsync = async (bytes) => ({ ...await decrypt(bytes), shouldReEncrypt: true })
  const next = f.start()
  await next.restore()
  assert.equal(next.snapshot()[0].id, id)
  assert.equal(next.snapshot()[0].state, "ready")
  assert.notEqual(f.storage.value[0].ciphertext, record.ciphertext)
  assert.notEqual(f.relays[0].url, f.relays[1].url)
  next.close()
  const before = structuredClone(f.storage.value)
  f.key.decryptStringAsync = async () => ({ result: "wrong", shouldReEncrypt: true })
  const broken = f.start()
  await broken.restore()
  assert.equal(broken.snapshot()[0].state, "auth")
  assert.deepEqual(f.storage.value, before)
})

test("saving a pairing link persists its server address and session token, never the one-time code", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save({
    ...input,
    name: "",
    url: "https://paired.example/tenant/auth/connect/pair-code",
    password: "ignored",
  })
  const record = f.storage.value.find((item) => item.url === id)
  assert.equal(record.name, "paired.example")
  assert.equal(record.url, "https://paired.example/tenant")
  assert.equal(record.certPath, input.certPath)
  assert.equal(record.password, "paired token")
  assert.ok(record.ciphertext)
  assert.doesNotMatch(JSON.stringify(record), /pair-code/)
  assert.doesNotMatch(JSON.stringify(service.snapshot()), /pair-code/)
  assert.equal(service.snapshot()[0].http.password, "paired token")
  assert.equal(service.snapshot()[0].state, "ready")
  // Reconnecting uses the saved token and address, not a spent code.
  assert.deepEqual(await service.reconnect(id), { url: f.relays[0].url, password: "paired token" })
})

test("rejects non-ASCII OpenCode passwords before unlocking or opening", async () => {
  const f = fixture()
  let opens = 0
  const service = f.start(async (...args) => {
    opens++
    return f.open(...args)
  })
  for (const password of ["中文", "päss"]) {
    await assert.rejects(service.save({ ...input, password }), /非 ASCII/)
  }
  assert.equal(opens, 0)
  assert.deepEqual(f.storage.value, [])

  const id = await service.save(input)
  const endpoint = await service.reconnect(id)
  opens = 0
  let decrypts = 0
  const decrypt = f.vault.decrypt.bind(f.vault)
  f.vault.decrypt = async (value) => {
    decrypts++
    return decrypt(value)
  }
  await assert.rejects(service.save({ ...input, id, password: "中文", passphrase: undefined }), /非 ASCII/)
  assert.equal(opens, 0)
  assert.equal(decrypts, 0)
  assert.equal(f.relays[0].closed, false)
  assert.deepEqual(service.snapshot()[0].http, endpoint)
})

test("restores a saved non-ASCII password as auth, then accepts an ASCII replacement", async () => {
  const f = fixture()
  const ciphertext = await f.vault.encrypt(input.passphrase)
  f.storage.value = [{
    name: "团队", url: input.url, certPath: input.certPath,
    ciphertext, password: "中文",
  }]
  let opens = 0
  let decrypts = 0
  const decrypt = f.vault.decrypt.bind(f.vault)
  f.vault.decrypt = async (value) => {
    decrypts++
    return decrypt(value)
  }
  const service = f.start(async (...args) => {
    opens++
    return f.open(...args)
  })
  await service.restore()
  assert.equal(opens, 0)
  assert.equal(decrypts, 0)
  const [saved] = service.snapshot()
  assert.equal(saved.state, "auth")
  assert.equal(saved.http, undefined)
  assert.match(saved.detail, /非 ASCII/)

  const savedId = await service.save({
    ...input, id: input.url,
    password: "ascii-password",
    passphrase: undefined,
  })
  assert.equal(savedId, input.url)
  const savedRecord = f.storage.value.find((item) => item.url === savedId)
  assert.equal(savedRecord.password, "ascii-password")
  assert.equal(savedRecord.ciphertext, ciphertext)
  assert.equal(f.storage.value.length, 1)
  assert.equal(service.snapshot()[0].state, "ready")
  assert.equal(service.snapshot()[0].http.password, "ascii-password")
  assert.doesNotMatch(JSON.stringify(savedRecord), /中文/)
})

test("replaces a saved non-ASCII password with the pairing token", async () => {
  const f = fixture()
  const ciphertext = await f.vault.encrypt(input.passphrase)
  f.storage.value = [{
    name: "团队", url: input.url, certPath: input.certPath,
    ciphertext, password: "中文",
  }]
  const service = f.start()
  const id = await service.save({
    ...input, id: input.url,
    url: `${input.url}/auth/connect/pair-code`,
    passphrase: undefined,
    password: undefined,
  })
  const record = f.storage.value.find((item) => item.url === id)
  assert.equal(record.password, "paired token")
  assert.doesNotMatch(JSON.stringify(record), /中文/)
  assert.equal(service.snapshot()[0].http.password, "paired token")
  assert.equal(service.snapshot()[0].state, "ready")
})

test("a redeemed pairing token is reused after a failed probe", async () => {
  const f = fixture()
  let redeemed = 0
  let fail = true
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing && !config.pairing.token) {
      redeemed++
      config.pairing.token = "paired token"
    }
    if (config.pairing) credentials.password = config.pairing.token
    if (fail) {
      fail = false
      throw new ConnectionError("网络失败")
    }
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const link = "https://paired.example/tenant/auth/connect/pair-code"
  await assert.rejects(service.save({ ...input, url: link }), /网络失败/)
  assert.equal(redeemed, 1)
  await service.save({ ...input, url: link })
  assert.equal(redeemed, 1)
  assert.equal(f.storage.value[0].password, "paired token")
})

test("a redeemed pairing token is reused after a keychain failure", async () => {
  const f = fixture()
  let redeemed = 0
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing && !config.pairing.token) {
      redeemed++
      config.pairing.token = "paired token"
    }
    if (config.pairing) credentials.password = config.pairing.token
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const encrypt = f.key.encryptStringAsync
  let fail = true
  f.key.encryptStringAsync = async (...args) => {
    if (fail) {
      fail = false
      throw new Error("keychain")
    }
    return encrypt(...args)
  }
  const link = "https://paired.example/tenant/auth/connect/pair-code"
  await assert.rejects(service.save({ ...input, url: link }), /系统密钥库/)
  assert.equal(redeemed, 1)
  await service.save({ ...input, url: link })
  assert.equal(redeemed, 1)
  assert.equal(f.storage.value[0].password, "paired token")
  assert.ok(f.storage.value[0].ciphertext)
})

test("a saved pairing token is removed from the retry cache", async () => {
  const f = fixture()
  let redeemed = 0
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing && !config.pairing.token) {
      redeemed++
      config.pairing.token = "paired token"
    }
    if (config.pairing) credentials.password = config.pairing.token
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const link = "https://paired.example/tenant/auth/connect/pair-code"
  await service.save({ ...input, url: link })
  assert.equal(redeemed, 1)
  await service.save({ ...input, url: link })
  assert.equal(redeemed, 2)
})

test("a pairing token is not reused for another URL", async () => {
  const one = "https://one.example/tenant"
  for (const other of ["https://two.example/tenant", "https://one.example:9443/tenant", "https://one.example/other"]) {
    const f = fixture()
    const redeemed = []
    let fail = true
    const base = f.open
    const open = async (config, credentials, signal) => {
      if (config.pairing) {
        if (!config.pairing.token) {
          redeemed.push(config.url)
          config.pairing.token = `token-${redeemed.length}`
        }
        credentials.password = config.pairing.token
      }
      if (fail) {
        fail = false
        throw new ConnectionError("网络失败")
      }
      return base(config, credentials, signal)
    }
    const service = f.start(open)
    await assert.rejects(service.save({ ...input, url: `${one}/auth/connect/pair-code` }), /网络失败/)
    await service.save({ ...input, url: `${other}/auth/connect/pair-code` })
    assert.deepEqual(redeemed, [one, other])
    assert.equal(f.storage.value[0].url, other)
    assert.equal(f.storage.value[0].password, "token-2")
  }
})

test("a new pairing code replaces the URL's cached token", async () => {
  const f = fixture()
  const redeemed = []
  let fail = 3
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing) {
      if (!config.pairing.token) {
        redeemed.push(config.pairing.code)
        config.pairing.token = `token-${config.pairing.code}`
      }
      credentials.password = config.pairing.token
      if (fail > 0) {
        fail--
        throw new ConnectionError("网络失败")
      }
      return base({ ...config, pairing: { ...config.pairing, code: "pair-code" } }, credentials, signal)
    }
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const url = "https://paired.example/tenant"
  const first = `${url}/auth/connect/pair-code`
  const second = `${url}/auth/connect/pair-two`
  await assert.rejects(service.save({ ...input, url: first }), /网络失败/)
  await assert.rejects(service.save({ ...input, url: second }), /网络失败/)
  await assert.rejects(service.save({ ...input, url: second }), /网络失败/)
  assert.deepEqual(redeemed, ["pair-code", "pair-two"])
  await service.save({ ...input, url: first })
  assert.deepEqual(redeemed, ["pair-code", "pair-two", "pair-code"])
  assert.equal(f.storage.value[0].password, "token-pair-code")
})

test("closing during a pairing probe does not cache the token", async () => {
  const f = fixture()
  const tokenSet = Promise.withResolvers()
  const release = Promise.withResolvers()
  const open = async (config) => {
    if (!config.pairing) throw new Error("unexpected")
    config.pairing.token = "paired token"
    tokenSet.resolve()
    await release.promise
    throw new ConnectionError("已关闭")
  }
  const service = f.start(open)
  const saving = service.save({ ...input, url: "https://paired.example/tenant/auth/connect/pair-code" })
  await tokenSet.promise
  service.close()
  release.resolve()
  await assert.rejects(saving)
  assert.equal(service.pairingTokens.size, 0)
})

test("saving the URL without pairing clears its cached pairing token", async () => {
  const f = fixture()
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing) {
      config.pairing.token = "paired token"
      throw new ConnectionError("网络失败")
    }
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const url = "https://paired.example/tenant"
  await assert.rejects(service.save({ ...input, url: `${url}/auth/connect/pair-code` }), /网络失败/)
  assert.equal(service.pairingTokens.size, 1)
  await service.save({ ...input, url, password: "remote secret" })
  assert.equal(service.pairingTokens.size, 0)
  assert.equal(f.storage.value[0].password, "remote secret")
})

test("a normal reconnect does not clear the URL's pairing retry token", async () => {
  const f = fixture()
  const base = f.open
  const open = async (config, credentials, signal) => {
    if (config.pairing) {
      config.pairing.token = "paired token"
      throw new ConnectionError("网络失败")
    }
    return base(config, credentials, signal)
  }
  const service = f.start(open)
  const url = "https://paired.example/tenant"
  await service.save({ ...input, url })
  const decrypt = f.key.decryptStringAsync
  f.key.decryptStringAsync = async (bytes) => ({ ...await decrypt(bytes), shouldReEncrypt: true })
  await assert.rejects(service.save({ ...input, id: url, url: `${url}/auth/connect/pair-code` }), /网络失败/)
  assert.equal(service.pairingTokens.size, 1)
  await service.reconnect(url)
  assert.equal(service.pairingTokens.size, 1)
})

test("a locked keyring keeps the ciphertext and blocks saving a new passphrase", async () => {
  const f = fixture()
  const first = f.start()
  const id = await first.save(input)
  first.close()
  const saved = f.storage.value[0].ciphertext
  f.key.isAsyncEncryptionAvailable = async () => false
  const next = f.start()
  await next.restore()
  assert.equal(next.snapshot()[0].state, "auth")
  assert.equal(f.storage.value[0].ciphertext, saved)
  await assert.rejects(next.save({ ...input, id }), /系统密钥库/)
  assert.equal(f.storage.value[0].ciphertext, saved)
  f.key.isAsyncEncryptionAvailable = async () => true
  f.key.decryptStringAsync = () => { throw new Error("sensitive native diagnostic") }
  await assert.rejects(next.reconnect(id), /解锁/)
  assert.doesNotMatch(JSON.stringify(next.snapshot()), /sensitive/)
  assert.equal(f.storage.value[0].ciphertext, saved)
})

test("remembered passphrases survive restart; forgetting one keeps the OpenCode password", async () => {
  const f = fixture()
  const service = f.start()
  const remembered = await service.save({ ...input, url: "https://remembered.example" })
  const forgotten = await service.save({ ...input, url: "https://forgotten.example" })
  const privateId = await service.save({ ...input, url: "https://private.example", password: "remote secret" })
  await service.forget(forgotten)
  assert.equal(service.snapshot().find((item) => item.id === forgotten).state, "ready")
  await assert.rejects(service.reconnect(forgotten), /证书口令/)
  assert.doesNotMatch(JSON.stringify(f.storage.value), /cert secret/)
  assert.equal(f.storage.value.find((item) => item.url === privateId).password, "remote secret")
  const endpoint = service.snapshot().find((item) => item.id === privateId).http
  assert.equal(endpoint.password, "remote secret")
  assert.deepEqual(await service.reconnect(privateId), endpoint)
  service.close()
  const next = f.start()
  await next.restore()
  assert.deepEqual(next.snapshot().map((item) => [item.id, item.state, item.remembered]), [
    [remembered, "ready", true], [forgotten, "auth", false], [privateId, "ready", true],
  ])
  assert.equal(next.snapshot().find((item) => item.id === privateId).http.password, "remote secret")
})

test("forgetting the certificate passphrase keeps the saved OpenCode password", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save({ ...input, url: "https://private.example", password: "remote secret" })
  await service.forget(id)
  const record = f.storage.value.find((item) => item.url === id)
  assert.equal(record.password, "remote secret")
  assert.equal(record.ciphertext, undefined)
  assert.equal(service.snapshot()[0].hasPassword, true)
  service.close()
})

test("changing the certificate reuses the remembered passphrase and server password", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save({ ...input, url: "https://private.example", password: "remote secret" })
  const ciphertext = f.storage.value[0].ciphertext
  await service.save({
    ...input, id, url: "https://private.example", certPath: resolve("renewed.p12"), passphrase: undefined,
  })
  const record = f.storage.value[0]
  assert.equal(record.certPath, resolve("renewed.p12"))
  assert.equal(record.password, "remote secret")
  assert.equal(record.ciphertext, ciphertext)
  assert.equal(service.snapshot()[0].state, "ready")
})

test("a normal edit keeps the URL listener and gate", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const relay = f.relays[0]
  const url = relay.url
  await service.save({ ...input, id, name: "更新", password: "remote secret" })
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0], relay)
  assert.equal(relay.url, url)
  assert.equal(relay.active, true)
})

test("changing the certificate keeps the port and rotates the gate", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const relay = f.relays[0]
  const port = relay.port
  const url = relay.url
  await service.save({ ...input, id, certPath: resolve("other.pfx"), passphrase: "new secret" })
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0], relay)
  assert.equal(relay.port, port)
  assert.notEqual(relay.url, url)
  assert.equal(relay.active, true)
})

test("a failed certificate change leaves the current gate intact", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const relay = f.relays[0]
  const url = relay.url
  const write = f.storage.set
  f.storage.set = () => { throw new Error("disk full") }
  await assert.rejects(service.save({
    ...input, id, certPath: resolve("other.pfx"), passphrase: "new secret",
  }), /保存失败/)
  assert.equal(f.relays.length, 1)
  assert.equal(relay.url, url)
  assert.equal(relay.active, true)
  f.storage.set = write
  assert.deepEqual(await service.reconnect(id), { url })
})

test("a forced reconnect rotates the gate on the same listener", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const relay = f.relays[0]
  const port = relay.port
  const url = relay.url
  await service.reconnect(id, undefined, true)
  assert.equal(f.relays.length, 1)
  assert.equal(relay.port, port)
  assert.notEqual(relay.url, url)
  const forced = relay.url
  await service.reconnect(id)
  assert.equal(relay.url, forced)
})

test("a removed URL retires its listener and re-adding reuses the port", async () => {
  const f = fixture(50)
  const service = f.start()
  const url = "https://retire.example/code"
  await service.save({ ...input, url })
  const relay = f.relays[0]
  const port = relay.port
  const gate = relay.url
  await service.remove(url)
  assert.equal(relay.retired, true)
  assert.equal(relay.closed, false)
  assert.equal(service.listeners.has(url), true)

  await service.save({ ...input, url })
  assert.equal(f.relays.length, 1)
  assert.equal(relay.port, port)
  assert.notEqual(relay.url, gate)
  assert.equal(relay.active, true)

  await service.remove(url)
  await new Promise((resolve) => setTimeout(resolve, 80))
  assert.equal(relay.closed, true)
  assert.equal(service.listeners.has(url), false)
})

test("a retired listener closes while an async keychain prompt is open", async () => {
  const f = fixture(30)
  const service = f.start()
  const url = "https://retire-blocked.example/code"
  await service.save({ ...input, url })
  const retired = f.relays[0]
  await service.remove(url)

  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const readd = service.save({ ...input, url, password: "new" })
  await prompt.promise
  await new Promise((resolve) => setTimeout(resolve, 50))
  assert.equal(retired.closed, true)
  assert.equal(service.listeners.has(url), false)

  answer.resolve(Buffer.from("late"))
  await readd
  assert.equal(f.relays.length, 2)
  const fresh = f.relays[1]
  assert.notEqual(fresh, retired)
  assert.notEqual(fresh.url, retired.url)
  assert.notEqual(fresh.gate, retired.gate)
  assert.equal(service.listeners.get(url), fresh)
  assert.equal(service.snapshot()[0].http.url, fresh.url)
})

test("different URLs keep separate listeners", async () => {
  const f = fixture()
  const service = f.start()
  await service.save({ ...input, url: "https://one.example/code" })
  await service.save({ ...input, url: "https://two.example/code" })
  assert.equal(f.relays.length, 2)
  assert.notEqual(f.relays[0].port, f.relays[1].port)
  assert.ok(f.relays.every((relay) => relay.active))
})

test("a failed edit, encryption, or store write leaves the live relay and original record intact", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const previous = structuredClone(f.storage.value)
  const endpoint = await service.reconnect(id)
  const replacement = { ...input, id, certPath: resolve("other.pfx") }
  await assert.rejects(service.save({ ...replacement, passphrase: undefined }), /证书口令/)
  await assert.rejects(service.save({ ...replacement, passphrase: "wrong" }), /证书口令/)
  assert.equal(f.relays.length, 1)
  const encrypt = f.key.encryptStringAsync
  f.key.encryptStringAsync = () => { throw new Error("keychain error") }
  await assert.rejects(service.save({ ...replacement, passphrase: "new secret" }), /系统密钥库/)
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].url, endpoint.url)
  f.key.encryptStringAsync = encrypt
  const write = f.storage.set
  f.storage.set = () => { throw new Error("disk full") }
  await assert.rejects(service.save({ ...input, id }), /保存失败/)
  await assert.rejects(service.forget(id), /保存失败/)
  await assert.rejects(service.remove(id), /保存失败/)
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].closed, false)
  assert.deepEqual(await service.reconnect(id), endpoint)
  assert.deepEqual(f.storage.value, previous)
  f.storage.set = write
  await service.save({ ...replacement, passphrase: "new secret" })
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].closed, false)
  assert.notEqual(f.relays[0].url, endpoint.url)
  assert.equal(f.storage.value[0].certPath, replacement.certPath)
  assert.equal((await f.vault.decrypt(f.storage.value[0].ciphertext)).result, "new secret")
  await service.remove(id)
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].retired, true)
  assert.equal(f.relays[0].closed, false)
  assert.deepEqual(f.storage.value, [])
})

test("changing upstream reuses the old remote password", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save({ ...input, url: "https://private.example/one", password: "remote secret" })
  const next = await service.save({ ...input, id, url: "https://private.example/two" })
  assert.equal(next, "https://private.example/two")
  assert.equal(service.snapshot()[0].url, "https://private.example/two")
  assert.equal(service.snapshot()[0].http.password, "remote secret")
  assert.equal(f.storage.value[0].password, "remote secret")
})

test("changing the URL replaces the original entry and retires its relay", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  const first = await service.save({ ...input, url: one, password: "remote secret" })
  assert.equal(first, one)
  await service.reconnect(first)
  const second = await service.save({
    ...input, id: first, url: two, name: "新地址", passphrase: undefined, password: undefined,
  })
  assert.equal(second, two)
  assert.deepEqual(f.storage.value.map((item) => item.url), [two])
  assert.deepEqual(service.snapshot().map((item) => item.id), [two])
  assert.equal(f.storage.value[0].password, "remote secret")
  assert.equal(service.snapshot()[0].hasPassword, true)
  assert.equal(f.relays[0].retired, true)
  assert.equal(f.relays[0].closed, false)
  assert.notEqual(service.snapshot()[0].http.url, f.relays[0].url)
})

test("a failed URL replacement leaves the original entry and relay intact", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  const id = await service.save({ ...input, url: one, password: "remote secret" })
  const write = f.storage.set
  f.storage.set = () => { throw new Error("disk full") }
  await assert.rejects(service.save({
    ...input, id, url: two, passphrase: undefined, password: undefined,
  }), /保存失败/)
  assert.deepEqual(f.storage.value.map((item) => item.url), [one])
  assert.equal(service.snapshot()[0].id, one)
  assert.equal(service.snapshot()[0].hasPassword, true)
  assert.equal(f.relays[0].closed, false)
  assert.ok(f.relays[1].closed)
  f.storage.set = write
})

test("editing to an existing URL reuses the original password, not the target's", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  await service.save({ ...input, url: one, password: "one-secret" })
  const second = await service.save({ ...input, url: two, password: "two-secret" })
  await service.reconnect(second)
  assert.equal(f.storage.value.length, 2)
  const third = await service.save({
    ...input, id: one, url: two, name: "合并", passphrase: undefined, password: undefined,
  })
  assert.equal(third, two)
  assert.deepEqual(f.storage.value.map((item) => item.url), [two])
  assert.equal(f.storage.value[0].password, "one-secret")
  assert.equal(service.snapshot()[0].hasPassword, true)
  assert.equal(service.snapshot()[0].state, "ready")
  assert.equal(f.relays[0].retired, true)
  assert.equal(f.relays[0].closed, false)
  assert.equal(f.relays[1].closed, false)
  assert.equal(f.relays[1].active, true)
})

test("an explicitly empty password on URL replacement is not reused", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  const id = await service.save({ ...input, url: one, password: "remote secret" })
  const next = await service.save({ ...input, id, url: two, passphrase: undefined, password: "" })
  assert.equal(next, two)
  assert.equal(f.storage.value[0].password, undefined)
  assert.equal(service.snapshot()[0].hasPassword, false)
})

test("a concurrent reconnect on the target URL cannot leak the replaced relay", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  await service.save({ ...input, url: one })
  const target = await service.save({ ...input, url: two, password: "remote secret" })
  await Promise.all([
    service.reconnect(target, undefined, true),
    service.save({ ...input, id: one, url: two, passphrase: undefined, password: undefined }),
  ])
  assert.deepEqual(service.snapshot().map((item) => item.id), [two])
  const current = service.snapshot()[0].http.url
  assert.ok(f.relays.filter((relay) => relay.url !== current).every((relay) => relay.closed || relay.retired))
})

test("pairing an existing URL overwrites it from the add form", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://paired.example/tenant"
  await service.save({ ...input, url, name: "团队", password: "old" })
  const id = await service.save({
    ...input, name: "", url: `${url}/auth/connect/pair-code`, password: "ignored",
  })
  assert.equal(id, url)
  assert.equal(f.storage.value.length, 1)
  const record = f.storage.value[0]
  assert.equal(record.name, "paired.example")
  assert.equal(record.password, "paired token")
  assert.equal(service.snapshot()[0].id, url)
})

test("adding an existing URL uses only the submitted form values", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://paired.example/tenant"
  await service.save({ ...input, url, name: "旧名称", password: "old-secret" })
  const id = await service.save({ ...input, url, name: "", password: undefined })
  assert.equal(id, url)
  assert.equal(f.storage.value.length, 1)
  const record = f.storage.value[0]
  assert.equal(record.name, "paired.example")
  assert.equal(record.password, undefined)
  assert.equal(service.snapshot()[0].hasPassword, false)
  assert.equal(service.snapshot()[0].state, "ready")
})

test("adding an existing URL does not reuse its cached certificate passphrase", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://paired.example/tenant"
  await service.save({ ...input, url, name: "旧名称", password: "old-secret" })
  const endpoint = await service.reconnect(url)
  await assert.rejects(service.save({
    ...input, url, name: "", passphrase: undefined, password: undefined,
  }), /证书口令/)
  assert.equal(f.storage.value.length, 1)
  assert.equal(f.storage.value[0].name, "旧名称")
  assert.equal(f.storage.value[0].password, "old-secret")
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].closed, false)
  assert.deepEqual(await service.reconnect(url), endpoint)
  assert.deepEqual(service.snapshot()[0].http, endpoint)
})

test("failure to persist a rotated key on reconnect preserves the working endpoint and ciphertext", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const before = structuredClone(f.storage.value)
  f.key.decryptStringAsync = async () => ({ result: input.passphrase, shouldReEncrypt: true })
  f.storage.set = () => { throw new Error("disk full") }
  await assert.rejects(service.reconnect(id), /保存失败/)
  assert.equal(f.relays[0].closed, false)
  assert.deepEqual(service.snapshot()[0].http, { url: f.relays[0].url })
  assert.match(service.snapshot()[0].detail, /保存失败/)
  assert.deepEqual(f.storage.value, before)
})

test("multi-window operations do not lose other records or resurrect a removed server", async () => {
  const f = fixture()
  const service = f.start()
  const oneInput = { ...input, url: "https://one.example/code" }
  const twoInput = { ...input, url: "https://two.example/code" }
  const [one, two] = await Promise.all([service.save(oneInput), service.save(twoInput)])
  assert.equal(f.storage.value.length, 2)
  const updated = service.save({ ...oneInput, id: one, name: "更新" })
  const deleted = service.remove(one)
  const stale = service.save({ ...oneInput, id: one })
  await Promise.all([updated, deleted, assert.rejects(stale, /已被删除/)])
  assert.deepEqual(service.snapshot().map((record) => record.id), [two])
  await assert.rejects(service.save({ ...twoInput, id: one, url: "https://three.example" }), /已被删除/)
  assert.deepEqual(service.snapshot().map((record) => record.id), [two])
})

test("a stale name edit keeps the certificate changed in another window", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://private.example/code"
  const nextCert = resolve("work2.p12")
  await service.save({ ...input, url, password: "remote secret" })
  const before = service.snapshot()[0].http.url
  await service.save({ ...input, id: url, url, certPath: nextCert })
  const current = service.snapshot()[0].http.url
  const gate = f.relays[0].gate
  assert.notEqual(current, before)
  assert.equal(f.storage.value[0].certPath, nextCert)
  assert.equal(f.relays[0].certPath, nextCert)

  await service.save({ id: url, url, name: "旧窗口改名" })
  assert.equal(f.storage.value[0].certPath, nextCert)
  assert.equal(f.storage.value[0].name, "旧窗口改名")
  assert.equal(f.relays[0].certPath, nextCert)
  assert.equal(f.relays[0].gate, gate)
  assert.equal(service.snapshot()[0].http.url, current)
})

test("a URL edit merges the latest name and certificate", async () => {
  const f = fixture()
  const service = f.start()
  const one = "https://one.example/code"
  const two = "https://two.example/code"
  const nextCert = resolve("work2.p12")
  await service.save({ ...input, url: one, name: "旧名称", password: "remote secret" })
  await service.save({ ...input, id: one, url: one, certPath: nextCert, name: "新名称" })
  await service.save({ id: one, url: two })
  assert.equal(f.storage.value.length, 1)
  assert.equal(f.storage.value[0].url, two)
  assert.equal(f.storage.value[0].name, "新名称")
  assert.equal(f.storage.value[0].certPath, nextCert)
  assert.equal(f.storage.value[0].password, "remote secret")
})

test("adding without a name uses the server host", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://work.example/code"
  await service.save({ url, certPath: resolve("work.p12"), passphrase: "cert secret" })
  assert.equal(f.storage.value[0].name, "work.example")
})

test("clearing a name on edit falls back to the server host", async () => {
  const f = fixture()
  const service = f.start()
  const url = "https://work.example/code"
  await service.save({ ...input, url, name: "旧名称" })
  await service.save({ id: url, url, name: "" })
  assert.equal(f.storage.value[0].name, "work.example")
  assert.equal(f.storage.value[0].certPath, input.certPath)
})

test("disabling during a pending save closes the unpublished relay and prevents persistence", async () => {
  const f = fixture()
  const started = Promise.withResolvers()
  const resume = Promise.withResolvers()
  const service = f.start(f.open, async (...args) => {
    const relay = await f.listen(...args)
    started.resolve()
    await resume.promise
    return relay
  })
  const save = service.save(input)
  await started.promise
  service.close()
  resume.resolve()
  await assert.rejects(save)
  assert.ok(f.relays[0].closed)
  assert.deepEqual(f.storage.value, [])
})

test("canceling while the keychain is open leaves the current relay", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const before = structuredClone(f.storage.value)
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const pending = service.save({ ...input, id }, caller.signal)
  await prompt.promise
  caller.abort()
  assert.equal(f.relays.length, 1)
  assert.equal(f.relays[0].closed, false)
  assert.equal(f.relays[0].active, true)
  answer.resolve(Buffer.from("late"))
  await assert.rejects(pending)
  assert.deepEqual(f.storage.value, before)
})

test("removing a server does not wait for a canceled keychain encryption", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const pending = service.save({ ...input, id, name: "改名" }, caller.signal)
  await prompt.promise
  caller.abort()
  await immediate(service.remove(id))
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].retired, true)
  answer.resolve(Buffer.from("late"))
  await assert.rejects(pending)
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].active, false)
  assert.equal(f.relays[0].retired, true)
})

test("removing a server does not wait for a canceled keychain decryption", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.decryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const pending = service.save({ ...input, id, passphrase: undefined, name: "改名" }, caller.signal)
  await prompt.promise
  caller.abort()
  await immediate(service.remove(id))
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].retired, true)
  answer.resolve({ result: input.passphrase, shouldReEncrypt: false })
  await assert.rejects(pending)
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].active, false)
})

test("a queued removal does not wait for a canceled keychain save", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const pending = service.save({ ...input, id, name: "改名" }, caller.signal)
  await prompt.promise
  const removing = service.remove(id)
  caller.abort()
  await immediate(removing)
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].retired, true)
  answer.resolve(Buffer.from("late"))
  await assert.rejects(pending)
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].active, false)
})

test("canceling a queued save does not let a later removal bypass the running save", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const first = service.save({ ...input, id, name: "先保存" })
  await prompt.promise
  const caller = new AbortController()
  const queued = service.save({ ...input, id, name: "排队" }, caller.signal)
  caller.abort()
  const removing = service.remove(id)
  await new Promise((resolve) => setTimeout(resolve, 10))
  assert.equal(f.storage.value.length, 1)
  assert.equal(f.relays[0].retired, false)
  answer.resolve(Buffer.from("late"))
  const results = await Promise.allSettled([first, queued, removing])
  assert.equal(results[0].status, "fulfilled")
  assert.equal(results[1].status, "rejected")
  assert.equal(results[2].status, "fulfilled")
  assert.deepEqual(f.storage.value, [])
  assert.equal(f.relays[0].retired, true)
})

test("a late keychain result does not overwrite a re-added connection", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const encrypt = f.key.encryptStringAsync
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.encryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const pending = service.save({ ...input, id, name: "旧改名" }, caller.signal)
  await prompt.promise
  caller.abort()
  await immediate(service.remove(id))
  assert.deepEqual(f.storage.value, [])
  f.key.encryptStringAsync = encrypt
  await service.save({ ...input, url: id, name: "新连接" })
  assert.equal(f.storage.value.length, 1)
  assert.equal(f.storage.value[0].name, "新连接")
  assert.equal(f.relays[0].active, true)
  answer.resolve(Buffer.from("late"))
  await assert.rejects(pending)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(f.storage.value[0].name, "新连接")
  assert.equal(f.relays[0].active, true)
  assert.equal(service.snapshot()[0].state, "ready")
})

test("canceling a keychain-blocked reconnect does not block the next save", async () => {
  const f = fixture()
  const service = f.start()
  const id = await service.save(input)
  const decrypt = f.key.decryptStringAsync
  const prompt = Promise.withResolvers(), answer = Promise.withResolvers()
  f.key.decryptStringAsync = () => { prompt.resolve(); return answer.promise }
  const caller = new AbortController()
  const reconnecting = service.reconnect(id, caller.signal)
  await prompt.promise
  caller.abort()
  f.key.decryptStringAsync = decrypt
  await immediate(service.save({ ...input, id, name: "新名称" }))
  assert.equal(f.storage.value[0].name, "新名称")
  assert.equal(service.snapshot()[0].state, "ready")
  assert.equal(f.relays[0].active, true)
  answer.resolve({ result: input.passphrase, shouldReEncrypt: false })
  await assert.rejects(reconnecting)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(f.storage.value[0].name, "新名称")
  assert.equal(service.snapshot()[0].state, "ready")
  assert.equal(f.relays[0].active, true)
})
