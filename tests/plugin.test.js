import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { createRequire, isBuiltin } from "node:module"
import * as gui from "@opencode/plugin/gui"
import * as mainSdk from "@opencode/plugin/gui/main"
import * as client from "@opencode/client"
import * as effect from "effect"
import { records } from "../src/contract.js"

// Exercise the delivered single-file entry with the real SDK tokens/schemas.
// The host normally supplies inert modules for the opposite process.
function loadBundle(process, electron = {}) {
  const dir = new URL("../", import.meta.url)
  const pkg = JSON.parse(readFileSync(new URL("package.json", dir), "utf8"))
  const code = readFileSync(new URL(pkg.exports["./gui-experimental"], dir), "utf8")
  const native = createRequire(import.meta.url)
  const modules = {
    "@opencode/plugin/gui": process === "main" ? mainSdk : gui,
    "@opencode/client": client, effect, electron,
    "solid-js": {}, "solid-js/web": { template: () => () => assert.fail("unexpected DOM render") },
  }
  const exports = {}
  new Function("require", "exports", code)((name) => {
    if (Object.hasOwn(modules, name)) return modules[name]
    if (isBuiltin(name)) return process === "main" ? native(name) : {}
    assert.fail(`bundle requires unshared module: ${name}`)
  }, exports)
  return exports.default
}

test("the main entry provides validated IPC, window-owned native picker and cleanup", async () => {
  const window = {}
  let provider, token, cleanup, canceled = false
  const electron = {
    dialog: { async showOpenDialog(parent, options) {
      assert.equal(parent, window)
      assert.deepEqual(options.filters[0].extensions, ["p12", "pfx"])
      return { canceled, filePaths: ["/test.pfx"] }
    } },
    safeStorage: {},
  }
  loadBundle("main", electron).main({
    storage: { store: (key, { schema, initial }) => {
      assert.equal(key, "servers")
      return { value: effect.Schema.decodeUnknownSync(schema)(initial), set: () => assert.fail("unexpected write") }
    } },
    windows: { get: (id) => id === 3 ? window : undefined },
    provide: (ipc, impl) => { token = ipc; provider = impl; return { changed() {} } },
    onCleanup: (fn) => { cleanup = fn },
  })
  const caller = { window: 3, signal: new AbortController().signal }
  assert.equal(token.id, "opencode-desktop-mtls.connections")
  assert.deepEqual(effect.Schema.encodeSync(token.spec.state)(provider.state()), { servers: [] })
  const encoded = effect.Schema.encodeSync(token.spec.state)({
    servers: [{
      id: "https://remote", name: "team", url: "https://remote", certPath: "/test.pfx",
      remembered: false, hasPassword: true, state: "ready", detail: "",
      http: { url: "http://127.0.0.1:1234/gate", password: "secret" },
    }],
  })
  assert.equal(encoded.servers[0].http.password, "secret")
  assert.equal(await provider.pick(undefined, caller), "/test.pfx")
  canceled = true
  assert.equal(await provider.pick(undefined, caller), null)
  assert.equal(await provider.pick(undefined, { ...caller, window: 12 }), null)
  await assert.rejects(provider.save({ name: "", url: "http://remote", certPath: "" }, caller), /HTTPS/)
  cleanup()
})

test("the window registers the add dialog, stable server entries and host reconnect/remove callbacks", async () => {
  const plugin = loadBundle("window")
  plugin.setup({ app: { platform: "web" } })
  const added = new Map(), calls = []
  let snapshot
  const api = {
    state: () => snapshot,
    reconnect: (input, options) => { calls.push([input, options]); return Promise.resolve({ url: "local", password: "secret" }) },
    remove: (input) => { calls.push(input); return Promise.resolve() },
  }
  const ctx = {
    app: { platform: "desktop" }, signal: new AbortController().signal,
    main: (ipc) => { assert.equal(ipc.id, "opencode-desktop-mtls.connections"); return api },
    add: (registry, item) => added.set(registry, item), ui: {},
    dialogs: { open: (render) => calls.push(typeof render) },
  }
  plugin.setup(ctx)
  const source = added.get(gui.Server)
  assert.equal(source().ready, false)
  const menu = added.get(gui.MenuItem)
  assert.equal(menu.menu, "server.add")
  menu.run()
  assert.deepEqual(calls, ["function"])
  snapshot = { servers: [{ id: "https://remote", name: "team", state: "ready", http: { url: "local", password: "secret" } }] }
  const { ready, entries: [entry] } = source()
  assert.ok(ready)
  assert.deepEqual(entry.http, { url: "local", password: "secret" })
  assert.deepEqual(await entry.reconnect(ctx.signal), { url: "local", password: "secret" })
  assert.deepEqual(calls.at(-1), [{ id: "https://remote" }, { signal: ctx.signal }])
  await entry.remove()
  assert.deepEqual(calls.at(-1), { id: "https://remote" })
})

test("persisted records accept the saved OpenCode password", () => {
  const [record] = effect.Schema.decodeUnknownSync(records)([{
    name: "team", url: "https://remote", certPath: "/test.pfx", password: "secret",
  }])
  assert.equal(record.password, "secret")
  assert.equal(record.ciphertext, undefined)
})
