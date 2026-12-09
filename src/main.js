import { dialog, safeStorage } from "electron"
import { Mtls, records } from "./contract.js"
import { Connections } from "./connections.js"
import { listenRelay } from "./forward.js"
import { probeRelay } from "./relay.js"
import { passphraseVault } from "./vault.js"

export function main(ctx) {
  const vault = passphraseVault(safeStorage, process.platform)
  const connections = new Connections({
    store: ctx.storage.store("servers", { schema: records, initial: [] }),
    vault, open: probeRelay, listen: listenRelay, changed: () => provider.changed(),
  })
  const provider = ctx.provide(Mtls, {
    state: () => ({ servers: connections.snapshot() }),
    async pick(_, caller) {
      const parent = ctx.windows.get(caller.window)
      if (!parent) return null
      const result = await dialog.showOpenDialog(parent, {
        title: "选择 mTLS 客户端证书",
        properties: ["openFile"],
        filters: [{ name: "PKCS#12", extensions: ["p12", "pfx"] }],
      })
      return result.canceled ? null : result.filePaths[0] ?? null
    },
    save: (input, caller) => connections.save(input, caller.signal),
    reconnect: ({ id, force }, caller) => connections.reconnect(id, caller.signal, force),
    forget: ({ id }, caller) => connections.forget(id, caller.signal),
    remove: ({ id }, caller) => connections.remove(id, caller.signal),
  })
  ctx.onCleanup(() => connections.close())
  void connections.restore()
}
