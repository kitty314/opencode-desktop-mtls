import { configuration, ConnectionError, publicError } from "./config.js"

// The store is synchronous. All slow work happens before the single write and
// endpoint swap; operations on one entry are ordered across all desktop windows.
export class Connections {
  constructor({ store, vault, open, changed }) {
    this.store = store
    this.records = store.value
    this.vault = vault
    this.open = open
    this.changed = changed
    this.sessions = new Map()
    this.pending = new Map()
    this.lifetime = new AbortController()
  }

  snapshot() {
    return this.records.map(({ name, url, certPath, ciphertext, password }) => {
      const session = this.sessions.get(url)
      return {
        id: url, name, url, certPath, remembered: Boolean(ciphertext),
        hasPassword: Boolean(session?.credentials?.password ?? password),
        state: session?.state ?? "stopped",
        detail: session?.detail ?? "",
        ...(session?.relay && {
          http: {
            url: session.relay.url,
            ...(session.credentials?.password && { password: session.credentials.password }),
          },
        }),
      }
    })
  }

  restore() {
    return Promise.allSettled(this.records.map(({ url }) => this.reconnect(url)))
  }

  record(id) {
    const record = this.records.find((item) => item.url === id)
    if (!record) throw new ConnectionError("此服务器已被删除，请重新打开设置。")
    return record
  }

  async run(id, caller, operation) {
    // A URL replacement touches the original and target entries; hold both queues
    // so a concurrent reconnect or remove cannot replace a relay this operation is
    // about to close.
    const keys = [...new Set([].concat(id))]
    const signal = caller ? AbortSignal.any([caller, this.lifetime.signal]) : this.lifetime.signal
    const job = Promise.allSettled(keys.map((key) => this.pending.get(key))).then(() => {
      signal.throwIfAborted()
      return operation(signal)
    })
    for (const key of keys) this.pending.set(key, job)
    try {
      return await job
    } catch (error) {
      throw publicError(error)
    } finally {
      for (const key of keys) {
        if (this.pending.get(key) === job) this.pending.delete(key)
      }
    }
  }

  write(record, removeUrl) {
    // Use the latest list *after* awaits so simultaneous edits to different URLs survive.
    let records = removeUrl
      ? this.records.filter((item) => item.url !== removeUrl)
      : this.records
    if (record) {
      records = records.some((item) => item.url === record.url)
        ? records.map((item) => item.url === record.url ? record : item)
        : [...records, record]
    }
    try {
      this.store.set(records)
    } catch {
      throw new ConnectionError("保存失败，原记录仍保留。请检查存储后重试。")
    }
    this.records = records
  }

  async save(input, caller) {
    let config
    try {
      config = configuration(input)
    } catch (error) {
      throw publicError(error)
    }
    // The edit dialog's original URL identifies the queues and, when the URL
    // changes, the entry to replace. It is never persisted as a separate id.
    return this.run(input.id ? [input.id, config.url] : config.url, caller, async (signal) => {
      const original = input.id === undefined
        ? undefined
        : this.records.find((item) => item.url === input.id)
      if (input.id !== undefined && !original) {
        throw new ConnectionError("此服务器已被删除，请重新打开设置。")
      }
      const existing = this.records.find((item) => item.url === config.url)
      // Edits reuse the form's own certificate; adding to an existing URL reuses that entry.
      const previous = input.id === undefined ? existing : original
      if (input.id === undefined && !input.name.trim() && existing) config.name = existing.name
      const replace = original && original.url !== config.url ? original.url : undefined
      await this.activate(config, previous, input, signal, undefined, replace)
      return config.url
    })
  }

  reconnect(id, caller, force = false) {
    return this.run(id, caller, async (signal) => {
      const record = this.record(id)
      const session = this.sessions.get(id)
      if (!session?.relay) {
        this.sessions.set(id, { ...session, state: "starting" })
        this.changed()
      }
      try {
        return await this.activate(configuration(record), record, undefined, signal, force ? undefined : session?.relay)
      } catch (error) {
        if (!this.lifetime.signal.aborted) {
          const failure = publicError(error)
          if (!signal.aborted) {
            // A failed revalidation is visible and rejects this retry. Existing
            // streams keep their last working endpoint until a replacement is ready.
            this.sessions.set(id, { ...session, state: session?.relay ? "ready" : failure.state, detail: failure.message })
          } else if (session) {
            this.sessions.set(id, session)
          } else {
            this.sessions.delete(id)
          }
          this.changed()
        }
        throw error
      }
    })
  }

  async activate(config, previous, input, signal, reusable, replace) {
    const id = config.url
    const old = this.sessions.get(id)
    // The saved password follows the server, not a newly entered URL. A pairing
    // link replaces it with an ASCII token inside openRelay.
    const password = input?.password ?? (previous?.url === config.url
      ? old?.credentials?.password ?? previous?.password
      : undefined)
    // Desktop still encodes Basic credentials with btoa (Latin1); only ASCII
    // matches the UTF-8 credentials the server expects.
    if (!config.pairing && /[^\x00-\x7f]/u.test(password ?? "")) {
      throw new ConnectionError(
        "当前版本的 Desktop 无法使用含非 ASCII 字符的 OpenCode 密码。请改用 ASCII 密码或配对链接。",
        "auth",
      )
    }
    const saved = previous?.ciphertext
    // A replace must unlock the certificate from the form's original entry, not
    // the target URL's cached passphrase.
    const cached = (replace ? this.sessions.get(replace) : old)?.credentials?.passphrase
    let passphrase = input?.passphrase
    let rotate = false
    // A remembered passphrase also applies when the certificate file changes.
    // A different passphrase is supplied by the dialog and replaces the ciphertext.
    if (passphrase === undefined && saved) {
      const decrypted = await this.vault.decrypt(saved)
      passphrase = decrypted.result
      rotate = decrypted.shouldReEncrypt
    }
    const credentials = { passphrase: passphrase ?? cached ?? "", password }
    signal.throwIfAborted()
    const relay = await this.open(config, credentials, signal, reusable)
    let unpublished = relay !== old?.relay
    const discard = () => {
      if (unpublished) relay.close()
      unpublished = false
    }
    // A native keychain prompt can outlive its dialog or the plugin itself.
    signal.addEventListener("abort", discard, { once: true })
    try {
      signal.throwIfAborted()
      let ciphertext
      if (saved && input?.passphrase === undefined && !rotate) ciphertext = saved
      else if (credentials.passphrase || rotate) ciphertext = await this.vault.encrypt(credentials.passphrase)
      signal.throwIfAborted()
      const finalPassword = credentials.password || undefined
      if (input || replace || ciphertext !== previous?.ciphertext || finalPassword !== previous?.password) {
        // The pairing code is single-use and only needed for this activation.
        const { pairing, ...record } = config
        this.write({
          ...record,
          ...(ciphertext && { ciphertext }),
          ...(finalPassword && { password: finalPassword }),
        }, replace)
      }
    } catch (error) {
      discard()
      throw error
    } finally {
      signal.removeEventListener("abort", discard)
    }
    this.sessions.set(id, { relay, credentials, state: "ready" })
    if (relay !== old?.relay) old?.relay?.close()
    if (replace) {
      this.sessions.get(replace)?.relay?.close()
      this.sessions.delete(replace)
    }
    this.changed()
    return { url: relay.url, ...(credentials.password && { password: credentials.password }) }
  }

  forget(id, caller) {
    return this.run(id, caller, () => {
      const { ciphertext, ...config } = this.record(id)
      if (ciphertext) this.write(config)
      const session = this.sessions.get(id)
      if (session?.credentials) delete session.credentials.passphrase
      this.changed()
    })
  }

  remove(id, caller) {
    return this.run(id, caller, () => {
      this.record(id)
      this.write(undefined, id)
      this.sessions.get(id)?.relay?.close()
      this.sessions.delete(id)
      this.changed()
    })
  }

  close() {
    this.lifetime.abort()
    for (const session of this.sessions.values()) session.relay?.close()
    this.sessions.clear()
  }
}
