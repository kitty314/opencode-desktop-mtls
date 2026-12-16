import { configuration, ConnectionError, publicError, serverAddress } from "./config.js"

async function abortable(task, signal) {
  signal.throwIfAborted()
  const canceled = Promise.withResolvers()
  const abort = () => canceled.reject(signal.reason)
  signal.addEventListener("abort", abort, { once: true })
  try {
    return await Promise.race([task(), canceled.promise])
  } finally {
    signal.removeEventListener("abort", abort)
  }
}

// The store is synchronous. All slow work happens before the single write and
// endpoint swap; operations on one entry are ordered across all desktop windows.
export class Connections {
  constructor({ store, vault, open, listen, changed, retireMs = 30_000 }) {
    this.store = store
    this.records = store.value
    this.vault = vault
    this.open = open
    this.listen = listen
    this.changed = changed
    this.retireMs = retireMs
    this.sessions = new Map()
    // A listener outlives the record while the host may still hold its queued
    // requests. Removed URLs stay here for retireMs before the port is closed.
    this.listeners = new Map()
    this.timers = new Map()
    this.pending = new Map()
    // A spent pairing code can still be retried locally after a failed save.
    this.pairingTokens = new Map()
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

  cancelRetire(id) {
    const timer = this.timers.get(id)
    if (timer) clearTimeout(timer)
    this.timers.delete(id)
  }

  retire(id) {
    this.cancelRetire(id)
    const relay = this.listeners.get(id)
    if (!relay) return
    relay.retire()
    const timer = setTimeout(() => {
      if (this.timers.get(id) !== timer) return
      this.timers.delete(id)
      if (this.listeners.get(id) !== relay || relay.active) return
      relay.close()
      this.listeners.delete(id)
    }, this.retireMs)
    timer.unref?.()
    this.timers.set(id, timer)
  }

  async save(input, caller) {
    let target
    try {
      target = serverAddress(input.url)
    } catch (error) {
      throw publicError(error)
    }
    // The edit dialog's original URL identifies the queues and, when the URL
    // changes, the entry to replace. It is never persisted as a separate id.
    return this.run(input.id ? [input.id, target.url] : target.url, caller, async (signal) => {
      const original = input.id === undefined
        ? undefined
        : this.records.find((item) => item.url === input.id)
      if (input.id !== undefined && !original) {
        throw new ConnectionError("此服务器已被删除，请重新打开设置。")
      }
      // An edit sends only the fields the dialog changed. Read the latest record
      // inside the queue so a stale form cannot overwrite another window's work.
      const config = configuration({
        ...input,
        name: input.name ?? original?.name,
        certPath: input.certPath ?? original?.certPath,
      })
      const replace = original && original.url !== config.url ? original.url : undefined
      await this.activate(config, original, input, signal, replace)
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
        return await this.activate(configuration(record), record, undefined, signal, undefined, force)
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

  async activate(config, previous, input, signal, replace, force = false) {
    const id = config.url
    const old = this.sessions.get(id)
    // Adding an existing URL uses only this form. Edits and reconnects reuse the
    // previous entry's live password and certificate passphrase.
    const source = previous ? (replace ? this.sessions.get(replace) : old) : undefined
    const password = input?.password ?? source?.credentials?.password ?? previous?.password
    // Desktop still encodes Basic credentials with btoa (Latin1); only ASCII
    // matches the UTF-8 credentials the server expects.
    if (!config.pairing && /[^\x00-\x7f]/u.test(password ?? "")) {
      throw new ConnectionError(
        "当前版本的 Desktop 无法使用含非 ASCII 字符的 OpenCode 密码。请改用 ASCII 密码或配对链接。",
        "auth",
      )
    }
    const saved = previous?.ciphertext
    const cached = source?.credentials?.passphrase
    let passphrase = input?.passphrase
    let rotate = false
    // A remembered passphrase also applies when the certificate file changes.
    // A different passphrase is supplied by the dialog and replaces the ciphertext.
    if (passphrase === undefined && saved) {
      const decrypted = await abortable(() => this.vault.decrypt(saved), signal)
      passphrase = decrypted.result
      rotate = decrypted.shouldReEncrypt
    }
    const credentials = { passphrase: passphrase ?? cached ?? "", password }
    signal.throwIfAborted()
    // Probe before touching a listener: a failed keychain or write must leave
    // the endpoint the host is already using unchanged.
    if (config.pairing && this.pairingTokens.get(id)?.code === config.pairing.code) {
      config.pairing.token ??= this.pairingTokens.get(id).token
    }
    let probe
    try {
      probe = await this.open(config, credentials, signal)
    } finally {
      if (!this.lifetime.signal.aborted && config.pairing?.token) {
        this.pairingTokens.set(id, { code: config.pairing.code, token: config.pairing.token })
      }
    }
    let listener, created = false, reuse = false
    const discard = () => {
      probe.discard()
      if (created) listener?.close()
    }
    // A native keychain prompt can outlive its dialog or the plugin itself.
    signal.addEventListener("abort", discard, { once: true })
    try {
      signal.throwIfAborted()
      let ciphertext
      if (saved && input?.passphrase === undefined && !rotate) ciphertext = saved
      else if (credentials.passphrase || rotate) ciphertext = await abortable(() => this.vault.encrypt(credentials.passphrase), signal)
      signal.throwIfAborted()
      const finalPassword = credentials.password || undefined
      // Read the listener only after the keychain settled. A retired timer may
      // have closed it by now; in that case a new listener is created below.
      const current = this.listeners.get(id)
      reuse = !force && current?.active && current.uses(probe.fingerprint)
      listener = current
      if (reuse) {
        probe.discard()
      } else {
        if (!listener) {
          listener = await this.listen(signal)
          created = true
        }
        signal.throwIfAborted()
      }
      if (input || replace || ciphertext !== previous?.ciphertext || finalPassword !== previous?.password) {
        // The pairing code is single-use and only needed for this activation.
        const { pairing, ...record } = config
        this.write({
          ...record,
          ...(ciphertext && { ciphertext }),
          ...(finalPassword && { password: finalPassword }),
        }, replace)
        if (input || replace) this.pairingTokens.delete(id)
      }
    } catch (error) {
      discard()
      throw error
    } finally {
      signal.removeEventListener("abort", discard)
    }
    // Everything below is synchronous; a retire timer cannot interleave.
    if (!reuse) probe.attach(listener)
    const relay = listener
    this.cancelRetire(id)
    this.listeners.set(id, relay)
    this.sessions.set(id, { relay, credentials, state: "ready" })
    if (replace) {
      this.retire(replace)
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
      this.retire(id)
      this.sessions.delete(id)
      this.changed()
    })
  }

  close() {
    this.lifetime.abort()
    for (const timer of this.timers.values()) clearTimeout(timer)
    this.timers.clear()
    for (const relay of this.listeners.values()) relay.close()
    this.listeners.clear()
    this.sessions.clear()
    this.pairingTokens.clear()
  }
}
