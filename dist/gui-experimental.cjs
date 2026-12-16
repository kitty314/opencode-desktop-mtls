"use strict";
Object.defineProperties(exports, { __esModule: { value: true }, [Symbol.toStringTag]: { value: "Module" } });
const gui$1 = require("@opencode/plugin/gui");
const electron = require("electron");
const effect = require("effect");
const node_path = require("node:path");
const http = require("node:http");
const https = require("node:https");
const node_crypto = require("node:crypto");
const node_events = require("node:events");
const promises = require("node:fs/promises");
const node_tls = require("node:tls");
const client = require("@opencode/client");
const web = require("solid-js/web");
const solidJs = require("solid-js");
const fields = { name: effect.Schema.String, url: effect.Schema.String, certPath: effect.Schema.String };
const id = effect.Schema.Struct({ id: effect.Schema.String });
const optionalText = effect.Schema.optional(effect.Schema.String);
const endpoint = effect.Schema.Struct({ url: effect.Schema.String, password: optionalText });
const records = effect.Schema.Array(effect.Schema.Struct({
  ...fields,
  ciphertext: optionalText,
  password: optionalText
}));
const Mtls = gui$1.Ipc.define({
  id: "opencode-desktop-mtls.connections",
  state: effect.Schema.Struct({
    servers: effect.Schema.Array(effect.Schema.Struct({
      ...fields,
      id: effect.Schema.String,
      remembered: effect.Schema.Boolean,
      hasPassword: effect.Schema.Boolean,
      state: effect.Schema.Literals(["stopped", "starting", "auth", "failed", "ready"]),
      detail: effect.Schema.String,
      http: effect.Schema.optional(endpoint)
    }))
  }),
  methods: {
    pick: { output: effect.Schema.NullOr(effect.Schema.String) },
    save: {
      input: effect.Schema.Struct({
        // The URL the edit dialog opened from; the stored identity is always the URL.
        name: optionalText,
        url: effect.Schema.String,
        certPath: optionalText,
        id: optionalText,
        passphrase: optionalText,
        password: optionalText
      }),
      output: effect.Schema.String
    },
    reconnect: { input: effect.Schema.Struct({ id: effect.Schema.String, force: effect.Schema.optional(effect.Schema.Boolean) }), output: endpoint },
    forget: { input: id },
    remove: { input: id }
  }
});
class ConnectionError extends Error {
  constructor(message2, state = "failed") {
    super(message2);
    this.state = state;
  }
}
function publicError(error) {
  return error instanceof ConnectionError ? error : new ConnectionError("连接操作失败，请重试。");
}
const CODE = /^[A-Za-z0-9_-]+$/;
function serverAddress(input) {
  const address = input.trim();
  let url;
  try {
    url = new URL(address);
  } catch {
    throw new ConnectionError("请输入有效的 HTTPS 服务器地址。");
  }
  const match = /(?:^|\/)auth\/connect\/([^/]+)$/.exec(url.pathname);
  const pairing = match && CODE.test(match[1]) ? match[1] : void 0;
  if (pairing) {
    const route = `/auth/connect/${pairing}`;
    url.pathname = url.pathname.slice(0, -route.length) || "/";
  }
  if (!/^https:\/\//i.test(url.href) || url.protocol !== "https:" || url.username || url.password || /[?#\\]/.test(address)) {
    throw new ConnectionError("服务器地址必须是 HTTPS，可包含路径，但不能包含凭据、查询参数或片段。");
  }
  return {
    url: url.href.replace(/\/+$/, ""),
    host: url.host,
    ...pairing && { pairing: { code: pairing } }
  };
}
function configuration(input) {
  const target = serverAddress(input.url);
  if (typeof input.certPath !== "string" || !node_path.isAbsolute(input.certPath) || !/\.(p12|pfx)$/i.test(input.certPath)) {
    throw new ConnectionError("请选择 .p12 或 .pfx 客户端证书文件。");
  }
  return {
    name: (input.name ?? "").trim() || target.host,
    url: target.url,
    certPath: input.certPath,
    ...target.pairing && { pairing: target.pairing }
  };
}
async function abortable(task, signal) {
  signal.throwIfAborted();
  const canceled = Promise.withResolvers();
  const abort = () => canceled.reject(signal.reason);
  signal.addEventListener("abort", abort, { once: true });
  try {
    return await Promise.race([task(), canceled.promise]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}
class Connections {
  constructor({ store, vault, open, listen, changed, retireMs = 3e4 }) {
    this.store = store;
    this.records = store.value;
    this.vault = vault;
    this.open = open;
    this.listen = listen;
    this.changed = changed;
    this.retireMs = retireMs;
    this.sessions = /* @__PURE__ */ new Map();
    this.listeners = /* @__PURE__ */ new Map();
    this.timers = /* @__PURE__ */ new Map();
    this.pending = /* @__PURE__ */ new Map();
    this.pairingTokens = /* @__PURE__ */ new Map();
    this.lifetime = new AbortController();
  }
  snapshot() {
    return this.records.map(({ name, url, certPath, ciphertext, password }) => {
      const session = this.sessions.get(url);
      return {
        id: url,
        name,
        url,
        certPath,
        remembered: Boolean(ciphertext),
        hasPassword: Boolean(session?.credentials?.password ?? password),
        state: session?.state ?? "stopped",
        detail: session?.detail ?? "",
        ...session?.relay && {
          http: {
            url: session.relay.url,
            ...session.credentials?.password && { password: session.credentials.password }
          }
        }
      };
    });
  }
  restore() {
    return Promise.allSettled(this.records.map(({ url }) => this.reconnect(url)));
  }
  record(id2) {
    const record = this.records.find((item) => item.url === id2);
    if (!record) throw new ConnectionError("此服务器已被删除，请重新打开设置。");
    return record;
  }
  async run(id2, caller, operation) {
    const keys = [...new Set([].concat(id2))];
    const signal = caller ? AbortSignal.any([caller, this.lifetime.signal]) : this.lifetime.signal;
    const job = Promise.allSettled(keys.map((key) => this.pending.get(key))).then(() => {
      signal.throwIfAborted();
      return operation(signal);
    });
    for (const key of keys) this.pending.set(key, job);
    try {
      return await job;
    } catch (error) {
      throw publicError(error);
    } finally {
      for (const key of keys) {
        if (this.pending.get(key) === job) this.pending.delete(key);
      }
    }
  }
  write(record, removeUrl) {
    let records2 = removeUrl ? this.records.filter((item) => item.url !== removeUrl) : this.records;
    if (record) {
      records2 = records2.some((item) => item.url === record.url) ? records2.map((item) => item.url === record.url ? record : item) : [...records2, record];
    }
    try {
      this.store.set(records2);
    } catch {
      throw new ConnectionError("保存失败，原记录仍保留。请检查存储后重试。");
    }
    this.records = records2;
  }
  cancelRetire(id2) {
    const timer = this.timers.get(id2);
    if (timer) clearTimeout(timer);
    this.timers.delete(id2);
  }
  retire(id2) {
    this.cancelRetire(id2);
    const relay = this.listeners.get(id2);
    if (!relay) return;
    relay.retire();
    const timer = setTimeout(() => {
      if (this.timers.get(id2) !== timer) return;
      this.timers.delete(id2);
      if (this.listeners.get(id2) !== relay || relay.active) return;
      relay.close();
      this.listeners.delete(id2);
    }, this.retireMs);
    timer.unref?.();
    this.timers.set(id2, timer);
  }
  async save(input, caller) {
    let target;
    try {
      target = serverAddress(input.url);
    } catch (error) {
      throw publicError(error);
    }
    return this.run(input.id ? [input.id, target.url] : target.url, caller, async (signal) => {
      const original = input.id === void 0 ? void 0 : this.records.find((item) => item.url === input.id);
      if (input.id !== void 0 && !original) {
        throw new ConnectionError("此服务器已被删除，请重新打开设置。");
      }
      const config = configuration({
        ...input,
        name: input.name ?? original?.name,
        certPath: input.certPath ?? original?.certPath
      });
      const replace = original && original.url !== config.url ? original.url : void 0;
      await this.activate(config, original, input, signal, replace);
      return config.url;
    });
  }
  reconnect(id2, caller, force = false) {
    return this.run(id2, caller, async (signal) => {
      const record = this.record(id2);
      const session = this.sessions.get(id2);
      if (!session?.relay) {
        this.sessions.set(id2, { ...session, state: "starting" });
        this.changed();
      }
      try {
        return await this.activate(configuration(record), record, void 0, signal, void 0, force);
      } catch (error) {
        if (!this.lifetime.signal.aborted) {
          const failure = publicError(error);
          if (!signal.aborted) {
            this.sessions.set(id2, { ...session, state: session?.relay ? "ready" : failure.state, detail: failure.message });
          } else if (session) {
            this.sessions.set(id2, session);
          } else {
            this.sessions.delete(id2);
          }
          this.changed();
        }
        throw error;
      }
    });
  }
  async activate(config, previous, input, signal, replace, force = false) {
    const id2 = config.url;
    const old = this.sessions.get(id2);
    const source = previous ? replace ? this.sessions.get(replace) : old : void 0;
    const password = input?.password ?? source?.credentials?.password ?? previous?.password;
    if (!config.pairing && /[^\x00-\x7f]/u.test(password ?? "")) {
      throw new ConnectionError(
        "当前版本的 Desktop 无法使用含非 ASCII 字符的 OpenCode 密码。请改用 ASCII 密码或配对链接。",
        "auth"
      );
    }
    const saved = previous?.ciphertext;
    const cached = source?.credentials?.passphrase;
    let passphrase = input?.passphrase;
    let rotate = false;
    if (passphrase === void 0 && saved) {
      const decrypted = await abortable(() => this.vault.decrypt(saved), signal);
      passphrase = decrypted.result;
      rotate = decrypted.shouldReEncrypt;
    }
    const credentials = { passphrase: passphrase ?? cached ?? "", password };
    signal.throwIfAborted();
    if (config.pairing && this.pairingTokens.get(id2)?.code === config.pairing.code) {
      config.pairing.token ??= this.pairingTokens.get(id2).token;
    }
    let probe2;
    try {
      probe2 = await this.open(config, credentials, signal);
    } finally {
      if (!this.lifetime.signal.aborted && config.pairing?.token) {
        this.pairingTokens.set(id2, { code: config.pairing.code, token: config.pairing.token });
      }
    }
    let listener, created = false, reuse = false;
    const discard = () => {
      probe2.discard();
      if (created) listener?.close();
    };
    signal.addEventListener("abort", discard, { once: true });
    try {
      signal.throwIfAborted();
      let ciphertext;
      if (saved && input?.passphrase === void 0 && !rotate) ciphertext = saved;
      else if (credentials.passphrase || rotate) ciphertext = await abortable(() => this.vault.encrypt(credentials.passphrase), signal);
      signal.throwIfAborted();
      const finalPassword = credentials.password || void 0;
      const current = this.listeners.get(id2);
      reuse = !force && current?.active && current.uses(probe2.fingerprint);
      listener = current;
      if (reuse) {
        probe2.discard();
      } else {
        if (!listener) {
          listener = await this.listen(signal);
          created = true;
        }
        signal.throwIfAborted();
      }
      if (input || replace || ciphertext !== previous?.ciphertext || finalPassword !== previous?.password) {
        const { pairing, ...record } = config;
        this.write({
          ...record,
          ...ciphertext && { ciphertext },
          ...finalPassword && { password: finalPassword }
        }, replace);
        if (input || replace) this.pairingTokens.delete(id2);
      }
    } catch (error) {
      discard();
      throw error;
    } finally {
      signal.removeEventListener("abort", discard);
    }
    if (!reuse) probe2.attach(listener);
    const relay = listener;
    this.cancelRetire(id2);
    this.listeners.set(id2, relay);
    this.sessions.set(id2, { relay, credentials, state: "ready" });
    if (replace) {
      this.retire(replace);
      this.sessions.delete(replace);
    }
    this.changed();
    return { url: relay.url, ...credentials.password && { password: credentials.password } };
  }
  forget(id2, caller) {
    return this.run(id2, caller, () => {
      const { ciphertext, ...config } = this.record(id2);
      if (ciphertext) this.write(config);
      const session = this.sessions.get(id2);
      if (session?.credentials) delete session.credentials.passphrase;
      this.changed();
    });
  }
  remove(id2, caller) {
    return this.run(id2, caller, () => {
      this.record(id2);
      this.write(void 0, id2);
      this.retire(id2);
      this.sessions.delete(id2);
      this.changed();
    });
  }
  close() {
    this.lifetime.abort();
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
    for (const relay of this.listeners.values()) relay.close();
    this.listeners.clear();
    this.sessions.clear();
    this.pairingTokens.clear();
  }
}
function upstreamPath(target, gate, base) {
  if (!target.startsWith(gate)) return;
  const suffix = target.slice(gate.length);
  if (suffix && suffix[0] !== "/" && suffix[0] !== "?") return;
  const path = suffix.split("?", 1)[0];
  const segments = path.replace(/%2e/ig, ".").replace(/%2f|%5c|\\/ig, "/");
  if (target.includes("#") || segments.startsWith("//") || /(?:^|\/)\.\.?(?:\/|$)/.test(segments)) return;
  return base + (path ? suffix : "/" + suffix);
}
function endToEnd(headers) {
  const result = { ...headers };
  for (const name of String(headers.connection ?? "").split(",")) delete result[name.trim().toLowerCase()];
  for (const name of [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade"
  ]) delete result[name];
  return result;
}
function reply(response, upstream) {
  const headers = endToEnd(upstream.headers);
  headers["referrer-policy"] = "no-referrer";
  try {
    response.writeHead(upstream.statusCode, headers);
  } catch {
    upstream.destroy();
    if (response.headersSent) response.destroy();
    else if (!response.destroyed) response.writeHead(502).end();
    return;
  }
  response.flushHeaders();
  upstream.on("error", () => response.destroy());
  upstream.pipe(response);
}
function rejectUpgrade(socket, status) {
  socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r
Connection: close\r
Content-Length: 0\r
\r
`);
}
function switchProtocols(client2, remote, response, clientHead, remoteHead) {
  const headers = endToEnd(response.headers);
  let handshake = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
  for (const [name, values] of Object.entries(headers)) {
    for (const value of [].concat(values)) handshake += `${name}: ${value}\r
`;
  }
  client2.write(handshake + "\r\n");
  if (clientHead.length) remote.write(clientHead);
  if (remoteHead.length) client2.write(remoteHead);
  remote.on("error", () => client2.destroy());
  client2.once("close", () => {
    if (!client2.readableEnded) remote.destroy();
  });
  remote.once("close", () => {
    if (!remote.readableEnded) client2.destroy();
  });
  client2.pipe(remote);
  remote.pipe(client2);
}
async function listenRelay(signal) {
  const sockets = /* @__PURE__ */ new Set();
  let target;
  function track(socket) {
    sockets.add(socket);
    socket.on("error", () => socket.destroy());
    socket.once("close", () => sockets.delete(socket));
  }
  function request(current, input, path, upgrade = false) {
    const headers = endToEnd(input.headers);
    delete headers.referer;
    headers.host = current.upstream.host;
    if (upgrade) {
      headers.connection = "Upgrade";
      headers.upgrade = "websocket";
    } else if (input.headers["transfer-encoding"]) {
      headers["transfer-encoding"] = input.headers["transfer-encoding"];
    }
    return https.request(current.upstream, {
      agent: current.agent,
      method: input.method,
      path,
      headers,
      signal: current.lifetime.signal
    });
  }
  const server = http.createServer((input, output) => {
    const current = target;
    const path = current && upstreamPath(input.url, current.gate, current.base);
    if (!path) {
      output.writeHead(403).end();
      return;
    }
    const outgoing = request(current, input, path);
    outgoing.on("error", () => {
      if (output.headersSent) output.destroy();
      else if (!output.destroyed) output.writeHead(502).end();
    });
    outgoing.on("response", (response) => reply(output, response));
    input.on("error", () => outgoing.destroy());
    output.once("close", () => {
      if (!output.writableFinished) outgoing.destroy();
    });
    input.pipe(outgoing);
  });
  server.on("upgrade", (input, client2, head) => {
    const current = target;
    const path = current && upstreamPath(input.url, current.gate, current.base);
    if (!path) return rejectUpgrade(client2, 403);
    if (input.method !== "GET" || input.headers.upgrade?.toLowerCase() !== "websocket") {
      return rejectUpgrade(client2, 400);
    }
    const outgoing = request(current, input, path, true);
    client2.once("close", () => outgoing.destroy());
    outgoing.on("error", () => {
      if (!client2.destroyed && !client2.writableEnded) rejectUpgrade(client2, 502);
    });
    outgoing.on("response", (response) => {
      if (client2.destroyed) {
        response.destroy();
        return;
      }
      const output = new http.ServerResponse(input);
      output.shouldKeepAlive = false;
      output.assignSocket(client2);
      output.once("finish", () => client2.end());
      reply(output, response);
    });
    outgoing.on("upgrade", (response, remote, remoteHead) => {
      if (client2.destroyed || response.headers.upgrade?.toLowerCase() !== "websocket") {
        remote.destroy();
        if (!client2.destroyed) rejectUpgrade(client2, 502);
        return;
      }
      track(remote);
      switchProtocols(client2, remote, response, head, remoteHead);
    });
    outgoing.end();
  });
  server.on("connection", track);
  function stopSockets() {
    target?.lifetime.abort();
    target?.agent.destroy();
    target = void 0;
    for (const socket of sockets) socket.destroy();
  }
  const close = () => {
    stopSockets();
    if (server.listening) server.close();
  };
  const attach = (upstream, agent, fingerprint) => {
    stopSockets();
    target = {
      upstream,
      agent,
      fingerprint,
      gate: "/" + node_crypto.randomBytes(32).toString("base64url"),
      base: upstream.pathname.replace(/\/+$/, ""),
      lifetime: new AbortController()
    };
  };
  try {
    signal.throwIfAborted();
    const ready = node_events.once(server, "listening", { signal });
    server.listen({ host: "127.0.0.1", port: 0 });
    await ready;
    const port = server.address().port;
    return {
      attach,
      retire: stopSockets,
      close,
      get active() {
        return Boolean(target);
      },
      uses: (fingerprint) => target?.fingerprint === fingerprint,
      get url() {
        return target ? `http://127.0.0.1:${port}${target.gate}` : void 0;
      }
    };
  } catch (error) {
    close();
    throw error;
  }
}
function relayAgent(options) {
  const agent = new https.Agent(options);
  const pending = /* @__PURE__ */ new Set();
  const { createConnection, destroy } = agent;
  agent.createConnection = function(...args) {
    const socket = createConnection.apply(this, args);
    if (socket) {
      pending.add(socket);
      socket.once("close", () => pending.delete(socket));
    }
    return socket;
  };
  agent.destroy = function() {
    for (const socket of pending) socket.destroy();
    pending.clear();
    destroy.call(this);
  };
  return agent;
}
async function certificate(path, passphrase, signal) {
  let pfx;
  try {
    if (!(await promises.stat(path)).isFile()) throw new Error();
    pfx = await promises.readFile(path, { signal });
  } catch {
    throw new ConnectionError("证书文件不可读取，请检查路径和访问权限。");
  }
  try {
    const { privateKey, certificate: certificate2, additionalCertificates } = node_crypto.parsePKCS12(pfx, { passphrase });
    const key = privateKey.export({ type: "pkcs8", format: "pem" });
    const cert = [certificate2, ...additionalCertificates].map((item) => item.toString()).join("\n");
    const fingerprint = node_crypto.createHash("sha256").update(pfx).digest("base64url");
    pfx.fill(0);
    return { fingerprint, secureContext: node_tls.createSecureContext({ key, cert }) };
  } catch {
    pfx.fill(0);
    throw new ConnectionError("无法打开 PKCS#12 文件，请检查证书并输入正确的证书口令。", "auth");
  }
}
function transport(agent, onStatus) {
  return async (url, init) => {
    const signal = init.signal;
    signal?.throwIfAborted();
    const request = https.request(url, {
      agent,
      method: init.method,
      headers: Object.fromEntries(init.headers),
      signal
    });
    let abort;
    try {
      const response = await new Promise((resolve, reject) => {
        if (signal) {
          abort = () => reject(signal.reason);
          signal.addEventListener("abort", abort, { once: true });
        }
        request.on("error", reject);
        request.once("response", resolve);
        request.end();
      });
      onStatus?.(response.statusCode);
      const chunks = [];
      let size = 0;
      for await (const chunk of response) {
        size += chunk.length;
        if (size > 1024 * 1024) throw new Error("oversized response");
        chunks.push(chunk);
      }
      return new Response(Buffer.concat(chunks), {
        status: response.statusCode,
        headers: { "content-type": response.headers["content-type"] ?? "" }
      });
    } finally {
      if (abort) signal?.removeEventListener("abort", abort);
      request.destroy();
    }
  };
}
async function redeem(upstream, code, agent, signal) {
  try {
    const session = await client.OpenCode.make({ baseUrl: upstream.href, fetch: transport(agent) }).server.connect({ code }, { signal: AbortSignal.any([signal, AbortSignal.timeout(5e3)]) });
    return session.token;
  } catch (error) {
    if (client.isUnauthorizedError(error)) {
      throw new ConnectionError("配对链接已过期或已被使用。", "auth");
    }
    throw new ConnectionError("无法访问配对链接，请检查网络和证书后重试。");
  }
}
async function probe(upstream, agent, authorization, signal) {
  let status;
  const api = client.OpenCode.make({
    baseUrl: upstream.href,
    headers: authorization ? { authorization } : void 0,
    fetch: transport(agent, (code) => {
      status = code;
    })
  });
  try {
    const info = await api.server.info({ signal: AbortSignal.any([signal, AbortSignal.timeout(3e4)]) });
    if (typeof info?.version !== "string" || !info.version) throw new Error("missing server version");
  } catch {
    if (status === 401 || status === 403) {
      throw new ConnectionError("远程服务器拒绝认证，请检查 OpenCode 密码及证书权限。", "auth");
    }
    if (status === 200) throw new ConnectionError("未收到有效的 OpenCode V2 服务器信息，请检查地址和路径前缀。");
    if (status) throw new ConnectionError(`连接测试返回 HTTP ${status}，请检查服务器地址及路径前缀。`);
    throw new ConnectionError("HTTPS 连接测试失败，请检查网络、代理、证书信任和主机名后重试。");
  }
}
async function probeRelay(config, credentials, signal) {
  const upstream = new URL(config.url);
  const { passphrase } = credentials;
  const { fingerprint, secureContext } = await certificate(config.certPath, passphrase, signal);
  let agent;
  try {
    agent = relayAgent({
      secureContext,
      rejectUnauthorized: true,
      keepAlive: true,
      proxyEnv: Object.fromEntries(
        ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"].filter((key) => process.env[key] !== void 0).map((key) => [key, process.env[key]])
      )
    });
    if (config.pairing) {
      config.pairing.token ??= await redeem(upstream, config.pairing.code, agent, signal);
      credentials.password = config.pairing.token;
      signal.throwIfAborted();
    }
    const authorization = credentials.password ? "Basic " + Buffer.from(`opencode:${credentials.password}`).toString("base64") : void 0;
    await probe(upstream, agent, authorization, signal);
    return {
      fingerprint,
      attach: (listener) => listener.attach(upstream, agent, fingerprint),
      discard: () => agent.destroy()
    };
  } catch (error) {
    agent?.destroy();
    throw error;
  }
}
const linuxKeyrings = /* @__PURE__ */ new Set(["gnome_libsecret", "kwallet", "kwallet5", "kwallet6"]);
function passphraseVault(storage, platform) {
  async function available() {
    try {
      if (platform === "linux") {
        return storage.isEncryptionAvailable() && linuxKeyrings.has(storage.getSelectedStorageBackend());
      }
      return (platform === "darwin" || platform === "win32") && await storage.isAsyncEncryptionAvailable();
    } catch {
      return false;
    }
  }
  return {
    available,
    async encrypt(passphrase) {
      try {
        if (await available()) {
          const bytes = platform === "linux" ? storage.encryptString(passphrase) : await storage.encryptStringAsync(passphrase);
          if (Buffer.isBuffer(bytes) && bytes.length) return bytes.toString("base64");
        }
      } catch {
      }
      throw new ConnectionError("无法安全地记住证书口令。请检查系统密钥库后重试。");
    },
    async decrypt(ciphertext) {
      try {
        if (await available()) {
          const bytes = Buffer.from(ciphertext, "base64");
          if (bytes.length && bytes.toString("base64") === ciphertext) {
            const value = platform === "linux" ? { result: storage.decryptString(bytes), shouldReEncrypt: false } : await storage.decryptStringAsync(bytes);
            if (!value.isTemporarilyUnavailable && typeof value.result === "string") return value;
          }
        }
      } catch {
      }
      throw new ConnectionError("无法解锁已记住的证书口令。请重试或重新输入；原密文仍保留。", "auth");
    }
  };
}
function main(ctx) {
  const vault = passphraseVault(electron.safeStorage, process.platform);
  const connections = new Connections({
    store: ctx.storage.store("servers", { schema: records, initial: [] }),
    vault,
    open: probeRelay,
    listen: listenRelay,
    changed: () => provider.changed()
  });
  const provider = ctx.provide(Mtls, {
    state: () => ({ servers: connections.snapshot() }),
    async pick(_, caller) {
      const parent = ctx.windows.get(caller.window);
      if (!parent) return null;
      const result = await electron.dialog.showOpenDialog(parent, {
        title: "选择 mTLS 客户端证书",
        properties: ["openFile"],
        filters: [{ name: "PKCS#12", extensions: ["p12", "pfx"] }]
      });
      return result.canceled ? null : result.filePaths[0] ?? null;
    },
    save: (input, caller) => connections.save(input, caller.signal),
    reconnect: ({ id: id2, force }, caller) => connections.reconnect(id2, caller.signal, force),
    forget: ({ id: id2 }, caller) => connections.forget(id2, caller.signal),
    remove: ({ id: id2 }, caller) => connections.remove(id2, caller.signal)
  });
  ctx.onCleanup(() => connections.close());
  void connections.restore();
}
var _tmpl$ = /* @__PURE__ */ web.template(`<div style=display:grid;gap:12px><div></div><div style=display:flex;flex-wrap:wrap;align-items:center;gap:4px;font-size:13px><span style=color:var(--text-weak)>`), _tmpl$2 = /* @__PURE__ */ web.template(`<p style=margin:0;color:var(--text-weak)>在服务器所在电脑上运行 opencode service get password 即可查看。`), _tmpl$3 = /* @__PURE__ */ web.template(`<p role=alert>`);
function message(error) {
  return error instanceof Error ? error.message : "操作失败，请重试。";
}
function ConnectionDialog(props) {
  const ui = props.ctx.ui;
  const initial = props.item;
  const [name, setName] = solidJs.createSignal();
  const [method, setMethod] = solidJs.createSignal(initial ? "password" : "link");
  const [link, setLink] = solidJs.createSignal("");
  const [url, setUrl] = solidJs.createSignal(initial?.url ?? "");
  const [certPath, setCertPath] = solidJs.createSignal();
  const currentCert = () => certPath() ?? initial?.certPath ?? "";
  const [passphrase, setPassphrase] = solidJs.createSignal();
  const [password, setPassword] = solidJs.createSignal();
  const remembered = initial?.remembered ?? false;
  const [busy, setBusy] = solidJs.createSignal(false);
  const [error, setError] = solidJs.createSignal(props.detail || initial?.detail);
  const target = () => (method() === "link" ? link() : url()).trim();
  const controller = new AbortController();
  const options = {
    signal: controller.signal
  };
  solidJs.onCleanup(() => {
    controller.abort();
    props.finish(false);
  });
  async function pick() {
    setBusy(true);
    try {
      const path = await props.api.pick(options);
      if (path) {
        setCertPath(path);
        setError("");
      }
    } catch (cause) {
      setError(message(cause));
    } finally {
      setBusy(false);
    }
  }
  async function save() {
    if (busy() || !currentCert()) return;
    const value = target();
    if (!value) return;
    setBusy(true);
    setError("");
    try {
      await props.api.save({
        ...initial && {
          id: initial.id
        },
        ...name() !== void 0 && {
          name: name()
        },
        url: value,
        ...certPath() !== void 0 && {
          certPath: certPath()
        },
        ...passphrase() !== void 0 && {
          passphrase: passphrase()
        },
        ...password() !== void 0 && {
          password: password()
        }
      }, options);
      props.finish(true);
      props.dialog.close();
    } catch (cause) {
      setError(message(cause));
    } finally {
      setBusy(false);
    }
  }
  return web.createComponent(ui.Dialog, {
    title: initial ? "编辑 mTLS 服务器" : "添加 mTLS 服务器",
    get footer() {
      return [web.createComponent(ui.Button, {
        get onClick() {
          return props.dialog.close;
        },
        children: "取消"
      }), web.createComponent(ui.Button, {
        variant: "contrast",
        get busy() {
          return busy();
        },
        get disabled() {
          return !currentCert() || !target();
        },
        onClick: save,
        children: "保存"
      })];
    },
    get children() {
      var _el$ = _tmpl$(), _el$2 = _el$.firstChild, _el$3 = _el$2.nextSibling, _el$4 = _el$3.firstChild;
      web.insert(_el$, web.createComponent(ui.TextInput, {
        label: "服务器名称（可选）",
        placeholder: "Localhost",
        get value() {
          return name() ?? initial?.name ?? "";
        },
        onInput: setName,
        get disabled() {
          return busy();
        }
      }), _el$2);
      web.insert(_el$, web.createComponent(solidJs.Show, {
        get when() {
          return method() === "link";
        },
        get fallback() {
          return [web.createComponent(ui.TextInput, {
            label: "服务器 URL",
            type: "url",
            placeholder: "https://localhost:4096",
            get value() {
              return url();
            },
            onInput: setUrl,
            autofocus: true,
            get disabled() {
              return busy();
            }
          }), web.createComponent(ui.TextInput, {
            label: "密码（可选）",
            type: "password",
            get value() {
              return password() ?? "";
            },
            onInput: setPassword,
            get placeholder() {
              return password() === void 0 && initial?.hasPassword ? "••••••••" : "密码";
            },
            onSubmit: save,
            get disabled() {
              return busy();
            }
          }), _tmpl$2()];
        },
        get children() {
          return web.createComponent(ui.TextInput, {
            label: "配对链接",
            type: "url",
            placeholder: "https://192.168.1.2:4096/auth/connect/…",
            get value() {
              return link();
            },
            onInput: setLink,
            autofocus: true,
            get disabled() {
              return busy();
            },
            onSubmit: save
          });
        }
      }), _el$2);
      web.insert(_el$2, web.createComponent(ui.TextInput, {
        label: "mTLS 客户端证书",
        get value() {
          return currentCert();
        },
        placeholder: ".p12 / .pfx",
        disabled: true,
        onInput: () => {
        }
      }), null);
      web.insert(_el$2, web.createComponent(ui.Button, {
        get disabled() {
          return busy();
        },
        onClick: pick,
        children: "选择文件…"
      }), null);
      web.insert(_el$, web.createComponent(ui.TextInput, {
        label: "证书口令",
        type: "password",
        get value() {
          return passphrase() ?? "";
        },
        onInput: setPassphrase,
        get placeholder() {
          return remembered && passphrase() === void 0 ? "••••••••" : "证书口令（可选）";
        },
        get disabled() {
          return busy();
        }
      }), _el$3);
      web.insert(_el$4, () => method() === "link" ? "没有配对链接？" : "有配对链接？");
      web.insert(_el$3, web.createComponent(ui.Button, {
        variant: "ghost-muted",
        size: "small",
        get disabled() {
          return busy();
        },
        onClick: () => {
          setMethod(method() === "link" ? "password" : "link");
          setError("");
        },
        get children() {
          return method() === "link" ? "使用密码" : "使用配对链接";
        }
      }), null);
      web.insert(_el$, web.createComponent(solidJs.Show, {
        get when() {
          return error();
        },
        children: (text) => (() => {
          var _el$6 = _tmpl$3();
          web.insert(_el$6, text);
          return _el$6;
        })()
      }), null);
      return _el$;
    }
  });
}
function setup(ctx) {
  if (ctx.app.platform !== "desktop") return;
  const api = ctx.main(Mtls);
  const ui = ctx.ui;
  const item = (id2) => api.state()?.servers.find((entry) => entry.id === id2);
  const notify = (error) => ctx.toast.show({
    variant: "error",
    title: message(error)
  });
  function edit(id2, detail) {
    const current = id2 ? item(id2) : void 0;
    if (id2 && !current) return Promise.resolve(false);
    return new Promise((finish) => ctx.dialogs.open((dialog) => web.createComponent(ConnectionDialog, {
      ctx,
      api,
      get item() {
        return current && {
          ...current
        };
      },
      detail,
      dialog,
      finish
    })));
  }
  async function retry(id2) {
    try {
      await api.reconnect({
        id: id2,
        force: true
      }, {
        signal: ctx.signal
      });
      return true;
    } catch (error) {
      return !ctx.signal.aborted && edit(id2, message(error));
    }
  }
  function row(id2, host) {
    const current = () => item(id2);
    const health = () => host.health();
    const detail = () => {
      if (current()?.detail) return current().detail;
      if (current()?.state === "starting") return "正在测试 mTLS 连接…";
      if (health()?.incompatible) return "远程 OpenCode 版本不兼容。";
      if (health()?.healthy === false && !health().checking) return "健康检查未通过，可重试或编辑连接。";
      return current()?.url;
    };
    return web.createComponent(ui.SettingsRow, {
      get title() {
        return current()?.name;
      },
      get description() {
        return detail();
      },
      get children() {
        return [web.createComponent(host.Indicator, {
          get health() {
            return health();
          },
          get connecting() {
            return current()?.state === "starting";
          },
          get auth() {
            return current()?.state === "auth";
          }
        }), web.createComponent(ui.Menu, {
          label: "mTLS 服务器操作",
          get items() {
            return [{
              label: "重试连接",
              onSelect: () => void retry(id2)
            }, {
              label: "编辑连接",
              onSelect: () => void edit(id2)
            }, {
              label: "清除证书口令",
              disabled: !current()?.remembered,
              onSelect: () => void api.forget({
                id: id2
              }).catch(notify)
            }, {
              label: "删除服务器",
              onSelect: () => void host.remove().catch(notify)
            }];
          }
        })];
      }
    });
  }
  ctx.add(gui$1.Server, () => {
    const state = api.state();
    return {
      ready: state !== void 0,
      entries: (state?.servers ?? []).map(({
        id: id2,
        name,
        state: state2,
        http: http2
      }) => ({
        id: id2,
        name,
        state: state2,
        http: http2,
        label: "mTLS",
        reconnect: (signal) => api.reconnect({
          id: id2
        }, {
          signal
        }),
        connect: () => item(id2)?.state === "auth" ? edit(id2) : retry(id2),
        remove: () => api.remove({
          id: id2
        }),
        row: (host) => row(id2, host),
        cover: () => web.createComponent(ui.SettingsRow, {
          get title() {
            return item(id2)?.name;
          },
          get description() {
            return item(id2)?.detail || "正在连接 mTLS 服务器…";
          },
          get children() {
            return web.createComponent(ui.Button, {
              get disabled() {
                return item(id2)?.state === "starting";
              },
              onClick: () => void retry(id2),
              children: "重试连接"
            });
          }
        })
      }))
    };
  });
  ctx.add(gui$1.MenuItem, {
    menu: "server.add",
    id: "add",
    title: "添加 mTLS 服务器",
    run: () => void edit()
  });
}
const gui = gui$1.Plugin.define({
  setup,
  main
});
exports.default = gui;
