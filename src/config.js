import { isAbsolute } from "node:path"

// Only these messages cross IPC. System, proxy and TLS errors may contain credentials.
export class ConnectionError extends Error {
  constructor(message, state = "failed") {
    super(message)
    this.state = state
  }
}

export function publicError(error) {
  return error instanceof ConnectionError ? error : new ConnectionError("连接操作失败，请重试。")
}

const CODE = /^[A-Za-z0-9_-]+$/

export function serverAddress(input) {
  const address = input.trim()
  let url
  try {
    url = new URL(address)
  } catch {
    throw new ConnectionError("请输入有效的 HTTPS 服务器地址。")
  }
  // A pairing link names a one-time code, not an API path. Strip the route
  // before probing so `/api/info` is appended to the server, not the link.
  const match = /(?:^|\/)auth\/connect\/([^/]+)$/.exec(url.pathname)
  const pairing = match && CODE.test(match[1]) ? match[1] : undefined
  if (pairing) {
    const route = `/auth/connect/${pairing}`
    url.pathname = url.pathname.slice(0, -route.length) || "/"
  }
  if (!/^https:\/\//i.test(url.href) || url.protocol !== "https:" || url.username || url.password ||
    /[?#\\]/.test(address)) {
    throw new ConnectionError("服务器地址必须是 HTTPS，可包含路径，但不能包含凭据、查询参数或片段。")
  }
  return {
    url: url.href.replace(/\/+$/, ""),
    host: url.host,
    ...(pairing && { pairing: { code: pairing } }),
  }
}

export function configuration(input) {
  const target = serverAddress(input.url)
  if (typeof input.certPath !== "string" || !isAbsolute(input.certPath) || !/\.(p12|pfx)$/i.test(input.certPath)) {
    throw new ConnectionError("请选择 .p12 或 .pfx 客户端证书文件。")
  }
  return {
    name: (input.name ?? "").trim() || target.host,
    url: target.url,
    certPath: input.certPath,
    ...(target.pairing && { pairing: target.pairing }),
  }
}
