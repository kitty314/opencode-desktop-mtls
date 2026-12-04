**优先处理的是服务端证书信任范围。** 当前实现可能信任宿主原本不信任的 CA。回环监听本身做得较好：只绑定 `127.0.0.1`，HTTP 和 WebSocket 都在联系上游前校验 32 字节随机凭据。没有发现仅凭知道端口就能借用客户端证书的路径。

只读检查了提交 `41a2f42` 的源码、发布包 `dist/gui-experimental.cjs` 和测试，并对照了官方 OpenCode Desktop v2.4.4。主要发现如下。

| 优先级 | 发现与影响 | 最小处理 |
|---|---|---|
| **高影响，有前提** | **客户端 PFX 会扩大服务端信任范围。** `src/relay.js:100–106` 同时传入 `pfx` 和 `ca`。该版 Electron 使用的 [Node 实现](https://github.com/nodejs/node/blob/v24.22.0/src/crypto/crypto_context.cc#L2362-L2368) 会把 PFX 附带的额外证书加入该 TLS 上下文的信任库。正常签发的 PFX 也可能附带根 CA。如果攻击者能取得由该 CA 签发、匹配目标主机名的服务端证书，并能介入网络，就可能冒充上游、收到请求和 OpenCode 凭据。主机名校验仍然有效，客户端私钥不会因此被导出。 | 若要求**只信任宿主 CA**，应分开装载客户端证书链、私钥和服务端信任根；仅再设置一次 `ca` 无效。若产品本来就接受 PFX 附带的 CA，则应更正 `README.md:31`。现有测试生成的 PFX 不含附加 CA，未覆盖这个差别。 |
| **中** | **正式请求可以被重定向带出 mTLS 通道。** `src/forward.js:26–32` 原样返回上游的 `Location`。Node 代理本身不跟跳，但 Desktop 使用浏览器 `fetch`，会按浏览器策略跟随；允许跟随时，`307/308` 还可能把原请求体发给另一地址。跨源跳转通常会移除 `Authorization`，不能据此断言密码也会泄露。 | 若 API 不需要跳转，在代理响应处拒绝带 `Location` 的重定向即可。需要兼容时，只把同一上游、同一路径前缀内的目标映射回本机端点。官方[远程文件预览](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/gui-plugins/src/browser/remote-preview.ts#L28-L35)同样禁止自动跟跳。 |
| **中，有前提** | **不同远端可能共享本机 Cookie 的作用域。** `src/forward.js:18–44、68–81` 透传 `Cookie` 和 `Set-Cookie`，WebSocket 握手也走这套逻辑。所有远端在浏览器侧都是 `127.0.0.1`，而 Cookie 不按端口隔离。若 Electron 会话随请求附带了匹配的 Cookie，它就会被转发给远端；反向写入是否成功取决于浏览器的凭据和 SameSite 策略。 | 当前功能使用 Basic 和终端票据，不依赖 Cookie。请求移除 `Cookie`，响应及升级握手移除 `Set-Cookie`，无需自建 Cookie 管理。 |
| **中，可用性** | **异常上游响应能把错误抛到 Electron 主进程。** `src/forward.js:26–32、90–95、120–124` 直接把上游状态交给 `writeHead()`。Node 收包解析器能接受部分 `writeHead()` 拒绝的状态值；这里抛出的是同步异常，现有 `outgoing.on("error")` 接不住。受控上游可让故障超出单个请求。 | 在共用的 `reply()` 边界处理写响应头失败，销毁上游响应，并向当前请求返回 `502` 或关闭连接。不需要另写 HTTP 校验器。 |
| **条件性凭据暴露** | **本机转发凭据确实会进入宿主控制台。** `src/forward.js:147–150` 把凭据放在 URL 路径中；[官方宿主](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/client.tsx#L138-L143)在事件流断开时记录完整 `transport.url`。能读取该诊断信息、又能访问本机回环的进程，在端点有效期间可以借用 mTLS 通道。远端另设的 OpenCode 密码仍然有效。没有证据表明普通网页能直接读取这个日志。 | 宿主侧最小修复是诊断只记录 `URL.origin`。插件已经移除 `Referer`，但这保护不到宿主自己写的日志。 |

**凭据存储属于已知取舍。** `src/connections.js:151–159` 明文保存 OpenCode 密码或配对 token；只读窃取 SQLite 就能得到它们，但不能仅凭数据库得到 PFX 私钥。证书口令已经使用 Electron `safeStorage`。这一点与 README 描述一致，应和远程认证绕过区分。

现有的 `Server`、`Ipc`、`ctx.storage`、`https.Agent` 和终端票据流程都值得保留。上述代理修复可集中在转发边界，不需要维护 OpenCode API 路径白名单，也不需要绑定更多宿主私有接口。

**验证：19 项测试通过，0 失败。** 环境未提供 OpenSSL 或测试证书目录，真实 mTLS、WebSocket 和 CONNECT 代理集成测试组已跳过。工作区无文件修改。