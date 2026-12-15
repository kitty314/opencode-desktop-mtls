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

排除附件已列的问题，**最值得先修的是两处隔离问题：旧的本机端口仍可能收到远端凭据；编辑服务器地址后，新的远端会继承旧服务器在 Desktop 中的身份。** 检查的是当前提交 `b7e20fb`，并对照了 OpenCode Desktop `v2.4.4`。

### 安全边界

| 优先级 | 发现与影响 | 建议 |
|---|---|---|
| **中高，有本机进程参与** | **旧端口可能收到 OpenCode 密码或配对 token。** 插件替换连接时[先关闭旧监听，再通知窗口](src/connections.js#L167-L170)。Desktop [切换端点时保留请求队列](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/client.tsx#L239-L275)，而[排队时已生成包含旧 URL 和认证头的 `Request`](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/request-queue.ts#L108-L147)。如果旧端口被另一个本机进程接手，且仍有排队请求发出，接手者可能收到认证头和请求正文。这个条件不依赖控制台日志。 | 宿主在端点失效或替换时取消旧端点的排队请求，不把旧写请求自动重发到新端点。 |
| **中，跨服务器或租户时** | **更换上游仍复用原服务器 ID。** [保存逻辑](src/connections.js#L76-L82)保留 `id`；[宿主按 `插件名:id` 保留连接、标签页和输入框](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/plugin/servers.tsx#L121-L149)。因此把测试环境改成生产环境后，旧标签里的后续操作可能发往生产环境；若两端项目 ID 相同，原有的[项目级自动批准设置](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/session/requests/auto-approve.ts#L23-L30)也可能沿用。 | 改名或续证保留 ID；更换到不同上游或租户时创建新条目。 |
| **中，仅开启底层调试时** | **HTTPS 调试信息可包含明文证书口令。** [插件把 `passphrase` 和整个 `process.env` 传给 Agent](src/relay.js#L99-L106)，而该版 [Node 会在 HTTPS 调试日志中输出连接选项](https://github.com/nodejs/node/blob/v24.22.0/lib/https.js#L345-L369)。采集这类日志时，暴露范围可能还包括环境变量中的秘密。默认不开启。 | 将已解锁的 `SecureContext` 交给 Agent，仅传代理所需的环境变量。 |

### 状态与恢复逻辑

| 发现 | 影响与修复方向 |
|---|---|
| **删除服务器或清除口令可以显示成功，却未落盘。** [插件](src/connections.js#L62-L74)以 `store.set()` 是否抛错判断成功；真实 Desktop 对 SQLite 刷盘错误会[记录日志](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/desktop/src/main/storage/index.ts#L22-L26)并[排队重试](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/desktop/src/main/storage/write-behind-machine.ts#L164-L179)。 | 如果重试成功前进程退出，下次启动可能恢复已删除的服务器或口令密文。现有“磁盘满”测试用的是直接抛错的替身。要保证删除结果，需要宿主提供可确认提交的写入结果。 |
| **一次性配对码在本地保存完成前就已消耗。** [兑换之后才探测上游](src/relay.js#L107-L124)，随后才[加密口令并写记录](src/connections.js#L137-L162)。 | 密钥库锁定、探测短暂失败或保存报错，都可能造成“没有新记录，原链接也无法重试”。可前置本地检查，并让当前对话框在同一上游重试时临时复用已兑换的 token。 |
| **旧编辑窗口可以撤销另一窗口的换证。** [表单提交完整地址和证书路径](src/window.jsx#L52-L64)，主进程只检查 ID 仍存在。 | 已用内存状态验证：一个窗口换证后，另一个先前打开的窗口只改名称，也会把证书路径改回旧值。按 ID 排队不能发现过期表单；可只提交修改过的字段，或保存时核对记录版本。 |
| **取消保存后，删除仍可能被密钥库提示阻塞。** [同一 ID 的操作等待前一个 Promise 结束](src/connections.js#L46-L58)；取消只[关闭候选转发器](src/connections.js#L137-L165)，不会结束等待中的系统密钥库调用。 | 已用内存状态验证：取消后再删除，旧记录和旧监听都保留到密钥库返回。应让取消释放该条目的队列，同时丢弃迟到的密钥库结果。 |
| **CONNECT 建连阶段的超时不可靠。** [探测只传 `AbortSignal`](src/relay.js#L27-L37)；该版 [Node 在代理隧道建好前不会把 socket 交给请求](https://github.com/nodejs/node/blob/v24.22.0/lib/_http_agent.js#L464-L488)，[隧道另用 `timeout` 设置时限](https://github.com/nodejs/node/blob/v24.22.0/lib/https.js#L317-L333)。 | 代理迟迟不完成 CONNECT 时，界面可能超过标称的 5 秒或 15 秒仍在等待，并堵住同条目的后续操作。应单独限制建连阶段，避免给正常 SSE 或终端会话设置总时限。 |
| **非 ASCII 密码在探测和正式请求中编码不同。** [插件用 UTF-8](src/relay.js#L113-L116)，[Desktop 用 `btoa`](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/api.ts#L5-L7)。 | 已核对：带重音字符时两边产生不同认证头，中文会让 `btoa` 抛出 `InvalidCharacterError`。应统一编码；宿主修复前，插件应在保存前明确提示不兼容的密码。 |

**验证范围：**运行了 19 项不需生成证书的现有测试，全部通过；另外核对了上述多窗口、取消和字符编码行为。未运行真实 Electron 或依赖临时证书的传输集成组，工作区无修改。

> **v2.5.1 复核（2026-12-10）：** 已用官方 `v2.5.1` SDK 加载现有 `dist/gui-experimental.cjs`，51 项测试全部通过；重定向与 Cookie 两项驳回理由未变。本文审查基线仍为 `v2.4.4`。
