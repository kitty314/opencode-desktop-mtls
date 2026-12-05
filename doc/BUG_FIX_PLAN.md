# OpenCode Desktop mTLS 修复计划

依据 [BUG.md](doc/BUG.md) 对照 OpenCode Desktop v2.4.4 的两次审查，汇总 14 项问题。重要性沿用原报告；原报告未定级的条目按影响给出建议等级。末行单列 1 项已知的凭据存储取舍。

| 重要性 | 发现与影响 | AI意见 | 用户意见 |
|---|---|---|---|
| 高（有前提） | **客户端 PFX 扩大服务端证书的信任范围。** [TLS 配置](src/relay.js#L99-L106)会让 PFX 附带的 CA 进入服务端信任库。若网络被介入，且对方持有该 CA 签发、匹配目标主机名的证书，请求和远端凭据可能交给错误的上游。 | 按 [README 的信任约定](README.md#L31)，分开装载客户端证书链、私钥和服务端信任根；仅重设 `ca` 不够。用含附加 CA 的 PFX 验证宿主不信任的服务端仍被拒绝。若产品有意信任该 CA，应明确更新约定。 | |
| 中高（本机端口被复用） | **旧端口可能收到远端凭据。** [插件替换监听](src/connections.js#L167-L170)后，Desktop [已排队的请求](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/request-queue.ts#L108-L147)仍带有旧 URL 和认证头。若该端口被其他本机进程接手，迟到的请求可能泄露 OpenCode 密码、配对 token 或正文。 | 在宿主撤销或替换端点时，取消属于旧端点的排队请求。尤其不要把旧写请求自动重发给新端点。 | |
| 中（跨服务器或租户） | **更换上游仍沿用旧服务器身份。** [编辑时保留服务器 ID](src/connections.js#L76-L82)，[Desktop 按此 ID 保留标签页和输入框](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/plugin/servers.tsx#L121-L149)。旧标签中的操作可能发往新环境；若项目 ID 相同，还可能沿用原项目的自动批准设置。 | 改名、续证保留 ID；切换到其他服务器或租户时创建新条目，让旧标签和项目授权仍属于原服务器。 | |
| 中 | **重定向可能把正式请求带出 mTLS 通道。** [转发器透传 `Location`](src/forward.js#L26-L32)。若浏览器跟随跳转，`307/308` 可能将原请求体发往另一地址；跨源跳转通常会移除 `Authorization`。 | API 无需跳转时拒绝带 `Location` 的重定向；必须兼容时，仅将同一上游、同一路径前缀内的目标映射回本机端点。 | |
| 中（取决于浏览器凭据策略） | **不同远端共享回环主机的 Cookie 作用域。** Cookie 不按端口隔离；[HTTP 和 WebSocket 转发](src/forward.js#L18-L44)会透传浏览器附带的 `Cookie`，也会把上游的 `Set-Cookie` 返回浏览器，可能造成跨远端读写。 | HTTP 请求与 WebSocket 握手统一移除 `Cookie`，普通响应和升级响应统一移除 `Set-Cookie`。现有 Basic 认证和终端票据无需 Cookie。 | |
| 中（主进程可用性） | **异常上游状态可能让单次请求的错误抛到 Electron 主进程。** Node 能解析部分 `writeHead()` 不接受的状态值；[写响应头](src/forward.js#L26-L32)时的同步异常不会由出站请求的 `error` 监听器捕获。 | 在共用的 `reply()` 中处理写头失败并销毁上游响应。尚未发头时返回 `502`，否则关闭当前连接；同时覆盖普通 HTTP 和被拒绝的 WebSocket 升级。 | |
| 中（需读取宿主日志并能访问回环） | **本机转发凭据进入宿主控制台。** [Desktop 在事件流断开时记录完整 URL](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/client.tsx#L138-L143)，其中的路径就是临时凭据。端点有效时可据此借用 mTLS 通道；远端单独设置的认证仍有效。 | 宿主诊断只记录 `URL.origin`，省略路径和查询参数。仅在转发器移除 `Referer` 无法消除这份日志。 | |
| 中（仅开启底层 HTTPS 调试时） | **证书口令和环境变量可能进入调试日志。** [Agent 接收明文 `passphrase` 和整个 `process.env`](src/relay.js#L99-L106)，该版 [Node 的 HTTPS 调试日志会输出连接选项](https://github.com/nodejs/node/blob/v24.22.0/lib/https.js#L345-L369)。此调试默认关闭。 | 将已解锁的 `SecureContext` 交给 Agent，代理配置只传实际需要的环境变量；验证采集的调试日志不含证书口令及无关环境变量。 | |
| 中（持久化） | **删除服务器或清除证书口令可能显示成功，却未落盘。** [插件以 `store.set()` 返回作为成功依据](src/connections.js#L62-L74)，而宿主会[在 SQLite 写失败后排队重试](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/desktop/src/main/storage/write-behind-machine.ts#L164-L179)。若成功写入前进程退出，重启后旧记录或口令密文可能重新出现。 | 由宿主提供可确认的提交结果，再向用户确认删除或清除成功。验证应覆盖写入已入队但刷盘失败的情形，不能只模拟 `store.set()` 同步抛错。 | |
| 中（多窗口编辑） | **旧编辑窗口可能撤销另一窗口的换证。** [表单每次提交完整地址和证书路径](src/window.jsx#L52-L64)。一个窗口换证后，另一旧窗口只改名称也可能写回旧证书路径；按 ID 排队无法识别过期表单。 | 只提交实际修改的字段并合并到最新记录；若继续提交完整表单，则在保存时核对记录版本，遇到冲突提示重新载入。 | |
| 中（配对恢复） | **一次性配对码可能在保存失败前已被消耗。** [兑换之后才探测上游](src/relay.js#L107-L116)，随后才[加密口令并保存](src/connections.js#L137-L159)。后续任一步失败，都可能导致没有新记录，原链接也无法重试。 | 将可前置的本地检查移到兑换前。兑换成功后，在主进程内为当前对话框临时保留 token，仅供同一上游重试；保存成功或取消时清理临时副本。 | |
| 中（删除受阻） | **取消保存后仍可能无法删除连接。** [同一条目的操作等待前一任务结束](src/connections.js#L46-L58)。取消会[关闭候选转发器](src/connections.js#L137-L165)，但未返回的系统密钥库调用仍占着队列，旧记录和旧监听因而持续有效。 | 取消时释放该条目的队列，让删除可以立即执行；丢弃迟到的密钥库结果，防止已取消的保存写回记录或重新发布监听。 | |
| 中（代理可用性） | **CONNECT 建连不一定在标称时限内结束。** [探测依赖 `AbortSignal`](src/relay.js#L27-L37)，而该版 [Node 为隧道建立单独处理 `timeout`](https://github.com/nodejs/node/blob/v24.22.0/lib/https.js#L317-L333)。代理迟迟不完成 CONNECT 时，配对或探测可能超过 5 秒或 15 秒，并阻塞同条目的后续操作。 | 为隧道建立设置明确时限，超时后释放连接和等待任务。时限仅覆盖建连阶段，不限制已建立的 SSE 或终端会话时长。 | |
| 中（非 ASCII 密码兼容性） | **探测与正式请求的 Basic 认证编码不一致。** [插件使用 UTF-8](src/relay.js#L113-L116)，[Desktop 使用 `btoa`](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/app/src/runtime/server/api.ts#L5-L7)。重音字符可能产生不同认证头，中文则会使 `btoa` 抛错，导致探测成功后仍无法使用。 | 统一两端的编码规则。宿主修复前，插件应在保存前提示不兼容的密码，避免将无法使用的端点标为就绪。 | |
| 已知取舍（非缺陷） | **OpenCode 密码或配对 token 按设计明文保存。** 能读取桌面 SQLite 的进程可以取得这些远端凭据。证书口令由 `safeStorage` 加密，数据库中不含 PFX 私钥。 | 保留 [README 中的说明](README.md#L23-L30)。若产品要求抵御数据库被单独复制，再评估使用 `safeStorage` 并迁移已有的远端凭据。 | |
