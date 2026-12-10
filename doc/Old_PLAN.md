# OpenCode Desktop mTLS 插件计划

## 目标

让 OpenCode Desktop V2 连接要求 mTLS 的远程 OpenCode Server。用户选择一个包含客户端证书和私钥的 `.p12` / `.pfx` 文件，继续使用 OpenCode 原有的会话、流式输出和终端界面。首版直接读取证书文件，无需导入系统证书库或修改 OpenCode 源码。

```text
设置 → 服务器 → 添加服务器 → 添加 mTLS 服务器

服务器地址       https://code.example.com/opencode
mTLS 客户端证书  /Users/me/certs/work.p12  [选择文件…]
证书口令         ••••••••
OpenCode 密码    ••••••••

                                    [保存]
```

证书文件需要解密时输入口令。证书口令始终经 `safeStorage` 保存；窗口不回填明文，已保存的值显示为点号占位。

## 接入方式

采用[官方 GUI 插件模板](https://opencode.ai/docs/build/plugins/gui/)：用 `@opencode/plugin/gui/vite` 构建 `./gui-experimental`，由桌面端全局 `opencode.json(c)` 加载。

- **窗口 `setup()`**：通过 `server.add` 增加「添加 mTLS 服务器」，用官方对话框和表单组件实现添加与编辑。通过 `Server` 注册插件自己的连接条目，沿用宿主的服务器列表、健康检查和重连。参考[官方 SSH 插件的接入方式](https://github.com/anomalyco/opencode/blob/v2.4.4/packages/gui-plugins/src/ssh/renderer.tsx#L141-L183)；现有 HTTP 连接弹窗没有插入字段的扩展点。
- **主进程 `main()`**：通过官方 IPC 接收操作，用 Electron `dialog.showOpenDialog` 选择文件。主进程负责读取证书文件、处理私钥及加解密口令。连接配置持久化服务器 ID、显示名称、远程 URL、证书文件路径和 OpenCode 密码。OpenCode 密码与官方 HTTP 连接一样随服务器记录明文写入桌面 SQLite，用于重启恢复；证书口令始终按 `safeStorage` 规则保存为密文。
- **传输**：主进程启动受保护的回环转发端点，把本机 URL 交给 `ServerEntry.http`。宿主继续使用自己的客户端，插件不复制 OpenCode API 调用或会话逻辑。

```text
OpenCode Desktop → 127.0.0.1:<临时端口> → HTTPS / WSS + mTLS → 远程网关
```

## 证书口令

- 保存时先验证口令能打开所选证书，再由主进程用 Electron [`safeStorage`](https://www.electronjs.org/docs/latest/api/safe-storage) 加密。将返回的密文编码为 Base64，随对应服务器记录写入 `ctx.storage`。口令明文和私钥不写入配置或日志；窗口只读取「已记住」状态，编辑时显示点号占位，不回填明文。
- macOS 和 Windows 用 `encryptStringAsync` / `decryptStringAsync`，由系统保护 Electron 的应用密钥。Linux 仅在确认使用可用的系统密钥库时保存；可用 `getSelectedStorageBackend()` 和 `isEncryptionAvailable()` 检查同步接口对应的后端。遇到 `basic_text` 或无法确认后端时直接报错，不再提供仅本次使用的降级选项。`ctx.storage` 的命名空间只隔离记录，`safeStorage` 仍使用应用级密钥。
- 重启或重连时，主进程按服务器记录解密口令并打开证书。密钥库暂时不可用、密文无法解密或口令无法打开证书时，提示重试或重新输入，不自动抹掉已保存的密文。异步解密返回 `shouldReEncrypt` 时，验证口令后再用当前密钥加密并替换密文。
- 点击「清除证书口令」或删除服务器时，移除该记录的口令密文。更换证书时优先复用已记住的口令；新证书需要不同口令时，输入新值并替换密文。加密或保存失败时保留原记录。

## 转发规则

- 用 Node 内置 `https.Agent` 的 `pfx` 和 `passphrase` 处理客户端证书与 TLS 握手。保持服务端证书及主机名校验，复用桌面主进程现有的 CA 信任配置。
- 每条连接只转发到配置好的 HTTPS 上游。只监听 `127.0.0.1`，使用每次启动重新生成的本机访问凭据；HTTP 和 WebSocket 共用访问校验。优先验证利用宿主支持的 URL 路径前缀实现凭据的方式。凭据不转发给上游，不持久化。
- `request` 统一转发 HTTP 请求和响应。保留方法、路径、查询参数和请求体，按固定上游地址处理 `Host`，保留上游配置的路径前缀。SSE 和文件响应直接流式转发。
- `upgrade` 统一转发 WebSocket 握手和双向数据，供远程终端使用。保留宿主生成的终端票据和远程 OpenCode 自身的认证。
- 插件不维护 API 路径表。健康检查交给宿主；API 路径改名或新增时，两条转发入口无需修改。分支只用于连接建立、协议升级、访问校验和错误处理。
- 显式使用 `proxyEnv: process.env`，跟随桌面主进程的 `HTTPS_PROXY` / `NO_PROXY`。企业代理通过 CONNECT 透传 TLS；首版不解析操作系统代理或 PAC。
- 保存前验证新连接。配置更新失败时保留旧连接；成功后释放旧监听端口、活动连接和 Agent。证书文件不可用或远程认证失败时，在服务器条目上显示可重试的错误。

如果未来宿主加入 WebRTC 或 NAT 打洞，HTTP/WebSocket 信令仍可走现有转发，直连由宿主协商。证书仅覆盖插件发起的 HTTPS/WSS；若要强制所有流量经过 mTLS 网关，再根据官方提供的传输选项处理，无需预先加入协议选择逻辑。

## 实现顺序与验收

1. 建立 GUI 插件入口、添加连接表单、文件选择和主进程 IPC，确认能在桌面设置中管理插件提供的服务器条目。
2. 接入 Node mTLS 和统一 HTTP 转发。在要求客户端证书的网关后，用桌面端完成测试连接、会话操作和实时输出；验证带查询参数的新路径也能通过，无需修改插件。
3. 接入 WebSocket Upgrade，用远程终端验证输入、输出和重连；验证无本机凭据的 HTTP 和 WebSocket 请求都会被拒绝。
4. 验证直连、代理和 `NO_PROXY`，以及错误口令、无效证书、服务端证书不受信任、编辑失败和插件禁用时的行为。确认重启可恢复连接条目。
5. 验证重启能自动解锁证书；清除口令或更换证书后按预期提示。覆盖密钥库不可用直接报错、解密失败和保存失败的情况。检查持久化记录包含明文 OpenCode 密码和证书口令密文，不含证书口令明文或私钥；日志不含 OpenCode 密码或私钥。

参考：[OpenCode Desktop v2.4.4](https://github.com/anomalyco/opencode/releases/tag/v2.4.4) · [GUI Server 扩展点](https://opencode.ai/docs/build/plugins/gui/#servers) · [Node HTTPS](https://nodejs.org/api/https.html#httpsrequesturl-options-callback) · [Node 代理支持](https://nodejs.org/api/http.html#built-in-proxy-support)
