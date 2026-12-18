# OpenCode Desktop mTLS

用 `.p12` / `.pfx` 客户端证书连接受 mTLS 保护的远程 OpenCode Server。会话、流式输出、终端和健康检查仍由 Desktop 提供。

> [!IMPORTANT]
> **插件 `0.1.x` 最高支持 OpenCode Desktop `v2.5.1`。** 请同时保留 `v2.5.1` 的本地后台服务，以便加载插件。此版本上限不适用于远端 OpenCode Server。
>
> 从 [OpenCode `v2.6.0`](https://github.com/anomalyco/opencode/releases/tag/v2.6.0) 起，Desktop 改用 Rune 和 Psychoscript，不再加载旧版 Electron GUI 插件。新版桌面端适配计划在插件 `0.2.x` 中提供。

## 加载与使用

仓库包含可直接加载的 `dist/gui-experimental.cjs`。在桌面端全局 `~/.config/opencode/opencode.json(c)` 的 `plugins` 中加入**本项目目录**的绝对文件 URL，保留原有插件。例如：

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["file:///home/me/plugins/opencode-desktop-mtls"]
}
```

Windows 的路径形式为 `file:///C:/plugins/opencode-desktop-mtls`。

1. 打开 **设置 → 服务器 → 添加服务器 → 添加 mTLS 服务器**。
2. 默认是「配对链接」模式，粘贴 `opencode pair` 生成的 `/auth/connect/<code>` 链接；需要密码时点击「使用密码」切换到「服务器 URL」模式，输入 HTTPS 地址（可含 `/opencode` 等网关前缀）。选择包含客户端证书和私钥的 PKCS#12 文件；无需导入系统证书库。配对链接会先兑换一次性访问令牌，不会把链接本身当作 API 路径。
3. 证书有解密口令时填写「证书口令」；远端要求 OpenCode 认证时另填「OpenCode 密码」。使用配对链接时无需填写密码，令牌会随服务器记录保存并在重启后恢复。点击 **保存**。
4. 在服务器条目的操作菜单中可以重试、编辑、清除证书口令或删除。编辑失败不会替换正在使用的连接。

## 凭据与网络

- 保存规范化后的服务器 URL（同时作为服务器 ID）、显示名称、证书文件路径和 OpenCode 密码。**OpenCode 密码与官方 HTTP 连接的 server password 一样是明文持久化**：桌面端写入 `<userData>/drafts.sqlite` 的 `state` 表（`plugin.<插件 id>` 命名空间）中的 JSON，不经过 `safeStorage`。证书口令始终经 Electron `safeStorage` 加密为 Base64 密文后写入同一记录；系统密钥库不可用时直接报错，不降级为仅本次使用。
- 服务器 URL 就是唯一标识。编辑名称、证书或密码会更新同一条目；修改 URL 会替换原条目并关闭原标签，旧 URL 的项目授权保留但不会迁移到新服务器。
- 添加与已有记录相同的 URL 时会原地覆盖该条目，名称、OpenCode 密码和证书口令都以本次表单为准，不会隐式沿用旧值；名称留空回到默认地址显示。已打开的标签和项目授权因 URL 未变而保留。
- 编辑表单不回填明文。已保存的证书口令和 OpenCode 密码用点号占位显示；不改动则沿用已保存值，输入新值会替换，显式清空会删除已保存值。选择「清除证书口令」会删除证书口令密文。
- macOS / Windows 使用异步系统密钥接口；Linux 仅在确认可用的 libsecret 或 KWallet 后端上保存。密钥库锁定或密文损坏时可以重试或重新输入，原密文保留。清除口令不打断已建立的连接，下次重开加密证书时需要输入口令。
- OpenCode 密码随服务器记录明文保存，重启后通过运行时端点交给 Desktop 自动恢复；编辑时（包括修改 URL）留空沿用原服务器的密码，输入新密码替换，显式清空则不带密码。配对 token 同样按密码保存，一次性配对码本身不落库。
- 当前 Desktop 的渲染进程用 `btoa` 生成 Basic 认证头，只能编码 Latin1，而服务端按 UTF-8 校验；因此插件只允许 ASCII OpenCode 密码，包含中文、emoji、`ä` 等非 ASCII 字符的密码会在解锁和连接前被拒绝，避免保存成功后宿主崩溃或认证不匹配。需要这类密码时暂用配对链接；配对 token 是 ASCII，仍可正常保存。限制见 [Issue #46224](https://github.com/anomalyco/opencode/issues/46224)。
- 主进程为每个已保存的服务器 URL 使用独立的 `127.0.0.1` 临时端口，并在插件存活期间保持；删除或改 URL 后先拒绝请求 30 秒再释放端口。普通编辑和重连复用原端口与随机路径，换证书或强制重连只轮换随机路径。Linux 的同步 `safeStorage` 提示会阻塞主线程，30 秒退休计时会顺延到提示结束；期间端口保持，旧 gate 仍返回 403。HTTP 和 WebSocket 都校验随机路径凭据，只向配置的 HTTPS 上游转发。插件不保存本机 URL，转发时移除凭据前缀和 `Referer`。本机 URL 本身是临时凭据，宿主诊断信息中的该 URL 也应按凭据处理。
- 代理只负责 mTLS 和透传，不添加、不校验 OpenCode 密码。Desktop 用端点密码为 HTTP/SSE 请求发送 Basic；终端 WebSocket 只使用服务器签发的票据。
- 使用主进程 Node 的 CA 信任配置并校验服务端主机名；客户端 PFX 只提供私钥和客户端证书链，其中的 CA 不用于验证服务端。企业私有 CA 需要已受主进程信任。`https.Agent` 使用主进程的 `HTTPS_PROXY` / `NO_PROXY`，通过 CONNECT 传输 TLS；不读取 PAC。插件禁用或应用退出时关闭对应监听、活动流和 Agent。

## 开发与无界面验证

从源码重建使用官方 `@opencode/plugin/gui/vite` 预设：

```sh
bun install --frozen-lockfile
bun run build
```

测试位于 `tests/`。在已有构建依赖的环境中，使用 Node 24.22+（24.x）运行 `npm test`；`crypto.parsePKCS12()` 从 Node 24.22.0 才开始提供。Bun 1.4.5 的 `node:crypto` 尚未导出该函数，因此 `bun test` 不能运行这组测试，Bun 仍可用于安装和构建。测试加载实际构建入口、检查 IPC 和连接状态，并使用仅监听回环的 mTLS 网关、WebSocket 和 CONNECT 代理；不需要 Desktop、图形界面或远端账号。

传输测试优先使用 `MTLS_TEST_PKI_DIR` 指定的临时测试证书；未指定时使用已有的 `openssl` 命令生成，用完删除。若两者都没有，仅跳过依赖证书的测试组。含附加 CA 的回归用例需要 `openssl` 生成额外证书；没有时单独跳过该用例。自备测试目录需含：`ca.pem`、`server.pem`（SAN 包含 `IP:127.0.0.1`）、`server.key`、`client.p12`（口令 `test-only`）；服务端与客户端证书均由该测试 CA 签发。
