# OpenCode Desktop mTLS 问题复查

2026-12-15，对照官方 OpenCode Desktop 和服务端 **v2.5.1**，复查插件 `v0.1.0-beta.10`（`dc74ecf`）。本轮发现两项配对缓存缺陷和一项原有的代理连接清理问题。上轮报告见 [BUG.md](completed/BUG.md) 和 [BUG_FIX_PLAN.md](completed/BUG_FIX_PLAN.md)。

## 1. 中（有前提）：配对重试可能把 token 发给其他上游

`1781a64` 引入的[配对缓存](../src/connections.js#L215-L220)由主进程的所有窗口共享，仅按一次性配对码 `code` 查找。服务器 A 兑换成功但后续保存失败时，若另一个窗口使用相同的 `code` 连接服务器 B，插件会跳过兑换，将 A 的 token 作为 Basic 凭据[发送给 B 探测](../src/relay.js#L139-L149)。同一主机下不同租户的路径前缀也没有隔离。

官方 [useRedeemPairing](https://github.com/anomalyco/opencode/blob/v2.5.1/packages/app/src/servers/connect/redeem.ts#L13-L40) 允许为同一服务器更换入口，但只在当前表单保留上一次兑换结果。插件关闭表单后仍可跨窗口复用。该问题要求再次提交相同的 `code`，不同服务器随机生成的配对码自然碰撞概率极低。

**修复与验证：** 用规范化上游 URL（含路径前缀）和 `code` 共同标识缓存，读取、写入和清理使用同一个键。验证同一地址重试只兑换一次；更换主机、端口或租户路径后，不得向新地址发送旧 token。

## 2. 低：插件关闭后，未结束的探测可能重新写入配对缓存

`1781a64` 引入的[探测清理逻辑](../src/connections.js#L215-L221)在 `finally` 中写入已兑换的 token。如果兑换成功、探测尚未结束时关闭插件，[`close()`](../src/connections.js#L300-L308) 会先取消操作并清空缓存，随后探测因取消而退出，`finally` 又把 token 写回旧实例。内存状态测试中，缓存条目数从 0 回到 1；未观察到记录恢复或监听重新发布。

**修复与验证：** 插件生命周期信号 `this.lifetime.signal` 已取消时跳过缓存写入。验证在兑换成功、探测未完成时调用 `close()`，等保存任务结束后缓存仍为空。

## 3. 低（原有问题）：取消单个转发请求后，代理建连可能继续占用资源

正式转发时，[HTTP 请求或 WebSocket 握手取消](../src/forward.js#L98-L120)会调用 `outgoing.destroy()`。若代理尚未完成 CONNECT 或隧道内的 TLS 握手，Node 还没有把 socket 交给 `ClientRequest`，因此单个请求的取消无法关闭该连接。[`relayAgent()`](../src/relay.js#L8-L26) 能在整个 Agent 销毁时清理这些 socket，但代理持续无响应时，重复请求可能积累未完成的连接。

本地代理实测：分别让 CONNECT 和隧道内 TLS 握手停住，取消本机 HTTP 请求后，代理端仍各有 1 条连接；调用 `relay.retire()` 后均降为 0。配对兑换和保存前探测已有独立的取消清理路径，不受此问题影响。

**修复与验证：** 单个下游请求断开时，仅销毁属于该请求且尚未交给 `ClientRequest` 的 socket。验证取消一个请求后代理端对应连接关闭，同时其他并发请求、已建立的 SSE 和终端会话继续正常工作。
