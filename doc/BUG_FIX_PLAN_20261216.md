# OpenCode Desktop mTLS 修复计划

依据 [BUG_20261216.md](BUG_20261216.md)，对照官方 OpenCode Desktop 和服务端 **v2.5.1**，汇总插件 `v0.1.0-beta.10`（`dc74ecf`）的 3 项问题。重要性沿用原报告。

| 重要性 | 发现与影响 | AI意见 | 用户意见 | 当前状态 |
|---|---|---|---|---|
| 中（有前提） | **配对重试可能把 token 发给其他上游。** [主进程缓存](../src/connections.js#L215-L220)由所有窗口共享，仅按配对码 `code` 查找。若服务器 A 兑换成功但保存失败，另一窗口用相同 `code` 连接服务器 B 或其他租户时，插件可能跳过兑换，[携带 A 的 token 探测新地址](../src/relay.js#L139-L149)。 | 用规范化上游 URL（含路径前缀）和 `code` 共同标识缓存，读取、写入和删除使用同一个键。验证同一地址重试只兑换一次；更换主机、端口或租户路径后，新地址不会收到旧 token。 | | 待处理 |
| 低 | **插件关闭后，尚未结束的探测可能重新写入配对缓存。** 兑换成功后若在探测期间关闭插件，[`close()`](../src/connections.js#L300-L308) 会取消操作并清空缓存，但随后执行的 [`finally`](../src/connections.js#L215-L221) 又会把 token 写回旧实例。 | 写入缓存前检查插件生命周期信号 `this.lifetime.signal`，插件已关闭时跳过写入。验证在兑换成功、探测尚未完成时调用 `close()`，等保存任务结束后缓存仍为空。 | | 待处理 |
| 低（原有问题） | **取消单个转发请求后，代理建连可能继续占用资源。** 若 CONNECT 或隧道内 TLS 握手尚未完成，Node 还未将 socket 交给 `ClientRequest`，[`outgoing.destroy()`](../src/forward.js#L98-L120) 无法关闭它。代理持续无响应时，重复请求可能积累连接，直到[整个 Agent 被销毁](../src/relay.js#L8-L26)。 | 下游 HTTP 请求或 WebSocket 握手取消时，仅销毁该请求尚未交给 `ClientRequest` 的 socket。分别模拟 CONNECT 和隧道内 TLS 握手挂起，验证取消后代理端对应连接关闭，其他并发请求、已建立的 SSE 和终端会话不受影响。 | | 待处理 |
