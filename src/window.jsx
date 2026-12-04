import { MenuItem, Server } from "@opencode/plugin/gui"
import { createSignal, onCleanup, Show } from "solid-js"
import { Mtls } from "./contract.js"

function message(error) {
  return error instanceof Error ? error.message : "操作失败，请重试。"
}

function ConnectionDialog(props) {
  const ui = props.ctx.ui
  const initial = props.item
  const [name, setName] = createSignal(initial?.name ?? "")
  // Certificate passphrase failures also use the "auth" state, so editing must
  // start in password mode; pairing remains one click away.
  const [method, setMethod] = createSignal(initial ? "password" : "link")
  const [link, setLink] = createSignal("")
  const [url, setUrl] = createSignal(initial?.url ?? "")
  const [certPath, setCertPath] = createSignal(initial?.certPath ?? "")
  // Undefined means unchanged. An explicitly emptied input means an empty value.
  const [passphrase, setPassphrase] = createSignal()
  const [password, setPassword] = createSignal()
  const remembered = initial?.remembered ?? false
  const [busy, setBusy] = createSignal(false)
  const [error, setError] = createSignal(props.detail || initial?.detail)
  const target = () => (method() === "link" ? link() : url()).trim()
  const controller = new AbortController()
  const options = { signal: controller.signal }

  onCleanup(() => {
    controller.abort()
    props.finish(false)
  })

  async function pick() {
    setBusy(true)
    try {
      const path = await props.api.pick(options)
      if (path) {
        // Keep the remembered passphrase as the default for the new file. A
        // different passphrase is entered by replacing the field.
        setCertPath(path)
        setPassphrase(undefined)
        setError("")
      }
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function save() {
    if (busy() || !certPath()) return
    const value = target()
    if (!value) return
    setBusy(true)
    setError("")
    try {
      await props.api.save({
        ...(initial && { id: initial.id }),
        name: name(), url: value, certPath: certPath(),
        ...(passphrase() !== undefined && { passphrase: passphrase() }),
        ...(password() !== undefined && { password: password() }),
      }, options)
      props.finish(true)
      props.dialog.close()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ui.Dialog title={initial ? "编辑 mTLS 服务器" : "添加 mTLS 服务器"} footer={<>
      <ui.Button onClick={props.dialog.close}>取消</ui.Button>
      <ui.Button variant="contrast" busy={busy()} disabled={!certPath() || !target()} onClick={save}>
        保存
      </ui.Button>
    </>}>
      <div style={{ display: "grid", gap: "12px" }}>
        <ui.TextInput label="服务器名称（可选）" placeholder="Localhost" value={name()} onInput={setName} disabled={busy()} />
        <Show when={method() === "link"} fallback={<>
          <ui.TextInput label="服务器 URL" type="url" placeholder="https://localhost:4096"
            value={url()} onInput={setUrl} autofocus disabled={busy()} />
          <ui.TextInput label="密码（可选）" type="password" value={password() ?? ""} onInput={setPassword}
            placeholder={password() === undefined && initial?.hasPassword && initial.url === url()
              ? "••••••••" : "密码"}
            onSubmit={save} disabled={busy()} />
          <p style={{ margin: "0", color: "var(--text-weak)" }}>
            在服务器所在电脑上运行 opencode service get password 即可查看。
          </p>
        </>}>
          <ui.TextInput label="配对链接" type="url" placeholder="https://192.168.1.2:4096/auth/connect/…"
            value={link()} onInput={setLink} autofocus disabled={busy()} onSubmit={save} />
        </Show>
        <div>
          <ui.TextInput label="mTLS 客户端证书" value={certPath()} placeholder=".p12 / .pfx" disabled onInput={() => {}} />
          <ui.Button disabled={busy()} onClick={pick}>选择文件…</ui.Button>
        </div>
        {/* Masks mark saved values; the inputs are not filled with plaintext. */}
        <ui.TextInput label="证书口令" type="password" value={passphrase() ?? ""} onInput={setPassphrase}
          placeholder={remembered && passphrase() === undefined ? "••••••••" : "证书口令（可选）"}
          disabled={busy()} />
        <div style={{ display: "flex", "flex-wrap": "wrap", "align-items": "center", gap: "4px", "font-size": "13px" }}>
          <span style={{ color: "var(--text-weak)" }}>{method() === "link" ? "没有配对链接？" : "有配对链接？"}</span>
          <ui.Button variant="ghost-muted" size="small" disabled={busy()}
            onClick={() => {
              setMethod(method() === "link" ? "password" : "link")
              setError("")
            }}>
            {method() === "link" ? "使用密码" : "使用配对链接"}
          </ui.Button>
        </div>
        <Show when={error()}>{(text) => <p role="alert">{text()}</p>}</Show>
      </div>
    </ui.Dialog>
  )
}

export function setup(ctx) {
  if (ctx.app.platform !== "desktop") return
  const api = ctx.main(Mtls)
  const ui = ctx.ui
  const item = (id) => api.state()?.servers.find((entry) => entry.id === id)
  const notify = (error) => ctx.toast.show({ variant: "error", title: message(error) })

  function edit(id, detail) {
    const current = id ? item(id) : undefined
    if (id && !current) return Promise.resolve(false)
    return new Promise((finish) => ctx.dialogs.open((dialog) => (
      <ConnectionDialog ctx={ctx} api={api} item={current && { ...current }} detail={detail} dialog={dialog} finish={finish} />
    )))
  }

  async function retry(id) {
    try {
      await api.reconnect({ id, force: true }, { signal: ctx.signal })
      return true
    } catch (error) {
      return !ctx.signal.aborted && edit(id, message(error))
    }
  }

  function row(id, host) {
    const current = () => item(id)
    const health = () => host.health()
    const detail = () => {
      if (current()?.detail) return current().detail
      if (current()?.state === "starting") return "正在测试 mTLS 连接…"
      if (health()?.incompatible) return "远程 OpenCode 版本不兼容。"
      if (health()?.healthy === false && !health().checking) return "健康检查未通过，可重试或编辑连接。"
      return current()?.url
    }
    return (
      <ui.SettingsRow title={current()?.name} description={detail()}>
        <host.Indicator health={health()} connecting={current()?.state === "starting"} auth={current()?.state === "auth"} />
        <ui.Menu label="mTLS 服务器操作" items={[
          { label: "重试连接", onSelect: () => void retry(id) },
          { label: "编辑连接", onSelect: () => void edit(id) },
          { label: "清除证书口令", disabled: !current()?.remembered,
            onSelect: () => void api.forget({ id }).catch(notify) },
          { label: "删除服务器", onSelect: () => void host.remove().catch(notify) },
        ]} />
      </ui.SettingsRow>
    )
  }

  ctx.add(Server, () => {
    const state = api.state()
    return {
      ready: state !== undefined,
      entries: (state?.servers ?? []).map(({ id, name, state, http }) => ({
        id, name, state, http, label: "mTLS",
        reconnect: (signal) => api.reconnect({ id }, { signal }),
        connect: () => item(id)?.state === "auth" ? edit(id) : retry(id),
        remove: () => api.remove({ id }),
        row: (host) => row(id, host),
        cover: () => (
          <ui.SettingsRow title={item(id)?.name} description={item(id)?.detail || "正在连接 mTLS 服务器…"}>
            <ui.Button disabled={item(id)?.state === "starting"} onClick={() => void retry(id)}>重试连接</ui.Button>
          </ui.SettingsRow>
        ),
      })),
    }
  })
  ctx.add(MenuItem, { menu: "server.add", id: "add", title: "添加 mTLS 服务器", run: () => void edit() })
}
