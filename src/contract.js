import { Ipc } from "@opencode/plugin/gui"
import { Schema } from "effect"

const fields = { name: Schema.String, url: Schema.String, certPath: Schema.String }
const id = Schema.Struct({ id: Schema.String })
const optionalText = Schema.optional(Schema.String)
const endpoint = Schema.Struct({ url: Schema.String, password: optionalText })

export const records = Schema.Array(Schema.Struct({
  ...fields, ciphertext: optionalText, password: optionalText,
}))

export const Mtls = Ipc.define({
  id: "opencode-desktop-mtls.connections",
  state: Schema.Struct({
    servers: Schema.Array(Schema.Struct({
      ...fields, id: Schema.String, remembered: Schema.Boolean, hasPassword: Schema.Boolean,
      state: Schema.Literals(["stopped", "starting", "auth", "failed", "ready"]),
      detail: Schema.String, http: Schema.optional(endpoint),
    })),
  }),
  methods: {
    pick: { output: Schema.NullOr(Schema.String) },
    save: {
      input: Schema.Struct({
        // The URL the edit dialog opened from; the stored identity is always the URL.
        name: optionalText, url: Schema.String, certPath: optionalText,
        id: optionalText, passphrase: optionalText, password: optionalText,
      }),
      output: Schema.String,
    },
    reconnect: { input: Schema.Struct({ id: Schema.String, force: Schema.optional(Schema.Boolean) }), output: endpoint },
    forget: { input: id },
    remove: { input: id },
  },
})
