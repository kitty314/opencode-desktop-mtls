import { ConnectionError } from "./config.js"

const linuxKeyrings = new Set(["gnome_libsecret", "kwallet", "kwallet5", "kwallet6"])

export function passphraseVault(storage, platform) {
  // The Linux backend selector describes the synchronous API only. Its async
  // provider can fall back independently, so use the verified backend for both operations.
  async function available() {
    try {
      if (platform === "linux") {
        return storage.isEncryptionAvailable() && linuxKeyrings.has(storage.getSelectedStorageBackend())
      }
      return (platform === "darwin" || platform === "win32") && await storage.isAsyncEncryptionAvailable()
    } catch {
      return false
    }
  }

  return {
    available,
    async encrypt(passphrase) {
      try {
        if (await available()) {
          const bytes = platform === "linux"
            ? storage.encryptString(passphrase)
            : await storage.encryptStringAsync(passphrase)
          if (Buffer.isBuffer(bytes) && bytes.length) return bytes.toString("base64")
        }
      } catch {
        // Keep the old record; a later retry can store the passphrase.
      }
      throw new ConnectionError("无法安全地记住证书口令。请检查系统密钥库后重试。")
    },
    async decrypt(ciphertext) {
      try {
        if (await available()) {
          const bytes = Buffer.from(ciphertext, "base64")
          if (bytes.length && bytes.toString("base64") === ciphertext) {
            const value = platform === "linux"
              ? { result: storage.decryptString(bytes), shouldReEncrypt: false }
              : await storage.decryptStringAsync(bytes)
            if (!value.isTemporarilyUnavailable && typeof value.result === "string") return value
          }
        }
      } catch {
        // Never include the encrypted blob or a native keyring error in IPC.
      }
      throw new ConnectionError("无法解锁已记住的证书口令。请重试或重新输入；原密文仍保留。", "auth")
    },
  }
}
