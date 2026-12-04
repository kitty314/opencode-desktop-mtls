import { execFileSync, spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const supplied = process.env.MTLS_TEST_PKI_DIR
export const needsPki = !supplied && spawnSync("openssl", ["version"], { stdio: "ignore" }).status !== 0

// Nothing is imported into the system trust store. All generated keys live in
// one private temporary directory; alternatively use an existing *test* PKI.
export function testPki() {
  const dir = supplied || mkdtempSync(join(tmpdir(), "opencode-mtls-"))
  const clean = () => { if (!supplied) rmSync(dir, { recursive: true, force: true }) }
  const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" })
  try {
    if (!supplied) {
      openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test Root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
      for (const role of ["server", "client"]) {
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${role}`,
          "-keyout", `${role}.key`, "-out", `${role}.csr`)
        const ext = `basicConstraints=CA:FALSE\nextendedKeyUsage=${role}Auth\n` +
          (role === "server" ? "subjectAltName=IP:127.0.0.1\n" : "")
        writeFileSync(join(dir, "leaf.ext"), ext)
        openssl("x509", "-req", "-in", `${role}.csr`, "-CA", "ca.pem", "-CAkey", "ca.key",
          "-CAcreateserial", "-days", "2", "-extfile", "leaf.ext", "-out", `${role}.pem`)
      }
      openssl("pkcs12", "-export", "-inkey", "client.key", "-in", "client.pem", "-passout", "pass:test-only",
        "-out", "client.p12")
    }
    return {
      ca: readFileSync(join(dir, "ca.pem")), key: readFileSync(join(dir, "server.key")),
      cert: readFileSync(join(dir, "server.pem")), path: join(dir, "client.p12"), clean,
    }
  } catch (error) {
    clean()
    throw error
  }
}
