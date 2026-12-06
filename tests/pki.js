import { execFileSync, spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const supplied = process.env.MTLS_TEST_PKI_DIR
const hasOpenssl = spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0
export const needsPki = !supplied && !hasOpenssl

// Nothing is imported into the system trust store. All generated keys live in
// one private temporary directory; alternatively use an existing *test* PKI.
export function testPki() {
  const dir = supplied ? resolve(supplied) : mkdtempSync(join(tmpdir(), "opencode-mtls-"))
  // A second CA is only used to prove that a CA carried by the client PFX is
  // not trusted for the server. It does not touch the supplied PKI directory.
  const extraDir = hasOpenssl ? (supplied ? mkdtempSync(join(tmpdir(), "opencode-mtls-extra-")) : dir) : undefined
  const clean = () => {
    if (!supplied) rmSync(dir, { recursive: true, force: true })
    else if (extraDir) rmSync(extraDir, { recursive: true, force: true })
  }
  const openssl = (cwd, ...args) => execFileSync("openssl", args, { cwd, stdio: "pipe" })
  try {
    if (!supplied) {
      openssl(dir, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test Root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
      openssl(dir, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test Intermediate",
        "-keyout", "intermediate.key", "-out", "intermediate.csr")
      writeFileSync(join(dir, "intermediate.ext"),
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
      openssl(dir, "x509", "-req", "-in", "intermediate.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-extfile", "intermediate.ext", "-out", "intermediate.pem")
      for (const [role, ca, caKey] of [["server", "ca.pem", "ca.key"], ["client", "intermediate.pem", "intermediate.key"]]) {
        openssl(dir, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${role}`,
          "-keyout", `${role}.key`, "-out", `${role}.csr`)
        const ext = `basicConstraints=CA:FALSE\nextendedKeyUsage=${role}Auth\n` +
          (role === "server" ? "subjectAltName=IP:127.0.0.1\n" : "")
        writeFileSync(join(dir, "leaf.ext"), ext)
        openssl(dir, "x509", "-req", "-in", `${role}.csr`, "-CA", ca, "-CAkey", caKey,
          "-CAcreateserial", "-days", "2", "-extfile", "leaf.ext", "-out", `${role}.pem`)
      }
      openssl(dir, "pkcs12", "-export", "-inkey", "client.key", "-in", "client.pem", "-certfile", "intermediate.pem",
        "-passout", "pass:test-only", "-out", "client.p12")
    }
    const path = join(dir, "client.p12")
    let extra
    if (extraDir) {
      openssl(extraDir, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test Extra Root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "extra-ca.key", "-out", "extra-ca.pem")
      openssl(extraDir, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=extra-server",
        "-keyout", "extra-server.key", "-out", "extra-server.csr")
      writeFileSync(join(extraDir, "extra.ext"),
        "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
      openssl(extraDir, "x509", "-req", "-in", "extra-server.csr", "-CA", "extra-ca.pem", "-CAkey", "extra-ca.key",
        "-CAcreateserial", "-days", "2", "-extfile", "extra.ext", "-out", "extra-server.pem")
      openssl(extraDir, "pkcs12", "-in", path, "-passin", "pass:test-only", "-nodes", "-out", "client.pem")
      openssl(extraDir, "pkcs12", "-export", "-in", "client.pem", "-certfile", "extra-ca.pem",
        "-passout", "pass:test-only", "-out", "client-with-extra.p12")
      extra = {
        path: join(extraDir, "client-with-extra.p12"),
        key: readFileSync(join(extraDir, "extra-server.key")),
        cert: readFileSync(join(extraDir, "extra-server.pem")),
      }
    }
    return {
      ca: readFileSync(join(dir, "ca.pem")), key: readFileSync(join(dir, "server.key")),
      cert: readFileSync(join(dir, "server.pem")), path, extra, clean,
    }
  } catch (error) {
    clean()
    throw error
  }
}
