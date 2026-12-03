import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { sign, randomUUID } from "node:crypto"
import { mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"
import { fileURLToPath } from "node:url"
import * as api from "../src/index.mjs"
import * as browser from "../src/verifier/webcrypto.mjs"

const bin = fileURLToPath(new URL("../bin/mosler-verify.mjs", import.meta.url))

async function runCli(args) {
  const dir = await mkdtemp(join(tmpdir(), "mosler-cli-output-"))
  const logPath = join(dir, "output")
  try {
    const log = await open(logPath, "w")
    let result
    try {
      result = spawnSync(process.execPath, [bin, ...args], { stdio: ["ignore", log.fd, log.fd] })
    } finally {
      await log.close()
    }
    if (result.error) throw result.error
    return { code: result.status, output: await readFile(logPath, "utf8") }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

async function fixtures(t) {
  const dir = await mkdtemp(join(tmpdir(), "mosler-pqc-"))
  t.after(() => rm(dir, { recursive: true, force: true }))
  return async function save(name, value) {
    const path = join(dir, name + ".json")
    await writeFile(path, JSON.stringify(value))
    return path
  }
}

async function expectVerdict(valid, ...args) {
  const { code, output } = await runCli([...args, "--json"])
  assert.equal(code, valid ? 0 : 1, output)
  const result = JSON.parse(output)
  assert.equal(result.valid, valid)
  return result
}

function orgRecord(keys) {
  return {
    schema: "dayton-org-key/2",
    public_key_spki: keys.ed25519PublicPem,
    pq_public_keys: keys,
    pq_fingerprint: keys.fingerprint,
  }
}

const keys = api.generateTripleWitnessKeyPair()
const other = api.generateTripleWitnessKeyPair()

test("package exports resolve to the Tight Core implementation and standalone browser file", async () => {
  const prefix = "@aculeus/mosler-pqc"
  for (const [subpath, module] of [
    ["", "./index.mjs"], ["/hybrid-pqc", "./hybrid-pqc.mjs"], ["/merkle-receipt", "./merkle-receipt.mjs"],
    ["/vcr", "./vcr/index.mjs"], ["/ra-tls", "./ra-tls/attestation.mjs"],
    ["/verifier/webcrypto", "./verifier/webcrypto.mjs"], ["/verifier/standalone-html", "./verifier/standalone-verifier.html"],
  ]) {
    assert.equal(import.meta.resolve(prefix + subpath), new URL("../src/" + module.slice(2), import.meta.url).href)
  }
  for (const name of ["verifyTripleWitness", "verifyMerkleReceiptRoot", "verifyVcrReceipt", "verifyHardwareQuoteEnvelope"]) {
    assert.equal(typeof api[name], "function")
  }
  assert.equal(api.webcrypto, browser)
  assert.equal(api.verifyComplianceEvidencePack, browser.verifyComplianceEvidencePack)
  assert.equal(api.sha3_256HexWebCrypto, browser.sha3_256Hex)
  const help = await runCli(["--help"])
  assert.equal(help.code, 0)
  assert.match(help.output, /mosler-verify bundle/)
})

test("VCR verifies with pinned keys and fails on tampering, stripping or substitution", async t => {
  const save = await fixtures(t)
  const pq = await save("keys", keys.publicKeys)
  const org = await save("org", orgRecord(keys.publicKeys))
  const signed = api.buildVcrReceipt({ runId: "run-1", project: "offline", pqKeyBundle: keys })
  const path = await save("receipt", signed)
  await expectVerdict(true, "vcr", path, "--pq-keys", pq, "--require-pq")
  await expectVerdict(true, "vcr", path, "--org-key", org)
  await expectVerdict(false, "vcr", path, "--org-key", await save("other", orgRecord(other.publicKeys)))
  await expectVerdict(false, "vcr", await save("tamper", { ...signed, project: "different" }), "--pq-keys", pq)
  const { pq_witness, ...stripped } = signed
  await expectVerdict(false, "vcr", await save("stripped", stripped), "--org-key", org)
  const unsigned = await save("unsigned", api.buildVcrReceipt({ runId: "run-2", project: "offline" }))
  await expectVerdict(true, "vcr", unsigned)
  await expectVerdict(false, "vcr", unsigned, "--require-pq")
})

test("Merkle verifies all signatures and each supplied inclusion proof against the signed root", async t => {
  const save = await fixtures(t)
  const leaves = ["a", "b", "c"]
  const tree = api.buildMerkleReceiptTree(leaves)
  const signed = api.signMerkleReceiptRoot(tree, keys)
  const proofs = leaves.map((_, i) => tree.getProof(i))
  const anchor = { ...signed, leaves, proofs }
  const path = await save("anchor", anchor)
  await expectVerdict(true, "merkle", path, "--pq-keys", await save("keys", signed.signerKeys))
  await expectVerdict(true, "merkle", path, "--org-key", await save("org", orgRecord(keys.publicKeys)))
  await expectVerdict(false, "merkle", path, "--pq-keys", await save("wrong", other.publicKeys))
  for (const modified of [
    { root: tree.tree[0][0] }, { leaves: ["changed", "b", "c"] }, { proofs: undefined },
    { proofs: [proofs[0], proofs[1], { ...proofs[2], leafCount: 4 }] },
    { signatures: { ...signed.signatures, ml_dsa_87: undefined } },
  ]) {
    await expectVerdict(false, "merkle", await save("modified", { ...anchor, ...modified }))
  }
})

async function signedPack() {
  const signer = {
    signer_id: "exporter",
    alg: "ed25519",
    public_key_pem: keys.publicKeys.ed25519PublicPem,
    public_key_sha256: await browser.sha256HexAsync(keys.ed25519.publicKey.export({ format: "der", type: "spki" })),
  }
  const pack = {
    schema: browser.COMPLIANCE_PACK_SCHEMA,
    pack_id: randomUUID(), tenant_id: randomUUID(), entries: [],
    chain_head_hash: browser.COMPLIANCE_GENESIS_HASH, signer_credentials: [signer],
    pq_required: true, pq_public_keys: keys.publicKeys, pq_fingerprint: keys.publicKeys.fingerprint,
  }
  pack.pack_sha256 = await browser.computeCompliancePackSha256(pack)
  const statement = {
    v: 2, domain: browser.COMPLIANCE_PACK_SIGN_DOMAIN, tenant_id: pack.tenant_id,
    statement_id: randomUUID(), signer_id: signer.signer_id, alg: signer.alg,
    body: {
      schema: pack.schema, pack_id: pack.pack_id, pack_sha256: pack.pack_sha256,
      chain_head_hash: pack.chain_head_hash, entry_count: 0,
      pq_required: true, pq_fingerprint: pack.pq_fingerprint,
    },
  }
  const preimage = Buffer.from(`${statement.domain}\n${browser.canonical(statement)}`)
  pack.pack_signature = { ...statement, signature: sign(null, preimage, keys.ed25519.privateKey).toString("base64url") }
  pack.pq_witness = api.signTripleWitness(browser.buildCompliancePackPqSigningBytes(pack), keys, { domain: browser.COMPLIANCE_PACK_PQ_DOMAIN })
  return pack
}

test("bundle pins the org exporter and PQ signer and distinguishes structural checks from native verification", async t => {
  const save = await fixtures(t)
  const pack = await signedPack()
  const path = await save("pack", pack)
  const record = orgRecord(keys.publicKeys)
  const org = await save("org", record)
  const structural = await browser.verifyComplianceEvidencePack(pack)
  assert.equal(structural.ok, true, JSON.stringify(structural.failures))
  assert.equal(structural.pq_verified, false)
  assert.equal(structural.pqStatus, "requires_native_cli_verifier")
  const native = await expectVerdict(true, "bundle", path, "--org-key", org, "--require-pq")
  assert.equal(native.pq_verified, true)
  await expectVerdict(false, "bundle", path, "--org-key", await save("wrong-pq", orgRecord(other.publicKeys)))
  await expectVerdict(false, "bundle", path, "--org-key", await save("wrong-exporter", { ...record, public_key_spki: other.publicKeys.ed25519PublicPem }))
  for (const modified of [{ pq_witness: undefined }, { pack_signature: undefined }, { tenant_id: randomUUID() }]) {
    await expectVerdict(false, "bundle", await save("modified", { ...pack, ...modified }), "--org-key", org)
  }
  const signature = Buffer.from(pack.pq_witness.signatures.ml_dsa_87, "base64url")
  signature[0] ^= 1
  pack.pq_witness.signatures.ml_dsa_87 = signature.toString("base64url")
  assert.equal((await browser.verifyComplianceEvidencePack(pack)).pqStatus, "requires_native_cli_verifier")
  await expectVerdict(false, "bundle", await save("forged", pack), "--org-key", org)
})
