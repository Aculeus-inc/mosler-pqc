#!/usr/bin/env node
import { readFile } from "node:fs/promises"
import { parseArgs } from "node:util"
import { verifyTripleWitness } from "../src/hybrid-pqc.mjs"
import { verifyMerkleReceiptRoot, verifyMerkleInclusionProof } from "../src/merkle-receipt.mjs"
import { verifyVcrReceipt } from "../src/vcr/index.mjs"
import {
  parseOrgKeyRecordWebCrypto,
  verifyComplianceEvidencePack,
  verifyPqPublicKeysWebCrypto,
} from "../src/verifier/webcrypto.mjs"

const help = `Usage:
  mosler-verify vcr <receipt.json> [--pq-keys <keys.json>] [--org-key <org-key.json>] [--require-pq] [--json]
  mosler-verify merkle <anchor.json> [--pq-keys <keys.json>] [--org-key <org-key.json>] [--json]
  mosler-verify bundle <bundle.json> [--org-key <org-key.json>] [--require-pq] [--json]

bundle verifies a signed compliance evidence pack. Supply a trusted org-key file
to pin both the exporter and PQ signer. Without a pin, bundle and merkle check
signatures against the included public keys. Signed VCRs need a separate key file.`

async function readJson(file) {
  return JSON.parse(await readFile(file, "utf8"))
}

async function readPins(values, command) {
  let org
  let keys
  if (values["org-key"] !== undefined) {
    org = await parseOrgKeyRecordWebCrypto(await readJson(values["org-key"]))
    if (!org.ok || org.version !== 2) throw new Error(org.message ?? "Expected dayton-org-key/2")
    keys = org.pqPublicKeys
  }
  if (values["pq-keys"] !== undefined) {
    let supplied = await readJson(values["pq-keys"])
    // Merkle anchor signerKeys names the SLH slot by algorithm.
    if (command === "merkle" && supplied?.slhDsaPublicPem) {
      const slot = { "slh-dsa-shake-256f": "slhDsaShake256fPublicPem", "slh-dsa-shake-256s": "slhDsaShake256sPublicPem" }[supplied.slhDsaAlgorithm]
      if (!slot || (supplied[slot] && supplied[slot] !== supplied.slhDsaPublicPem)) throw new Error("Invalid SLH key slot")
      supplied = { ...supplied, [slot]: supplied.slhDsaPublicPem }
    }
    const pin = await verifyPqPublicKeysWebCrypto(supplied)
    if (!pin.ok) throw new Error(pin.message)
    if (org && org.pqFingerprint !== pin.fingerprint) throw new Error("Trusted PQ key files disagree")
    keys = pin.publicKeys
  }
  return { org, keys }
}

function verifyAnchor(anchor, keys) {
  const result = verifyMerkleReceiptRoot(anchor, keys?.fingerprint)
  if (!result.verified) throw new Error(result.reason)
  if (anchor.leaves === undefined && anchor.proofs === undefined) return result
  const { leaves, proofs, leafCount } = anchor
  if (!Array.isArray(leaves) || !Array.isArray(proofs) || !leaves.length || leaves.length !== proofs.length) {
    throw new Error("Expected matching nonempty leaves and proofs arrays")
  }
  const indices = new Set()
  for (const [i, proof] of proofs.entries()) {
    if (proof?.leafCount !== leafCount || indices.has(proof.index)) throw new Error("Invalid inclusion proof bounds")
    const checked = verifyMerkleInclusionProof(leaves[i], proof, anchor.root)
    if (!checked.verified) throw new Error(`Inclusion proof ${i}: ${checked.reason}`)
    indices.add(proof.index)
  }
  return { ...result, inclusionProofsVerified: proofs.length }
}

async function verify(command, file, values) {
  const input = await readJson(file)
  const { org, keys } = await readPins(values, command)
  if (command === "vcr") {
    const result = verifyVcrReceipt(input, { pqPublicKeys: keys, requirePqWitness: values["require-pq"] })
    if (!result.valid) throw new Error(result.errors.join("; "))
    return result
  }
  if (command === "merkle") return verifyAnchor(input, keys)
  const result = await verifyComplianceEvidencePack(input, {
    requirePqWitness: values["require-pq"] || Boolean(org),
    expectedPqPublicKeys: keys,
    _nodeVerifyPqWitness: (bytes, witness, publicKeys, domain) =>
      verifyTripleWitness(bytes, witness, publicKeys, { domain }),
  })
  if (!result.ok) throw new Error(result.failures.map(f => f.message).join("; "))
  if (org) {
    const signer = input.signer_credentials.find(cred => cred.signer_id === input.pack_signature.signer_id)
    if (signer.public_key_sha256 !== org.publicKeySha256) throw new Error("Exporter differs from trusted org key")
  }
  return result
}

const args = process.argv.slice(2)
const json = args.includes("--json")
try {
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
    console.log(help)
  } else {
    const [command, ...rest] = args
    if (!["bundle", "merkle", "vcr"].includes(command)) throw new Error("Expected vcr, merkle, or bundle. See --help.")
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        json: { type: "boolean" },
        "org-key": { type: "string" },
        ...(command !== "bundle" && { "pq-keys": { type: "string" } }),
        ...(command !== "merkle" && { "require-pq": { type: "boolean" } }),
      },
    })
    if (positionals.length !== 1) throw new Error("Expected one input JSON file")
    const result = await verify(command, positionals[0], values)
    console.log(json ? JSON.stringify({ ...result, valid: true }) : `VALID ${command}`)
  }
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  if (json) console.log(JSON.stringify({ valid: false, error: message }))
  else console.error(`INVALID: ${message}`)
  process.exitCode = 1
}
