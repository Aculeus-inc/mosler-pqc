import assert from "node:assert/strict"
import os from "node:os"
import { performance } from "node:perf_hooks"
import {
  dualHash, generateXWingKeyPair, openDualAead, sealDualAead, xwingDecapsulate, xwingEncapsulate,
} from "../src/hybrid-pqc.mjs"
import {
  buildMerkleReceiptTree, generateFastTurnKeyPair, generateMerkleReceiptKeyPair,
  signFastTurnReceipt, signMerkleReceiptRoot, verifyFastTurnReceipt,
  verifyMerkleInclusionProof, verifyMerkleReceiptRoot,
} from "../src/merkle-receipt.mjs"

console.log(os.cpus()[0].model, os.type(), os.release(), os.arch(), process.version, "OpenSSL", process.versions.openssl)
console.log("Operation | samples | p50 ms | mean ms")

// Use odd sample counts so the median is an observed latency. Keep assertions and I/O outside the timer.
function measure(name, count, operation, check) {
  let result = operation()
  check(result)
  const times = []
  for (let i = 0; i < count; i++) {
    const start = performance.now()
    result = operation()
    times.push(performance.now() - start)
    check(result)
  }
  times.sort((a, b) => a - b)
  const mean = times.reduce((total, ms) => total + ms, 0) / count
  console.log([name, count, times[Math.floor(count / 2)].toFixed(4), mean.toFixed(4)].join(" | "))
  return result
}

const jsonBytes = value => Buffer.byteLength(JSON.stringify(value))
const verified = result => assert.equal(result.verified, true, result.reason)
const recipient = measure("X-Wing keygen", 51, generateXWingKeyPair, key => assert.equal(key.publicKeyRaw.length, 1216))
const kem = measure("X-Wing encapsulate", 51, () => xwingEncapsulate(recipient.publicKey),
  value => assert.deepEqual(xwingDecapsulate(value.enc, recipient.privateKey), value.sharedSecret))
measure("X-Wing decapsulate", 51, () => xwingDecapsulate(kem.enc, recipient.privateKey),
  value => assert.deepEqual(value, kem.sharedSecret))

const payload = Buffer.alloc(1024, 0x61)
const options = { aad: Buffer.from("bench/v1") }
const open = bytes => openDualAead(kem.sharedSecret, bytes, options)
const envelope = measure("Dual-AEAD seal", 101, () => sealDualAead(kem.sharedSecret, payload, options),
  value => assert.deepEqual(open(value), payload))
measure("Dual-AEAD open", 101, () => open(envelope), value => assert.deepEqual(value, payload))

const fast = generateFastTurnKeyPair()
const verifyTurn = receipt => verifyFastTurnReceipt(payload, receipt, fast.publicKeys)
const turn = measure("Fast turn sign", 51, () => signFastTurnReceipt(payload, fast),
  value => verified(verifyTurn(value)))
measure("Fast turn verify", 51, () => verifyTurn(turn), verified)

const leaves = Array.from({ length: 64 }, (_, i) => dualHash("turn-" + i).combined)
const tree = measure("64-leaf tree build", 101, () => buildMerkleReceiptTree(leaves),
  value => assert.equal(value.leafCount, 64))
const index = 37
const proof = tree.getProof(index)
measure("64-leaf inclusion verify", 101, () => verifyMerkleInclusionProof(leaves[index], proof, tree.root), verified)

const signatureSizes = receipt => Object.fromEntries(Object.entries(receipt.signatures)
  .map(([alg, b64]) => [alg, Buffer.from(b64, "base64url").length]))
const sizes = {
  kem: { seed: recipient.seed.length, publicKey: recipient.publicKeyRaw.length, enc: kem.enc.length, sharedSecret: kem.sharedSecret.length },
  aead: { plaintext: payload.length, aad: options.aad.length, envelope: envelope.length },
  turn: { signatures: signatureSizes(turn), json: jsonBytes(turn) },
  tree: { rootText: Buffer.byteLength(tree.root), proofJson: jsonBytes(proof), siblings: proof.steps.length },
}
for (const slhVariant of ["slh-dsa-shake-256f", "slh-dsa-shake-256s"]) {
  const keys = generateMerkleReceiptKeyPair({ slhVariant })
  const verify = anchor => verifyMerkleReceiptRoot(anchor, keys.publicKeys, {
    expectedRoot: tree.root, expectedLeafCount: tree.leafCount,
  })
  const anchor = measure(slhVariant + " root sign", 5, () => signMerkleReceiptRoot(tree, keys),
    value => verified(verify(value)))
  measure(slhVariant + " root verify", 21, () => verify(anchor), verified)
  sizes[slhVariant] = { signatures: signatureSizes(anchor), json: jsonBytes(anchor) }
}
console.log("Bytes (siblings is a count):", JSON.stringify(sizes, null, 2))
