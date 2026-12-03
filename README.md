# @aculeus/mosler-pqc

Mosler Tight Core v1.0 is a public JavaScript reference implementation for exchanging keys, encrypting messages and verifying receipts offline. It has zero npm dependencies. The native paths require Node.js ≥24.5.0 with OpenSSL ≥3.5.0 and the relevant algorithms enabled. [Repository](https://github.com/Aculeus-inc/mosler-pqc) · [Apache-2.0 license](LICENSE)

## What ships in v1.0

| Component | What it does |
|---|---|
| X-Wing | Combines native ML-KEM-768 (FIPS 203) with X25519. Implements CFRG `draft-connolly-cfrg-xwing-kem-11`, KEM ID `0x647a`. |
| Dual-AEAD v2 | Encrypts a message with AES-256-GCM, then encrypts the inner ciphertext and tag with ChaCha20-Poly1305. Both layers authenticate the header and caller's additional data. |
| Merkle-Tree Post-Quantum Receipts (`mosler-mtr/v1`) | Signs each turn with Ed25519 and ML-DSA-87 (FIPS 204). A batch root adds a third signature, SLH-DSA-SHAKE-256f or 256s (FIPS 205). A vault holder can rederive a commitment's opening salt locally with HMAC-SHA3-256. |
| Verifiable Compliance Receipts (`mosler.vcr.receipt.v1`) | Separates cryptographically checked evidence, hardware attestations and empirical estimates. Covers traffic routed through the monitored gateway. |
| RA-TLS | Parses binary Intel TDX DCAP v4 quotes and AMD SEV-SNP v2 reports. The envelope verifier checks a supplied X.509 chain against a trusted vendor-root SPKI pin and compares signed report data with a live TLS session binding. |
| Offline verifiers | Includes a self-contained browser verifier for evidence bundles and a Node CLI for native verification. |

The v1.1 plan includes `ohttp`, `privacy-pass` and `qif-accountant`. These modules fall outside Tight Core v1.0.

## Quick start

Use these examples as ES modules in a project with the package installed, or from the source checkout using Node's package self-reference.

**Exchange a key and encrypt a message.** Obtain the recipient's public key from a trusted source. Supply the same additional data when opening the envelope.

```js
import assert from 'node:assert/strict'
import {
  generateXWingKeyPair, xwingEncapsulate, xwingDecapsulate, sealDualAead, openDualAead,
} from '@aculeus/mosler-pqc/hybrid-pqc'

const recipient = generateXWingKeyPair()
const { enc, sharedSecret } = xwingEncapsulate(recipient.publicKeyRaw)
const options = { aad: Buffer.from('example/v1') }
const sealed = sealDualAead(sharedSecret, 'hello', options)
const key = xwingDecapsulate(enc, recipient.privateKey)
assert.equal(openDualAead(key, sealed, options).toString(), 'hello')
```

**Verify a turn and its inclusion in a signed batch.** The leaf below commits to the complete signed receipt. A verifier needs the same serialization and independently trusted signer keys.

```js
import assert from 'node:assert/strict'
import { dualHash } from '@aculeus/mosler-pqc/hybrid-pqc'
import {
  generateFastTurnKeyPair, signFastTurnReceipt, verifyFastTurnReceipt,
  buildMerkleReceiptTree, verifyMerkleInclusionProof, generateMerkleReceiptKeyPair,
  signMerkleReceiptRoot, verifyMerkleReceiptRoot,
} from '@aculeus/mosler-pqc/merkle-receipt'

const signer = generateFastTurnKeyPair()
const turn = { seq: 1, action: 'recorded' }
const receipt = signFastTurnReceipt(turn, signer)
assert.ok(verifyFastTurnReceipt(turn, receipt, signer.publicKeys).verified)

const leaf = dualHash(JSON.stringify(receipt))
const tree = buildMerkleReceiptTree([leaf])
const batchSigner = generateMerkleReceiptKeyPair({ slhVariant: 'slh-dsa-shake-256f' })
const anchor = signMerkleReceiptRoot(tree, batchSigner)
assert.ok(verifyMerkleReceiptRoot(anchor, batchSigner.publicKeys).verified)
assert.ok(verifyMerkleInclusionProof(leaf, tree.getProof(0), anchor.root).verified)
```

**Build a signed VCR.** This example records an empty run. Applications supply observed chain entries, observer commitments and hardware evidence as available.

```js
import assert from 'node:assert/strict'
import { generateTripleWitnessKeyPair } from '@aculeus/mosler-pqc/hybrid-pqc'
import { buildVcrReceipt, verifyVcrReceipt } from '@aculeus/mosler-pqc/vcr'

const keys = generateTripleWitnessKeyPair()
const receipt = buildVcrReceipt({ runId: 'example-run', project: 'example', pqKeyBundle: keys })
const check = verifyVcrReceipt(receipt, { pqPublicKeys: keys.publicKeys, requirePqWitness: true })
assert.ok(check.valid, check.errors.join(', '))
```

**Bind a quote to the current TLS connection.** Create the verifier once with the vendor root pins and approved measurements from local policy. Call the returned function with a connected TLS socket, the peer's quote envelope and the locally issued challenge. The verifier shares its replay cache across connections.

```js
import { createRaTlsVerifier, deriveTlsBinding } from '@aculeus/mosler-pqc/ra-tls'

export function checkAttestationWith({ trustedVendorRootSpkis, allowedMeasurements }) {
  const verifier = createRaTlsVerifier({ trustedVendorRootSpkis, allowedMeasurements })
  return (socket, envelope, expectedNonce, expectedEnclavePqPubKeyHash) => {
    const result = verifier.verify(envelope, {
      tlsExporterKey: deriveTlsBinding(socket), expectedNonce, expectedEnclavePqPubKeyHash,
    })
    if (!result.ok) throw new Error(result.reason)
    return result.verifiedClaims
  }
}
```

## Offline verification

Use the installed `mosler-verify` executable (or `node bin/mosler-verify.mjs` in the checkout). Supply the trusted keys separately from the receipt under review.

```sh
mosler-verify vcr receipt.json --pq-keys trusted-keys.json --require-pq --json
mosler-verify merkle anchor.json --pq-keys trusted-keys.json --json
mosler-verify bundle pack.json --org-key org-key.json --require-pq --json
```

For VCRs containing hardware or observer evidence, the library API accepts additional verifier policy and keys. Open `src/verifier/standalone-verifier.html` locally for the browser workflow. It checks classical signatures, evidence structure, dual hashes and DER SPKI fingerprints. A structurally acceptable PQ witness produces amber `requires_native_cli_verifier`. Its FIPS 204/205 signatures require native verification. The [browser Merkle example](SPEC.md#browser-interoperability-vector) reconstructs a three-leaf root using these hash primitives. Use the native Merkle verifier for stand-alone `mosler-mtr/v1` roots and inclusion proofs. The supplied HTML handles evidence bundles and has no entry point for a stand-alone Merkle proof.

## Verification status

All three official CFRG Appendix C known-answer vectors match for public-key derivation and decapsulation. The low-order tests cover the §5.5 combiner behavior for seven Curve25519 encodings. The Ed25519 credential import and WebCrypto signature primitive have also been checked against RFC 8032 §7.1, test 1. These checks cover specified inputs and operations. No completed independent third-party audit is claimed. [X-Wing draft and vectors](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html#appendix-C) · [RFC 8032 vectors](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)

See the [wire formats and trust assumptions](SPEC.md), [measured latency and byte sizes](BENCHMARKS.md), and [private reporting instructions](SECURITY.md).
