// @ts-check
// Mosler Merkle-Tree Post-Quantum Receipts (`mosler-mtr/v1`), mirroring Cloudflare
// Merkle Tree Certificates (MTCs) and RFC 6962/9162 domain-separated Merkle trees:
//   - Deterministic 32-byte HMAC-SHA3-256 local opening salts (`deriveLocalOpeningSalt`)
//     so external commitments remain hiding yet locally openable by the vault holder
//   - Domain-separated dual-hash (`SHA-256 || SHA3-256`) Merkle tree with 0x00 leaf
//     prefix and 0x01 internal node prefix, using non-malleable odd-node promotion
//   - Fast per-turn hybrid leaf receipts (`Ed25519 || ML-DSA-87`, ~1ms / ~4.7 KiB)
//   - Batch/session Merkle-root Triple-Witness anchors (`Ed25519 || ML-DSA-87 ||
//     SLH-DSA-SHAKE-256s` or `SLH-DSA-SHAKE-256f`), binding `schema`, `root`,
//     `leafCount`, and `signerKeys` inside canonical signed bytes
//
// Zero external dependencies (`node:crypto` + `./hybrid-pqc.mjs` only).

import {
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto"
import {
  dualHash,
  generateMlDsaKeyPair,
  generateSlhDsaKeyPair,
  supportsNativePqc,
  tripleWitnessSigningInput,
} from "./hybrid-pqc.mjs"

export const MERKLE_RECEIPT_SCHEMA = "mosler-mtr/v1"
export const MERKLE_LEAF_PREFIX = 0x00
export const MERKLE_NODE_PREFIX = 0x01
export const LOCAL_OPENING_SALT_DOMAIN = "mosler-mtr/v1:local-opening-salt"
export const FAST_TURN_RECEIPT_DOMAIN = "mosler-mtr/v1:fast-turn-receipt"
export const MERKLE_ROOT_ANCHOR_DOMAIN = "mosler-mtr/v1:merkle-root-anchor"
export const SUPPORTED_SLH_VARIANTS = Object.freeze(["slh-dsa-shake-256s", "slh-dsa-shake-256f"])

const DUAL_HASH_RE = /^([0-9a-f]{64}):([0-9a-f]{64})$/u
const CONTROL_CHAR_RE = /[\r\n\0]/u
const LEAF_PREFIX_BUF = Buffer.from([MERKLE_LEAF_PREFIX])
const NODE_PREFIX_BUF = Buffer.from([MERKLE_NODE_PREFIX])

/** @param {string} feature */
function assertNativePqc(feature) {
  if (!supportsNativePqc()) {
    /** @type {Error & { code?: string }} */
    const err = new Error(
      `Native Post-Quantum Cryptography (${feature}) requires Node 24+ with OpenSSL 3.5+ FIPS 203/204/205 support (detected ${process.version}).`,
    )
    err.code = "ERR_PQC_RUNTIME_UNSUPPORTED"
    throw err
  }
}

/**
 * @param {Buffer | Uint8Array | string} input
 * @param {string} [name]
 * @returns {Buffer}
 */
function toBuf(input, name = "input") {
  if (Buffer.isBuffer(input)) return input
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  if (typeof input === "string") return Buffer.from(input, "utf8")
  throw new TypeError(`${name} must be a Buffer, Uint8Array, or string`)
}

/** @param {number} n */
function u32be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`u32be value out of range: ${n}`)
  }
  const buf = Buffer.allocUnsafe(4)
  buf.writeUInt32BE(n, 0)
  return buf
}

/** @param {number} n */
function u64be(n) {
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) {
    throw new RangeError(`Expected non-negative safe integer, got ${String(n)}`)
  }
  const buf = Buffer.allocUnsafe(8)
  buf.writeBigUInt64BE(BigInt(n), 0)
  return buf
}

/** @param {Buffer} buf */
function lenPrefixed(buf) {
  return Buffer.concat([u32be(buf.length), buf])
}

/**
 * Deterministic canonical JSON encoding (lexicographically sorted object keys, no whitespace).
 * Rejects non-finite numbers and bigints so signed bytes are unambiguous across runtimes.
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new TypeError("Canonical JSON does not permit NaN or Infinity")
    }
    if (typeof value === "bigint") {
      throw new TypeError("Canonical JSON does not permit bigint")
    }
    return JSON.stringify(value)
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return JSON.stringify(Buffer.from(value).toString("base64url"))
  }
  if (typeof (/** @type {{ toJSON?: unknown }} */ (value)).toJSON === "function") {
    return canonicalJson((/** @type {{ toJSON: () => unknown }} */ (value)).toJSON())
  }
  if (Array.isArray(value)) {
    return `[${value
      .map((item) => (item === undefined || typeof item === "function" || typeof item === "symbol" ? "null" : canonicalJson(item)))
      .join(",")}]`
  }
  const record = /** @type {Record<string, unknown>} */ (value)
  /** @type {string[]} */
  const parts = []
  for (const key of Object.keys(record).sort()) {
    const item = record[key]
    if (item === undefined || typeof item === "function" || typeof item === "symbol") continue
    parts.push(`${JSON.stringify(key)}:${canonicalJson(item)}`)
  }
  return `{${parts.join(",")}}`
}

/**
 * @param {string} domain
 * @param {string} [label]
 */
function assertCleanDomain(domain, label = "domain") {
  if (typeof domain !== "string" || domain.length === 0 || CONTROL_CHAR_RE.test(domain)) {
    throw new TypeError(`${label} must be a non-empty string without control characters`)
  }
}

/**
 * Computes raw 64-byte dual-hash (`SHA-256(32B) || SHA3-256(32B)`).
 * @param {Buffer} buf
 * @returns {Buffer}
 */
function dualHashRaw64(buf) {
  const sha256 = createHash("sha256").update(buf).digest()
  const sha3 = createHash("sha3-256").update(buf).digest()
  return Buffer.concat([sha256, sha3])
}

/**
 * Formats a 64-byte dual-hash buffer as canonical `"<64-hex-sha256>:<64-hex-sha3-256>"`.
 * @param {Buffer} raw64
 * @returns {string}
 */
function formatDualHash64(raw64) {
  if (raw64.length !== 64) throw new RangeError(`Expected 64-byte dual-hash buffer, got ${raw64.length}`)
  return `${raw64.subarray(0, 32).toString("hex")}:${raw64.subarray(32, 64).toString("hex")}`
}

/**
 * Parses a canonical `"<64-hex-sha256>:<64-hex-sha3-256>"` string into its 64-byte raw Buffer.
 * @param {unknown} value
 * @returns {Buffer | null}
 */
function parseDualHash64(value) {
  if (typeof value !== "string") return null
  const match = DUAL_HASH_RE.exec(value)
  if (!match) return null
  return Buffer.concat([Buffer.from(match[1], "hex"), Buffer.from(match[2], "hex")])
}

/**
 * Decodes a strictly canonical unpadded base64url string into a Buffer, returning null if malformed.
 * @param {unknown} value
 * @returns {Buffer | null}
 */
function decodeCanonicalBase64Url(value) {
  if (typeof value !== "string" || value.length === 0) return null
  const buf = Buffer.from(value, "base64url")
  if (buf.length === 0 || buf.toString("base64url") !== value) return null
  return buf
}

/**
 * Normalizes a leaf digest input (`Buffer | Uint8Array | string | { sha256, sha3_256 }`)
 * into canonical raw bytes for Merkle leaf hashing.
 * Passing `dualHash(x)` or `dualHash(x).combined` yields identical leaf bytes.
 * @param {Buffer | Uint8Array | string | { sha256: string, sha3_256: string, combined?: string }} leafDigest
 * @returns {Buffer}
 */
function normalizeLeafBytes(leafDigest) {
  if (Buffer.isBuffer(leafDigest)) return leafDigest
  if (leafDigest instanceof Uint8Array) {
    return Buffer.from(leafDigest.buffer, leafDigest.byteOffset, leafDigest.byteLength)
  }
  if (typeof leafDigest === "string") {
    if (leafDigest.length === 0) throw new TypeError("Merkle leaf digest string must be non-empty")
    return Buffer.from(leafDigest, "utf8")
  }
  if (
    leafDigest &&
    typeof leafDigest === "object" &&
    typeof leafDigest.sha256 === "string" &&
    typeof leafDigest.sha3_256 === "string"
  ) {
    const combined = `${leafDigest.sha256}:${leafDigest.sha3_256}`
    if (!DUAL_HASH_RE.test(combined)) {
      throw new TypeError("Merkle leaf dual-hash object must contain 64-char lowercase hex sha256 and sha3_256")
    }
    return Buffer.from(combined, "ascii")
  }
  throw new TypeError("Merkle leaf digest must be a Buffer, Uint8Array, non-empty string, or dualHash object")
}

/**
 * Normalizes a turn payload (`Buffer | Uint8Array | string | object`) into canonical UTF-8 bytes.
 * @param {Buffer | Uint8Array | string | Record<string, unknown>} payload
 * @returns {Buffer}
 */
function normalizePayloadBytes(payload) {
  if (Buffer.isBuffer(payload)) return payload
  if (payload instanceof Uint8Array) return Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength)
  if (typeof payload === "string") return Buffer.from(payload, "utf8")
  if (payload !== null && typeof payload === "object") {
    return Buffer.from(canonicalJson(payload), "utf8")
  }
  throw new TypeError("Turn payload must be a Buffer, Uint8Array, string, or JSON-serializable object")
}

// ---------------------------------------------------------------------------
// 1. Deterministic Local Opening Salts (HMAC-SHA3-256) & Salted Commitments
// ---------------------------------------------------------------------------

/**
 * Derives a deterministic 32-byte local opening salt via `HMAC-SHA3-256` from a customer-held
 * `localVaultSeed` and unambiguous length-prefixed coordinates `{ runId, seq, slot }`.
 *
 * Security property: without `localVaultSeed`, commitments salted with this output are
 * computationally hiding externally; with `localVaultSeed`, the customer can deterministically
 * recompute the exact salt to locally open and audit any historical commitment without storing
 * per-turn random salts in a separate database.
 *
 * @param {Buffer | Uint8Array | string} localVaultSeed
 * @param {{ runId: string, seq: number, slot: string | number }} coords
 * @returns {Buffer} 32-byte deterministic local opening salt
 */
export function deriveLocalOpeningSalt(localVaultSeed, coords) {
  const seedBuf = toBuf(localVaultSeed, "localVaultSeed")
  if (seedBuf.length < 32) {
    throw new RangeError(`localVaultSeed must be at least 32 bytes, got ${seedBuf.length}`)
  }
  if (!coords || typeof coords !== "object") {
    throw new TypeError("deriveLocalOpeningSalt requires a { runId, seq, slot } object")
  }
  const { runId, seq, slot } = coords
  if (typeof runId !== "string" || runId.length === 0) {
    throw new TypeError("runId must be a non-empty string")
  }
  const seqBuf = u64be(seq)
  /** @type {string} */
  let slotTagged
  if (typeof slot === "string" && slot.length > 0) {
    slotTagged = `s:${slot}`
  } else if (typeof slot === "number" && Number.isSafeInteger(slot) && slot >= 0) {
    slotTagged = `n:${slot}`
  } else {
    throw new TypeError("slot must be a non-empty string or non-negative safe integer")
  }

  const info = Buffer.concat([
    lenPrefixed(Buffer.from(LOCAL_OPENING_SALT_DOMAIN, "utf8")),
    lenPrefixed(Buffer.from(runId, "utf8")),
    seqBuf,
    lenPrefixed(Buffer.from(slotTagged, "utf8")),
  ])
  return createHmac("sha3-256", seedBuf).update(info).digest()
}

/**
 * Computes a hiding dual-hash commitment (`SHA-256 || SHA3-256`) over `(salt, value)` with
 * unambiguous length-prefixed framing. Suitable for external receipt leaves opened locally via
 * `deriveLocalOpeningSalt`.
 * @param {Buffer | Uint8Array | string | Record<string, unknown>} value
 * @param {Buffer | Uint8Array} salt
 */
export function computeSaltedCommitment(value, salt) {
  const saltBuf = toBuf(salt, "salt")
  if (saltBuf.length < 32) {
    throw new RangeError(`Commitment salt must be at least 32 bytes, got ${saltBuf.length}`)
  }
  const valueBuf = normalizePayloadBytes(value)
  const framed = Buffer.concat([lenPrefixed(saltBuf), lenPrefixed(valueBuf)])
  return dualHash(framed)
}

/**
 * Verifies a local opening `(value, salt)` against an expected dual-hash commitment in constant time.
 * @param {Buffer | Uint8Array | string | Record<string, unknown>} value
 * @param {Buffer | Uint8Array} salt
 * @param {string | { sha256: string, sha3_256: string, combined?: string }} expectedCommitment
 * @returns {boolean}
 */
export function verifySaltedCommitment(value, salt, expectedCommitment) {
  const expectedStr =
    typeof expectedCommitment === "string"
      ? expectedCommitment
      : expectedCommitment && typeof expectedCommitment === "object"
        ? `${expectedCommitment.sha256}:${expectedCommitment.sha3_256}`
        : null
  const expected64 = parseDualHash64(expectedStr)
  if (!expected64) return false
  try {
    const computed = computeSaltedCommitment(value, salt)
    const computed64 = parseDualHash64(computed.combined)
    return computed64 !== null && timingSafeEqual(computed64, expected64)
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------
// 2. Domain-Separated Dual-Hash (SHA-256 || SHA3-256) Merkle Tree
// ---------------------------------------------------------------------------

/**
 * Computes a domain-separated Merkle leaf hash:
 *   `SHA-256(0x00 || leafBytes) : SHA3-256(0x00 || leafBytes)`
 * @param {Buffer | Uint8Array | string | { sha256: string, sha3_256: string, combined?: string }} leafDigest
 * @returns {string}
 */
export function hashMerkleLeaf(leafDigest) {
  const leafBytes = normalizeLeafBytes(leafDigest)
  return formatDualHash64(dualHashRaw64(Buffer.concat([LEAF_PREFIX_BUF, leafBytes])))
}

/**
 * Computes a domain-separated Merkle internal node hash:
 *   `SHA-256(0x01 || left64 || right64) : SHA3-256(0x01 || left64 || right64)`
 * @param {string} leftHash
 * @param {string} rightHash
 * @returns {string}
 */
export function hashMerkleNode(leftHash, rightHash) {
  const left64 = parseDualHash64(leftHash)
  const right64 = parseDualHash64(rightHash)
  if (!left64 || !right64) {
    throw new TypeError("Merkle internal node children must be valid dual-hash strings")
  }
  return formatDualHash64(dualHashRaw64(Buffer.concat([NODE_PREFIX_BUF, left64, right64])))
}

/**
 * Computes the canonical expected sibling position sequence for `(index, leafCount)`
 * under RFC 6962 / RFC 9162 odd-node promotion (prevents duplicate-sibling tree malleability).
 * @param {number} index
 * @param {number} leafCount
 * @returns {Array<"left" | "right">}
 */
function expectedProofPositions(index, leafCount) {
  /** @type {Array<"left" | "right">} */
  const positions = []
  let idx = index
  let width = leafCount
  while (width > 1) {
    if (idx % 2 === 1) {
      positions.push("left")
    } else if (idx + 1 < width) {
      positions.push("right")
    }
    // Else: idx is the final unpaired node at an odd level and is promoted without duplicating.
    idx = Math.floor(idx / 2)
    width = Math.ceil(width / 2)
  }
  return positions
}

/**
 * Builds a domain-separated dual-hash (`SHA-256 || SHA3-256`) Merkle receipt tree over
 * `leafDigests`, using `0x00` leaf domain separation, `0x01` internal node domain separation,
 * and RFC 6962/9162 odd-node promotion (no duplicate-sibling CVE-2012-2459 malleability).
 *
 * @param {readonly (Buffer | Uint8Array | string | { sha256: string, sha3_256: string, combined?: string })[]} leafDigests
 */
export function buildMerkleReceiptTree(leafDigests) {
  if (!Array.isArray(leafDigests) || leafDigests.length === 0) {
    throw new RangeError("buildMerkleReceiptTree requires a non-empty array of leaf digests")
  }

  /** @type {Buffer[][]} */
  const rawLevels = []
  /** @type {Buffer[]} */
  const leafLevel = leafDigests.map((leaf) =>
    dualHashRaw64(Buffer.concat([LEAF_PREFIX_BUF, normalizeLeafBytes(leaf)])),
  )
  rawLevels.push(leafLevel)

  let current = leafLevel
  while (current.length > 1) {
    /** @type {Buffer[]} */
    const next = []
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(dualHashRaw64(Buffer.concat([NODE_PREFIX_BUF, current[i], current[i + 1]])))
      } else {
        // Promote unpaired odd trailing node without duplicating (RFC 6962 / RFC 9162).
        next.push(current[i])
      }
    }
    rawLevels.push(next)
    current = next
  }

  /** @type {readonly (readonly string[])[]} */
  const tree = Object.freeze(
    rawLevels.map((level) => Object.freeze(level.map((node) => formatDualHash64(node)))),
  )
  const leafCount = leafDigests.length
  const root = tree[tree.length - 1][0]

  /**
   * Generates a canonical Merkle inclusion proof for the leaf at `index`.
   * @param {number} index
   */
  function getProof(index) {
    if (!Number.isInteger(index) || index < 0 || index >= leafCount) {
      throw new RangeError(`Merkle leaf index ${index} out of bounds [0, ${leafCount - 1}]`)
    }
    /** @type {Array<{ position: "left" | "right", hash: string }>} */
    const steps = []
    let idx = index
    for (let levelIdx = 0; levelIdx < tree.length - 1; levelIdx++) {
      const level = tree[levelIdx]
      if (idx % 2 === 1) {
        steps.push({ position: "left", hash: level[idx - 1] })
      } else if (idx + 1 < level.length) {
        steps.push({ position: "right", hash: level[idx + 1] })
      }
      idx = Math.floor(idx / 2)
    }
    return {
      schema: MERKLE_RECEIPT_SCHEMA,
      index,
      leafCount,
      leafHash: tree[0][index],
      root,
      steps,
    }
  }

  return {
    schema: MERKLE_RECEIPT_SCHEMA,
    root,
    tree,
    leafCount,
    getProof,
  }
}

/**
 * Verifies a Merkle inclusion proof for `leafDigest` against `expectedRoot`.
 * Enforces `0x00`/`0x01` domain separation, canonical RFC 6962/9162 path shape for
 * `(proof.index, proof.leafCount)`, and constant-time comparison over both SHA-256 and SHA3-256.
 *
 * @param {Buffer | Uint8Array | string | { sha256: string, sha3_256: string, combined?: string }} leafDigest
 * @param {{
 *   schema?: string,
 *   index: number,
 *   leafCount: number,
 *   leafHash?: string,
 *   root?: string,
 *   steps: readonly { position: "left" | "right", hash: string }[]
 * }} proof
 * @param {string} expectedRoot
 */
export function verifyMerkleInclusionProof(leafDigest, proof, expectedRoot) {
  const expectedRoot64 = parseDualHash64(expectedRoot)
  if (!expectedRoot64) {
    return { verified: false, reason: "invalid_expected_root" }
  }
  if (!proof || typeof proof !== "object" || !Array.isArray(proof.steps)) {
    return { verified: false, reason: "invalid_proof_structure" }
  }
  if (proof.schema !== undefined && proof.schema !== MERKLE_RECEIPT_SCHEMA) {
    return { verified: false, reason: "schema_mismatch" }
  }
  if (
    !Number.isInteger(proof.leafCount) ||
    proof.leafCount < 1 ||
    !Number.isInteger(proof.index) ||
    proof.index < 0 ||
    proof.index >= proof.leafCount
  ) {
    return { verified: false, reason: "invalid_proof_bounds" }
  }
  if (proof.root !== undefined && proof.root !== expectedRoot) {
    return { verified: false, reason: "proof_root_mismatch" }
  }

  const expectedPositions = expectedProofPositions(proof.index, proof.leafCount)
  if (proof.steps.length !== expectedPositions.length) {
    return { verified: false, reason: "proof_path_length_mismatch" }
  }

  /** @type {Buffer} */
  let leafBytes
  try {
    leafBytes = normalizeLeafBytes(leafDigest)
  } catch {
    return { verified: false, reason: "invalid_leaf_digest" }
  }

  let acc = dualHashRaw64(Buffer.concat([LEAF_PREFIX_BUF, leafBytes]))
  const leafHash = formatDualHash64(acc)
  if (proof.leafHash !== undefined && proof.leafHash !== leafHash) {
    return { verified: false, reason: "leaf_hash_mismatch", leafHash }
  }

  for (let i = 0; i < proof.steps.length; i++) {
    const step = proof.steps[i]
    if (!step || typeof step !== "object" || step.position !== expectedPositions[i]) {
      return { verified: false, reason: "proof_step_position_mismatch", leafHash }
    }
    const sibling64 = parseDualHash64(step.hash)
    if (!sibling64) {
      return { verified: false, reason: "invalid_sibling_hash", leafHash }
    }
    acc =
      step.position === "left"
        ? dualHashRaw64(Buffer.concat([NODE_PREFIX_BUF, sibling64, acc]))
        : dualHashRaw64(Buffer.concat([NODE_PREFIX_BUF, acc, sibling64]))
  }

  const computedRoot = formatDualHash64(acc)
  const verified = timingSafeEqual(acc, expectedRoot64)
  return {
    verified,
    reason: verified ? "ok" : "root_mismatch",
    leafHash,
    computedRoot,
  }
}

// ---------------------------------------------------------------------------
// 3. Key Bundle Generators & Fingerprint Verification Helpers
// ---------------------------------------------------------------------------

/**
 * Generates a fast per-turn hybrid key pair (`Ed25519 || ML-DSA-87`).
 */
export function generateFastTurnKeyPair() {
  assertNativePqc("Fast Turn Receipt (Ed25519 + ML-DSA-87)")
  const ed25519 = generateKeyPairSync("ed25519")
  const mlDsa87 = generateMlDsaKeyPair("ml-dsa-87")
  const edDer = ed25519.publicKey.export({ format: "der", type: "spki" })
  const mlDer = mlDsa87.publicKey.export({ format: "der", type: "spki" })
  const publicKeys = Object.freeze({
    scheme: "mosler-mtr-fast-v1",
    ed25519PublicPem: String(ed25519.publicKey.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: mlDsa87.publicKeyPem,
    fingerprint: dualHash(Buffer.concat([edDer, mlDer])).combined,
  })
  return {
    scheme: "mosler-mtr-fast-v1",
    ed25519,
    mlDsa87,
    publicKeys,
  }
}

/**
 * Generates a Triple-Witness key pair for `mosler-mtr/v1` Merkle-root anchoring:
 *   `Ed25519 || ML-DSA-87 || SLH-DSA-SHAKE-256s` (default: compact 29.8 KiB archival root witness)
 *   or `Ed25519 || ML-DSA-87 || SLH-DSA-SHAKE-256f` (fast 49.9 KiB witness).
 * @param {{ slhVariant?: "slh-dsa-shake-256s" | "slh-dsa-shake-256f" }} [options]
 */
export function generateMerkleReceiptKeyPair({ slhVariant = "slh-dsa-shake-256s" } = {}) {
  if (slhVariant !== "slh-dsa-shake-256s" && slhVariant !== "slh-dsa-shake-256f") {
    throw new TypeError(`Unsupported SLH-DSA variant for mosler-mtr/v1: ${String(slhVariant)}`)
  }
  assertNativePqc(`Merkle Receipt Root (${slhVariant})`)
  const ed25519 = generateKeyPairSync("ed25519")
  const mlDsa87 = generateMlDsaKeyPair("ml-dsa-87")
  const slhDsa = generateSlhDsaKeyPair(slhVariant)

  const edDer = ed25519.publicKey.export({ format: "der", type: "spki" })
  const mlDer = mlDsa87.publicKey.export({ format: "der", type: "spki" })
  const slhDer = slhDsa.publicKey.export({ format: "der", type: "spki" })
  const ed25519PublicPem = String(ed25519.publicKey.export({ format: "pem", type: "spki" }))
  const mlDsa87PublicPem = mlDsa87.publicKeyPem
  const slhDsaPublicPem = slhDsa.publicKeyPem
  const fingerprint = dualHash(Buffer.concat([edDer, mlDer, slhDer])).combined

  const publicKeys = Object.freeze({
    scheme: MERKLE_RECEIPT_SCHEMA,
    slhDsaAlgorithm: slhVariant,
    ed25519PublicPem,
    mlDsa87PublicPem,
    slhDsaPublicPem,
    ...(slhVariant === "slh-dsa-shake-256f"
      ? { slhDsaShake256fPublicPem: slhDsaPublicPem }
      : { slhDsaShake256sPublicPem: slhDsaPublicPem }),
    fingerprint,
  })

  return {
    scheme: MERKLE_RECEIPT_SCHEMA,
    slhVariant,
    ed25519,
    mlDsa87,
    slhDsa,
    ...(slhVariant === "slh-dsa-shake-256f" ? { slhDsaShake256f: slhDsa } : { slhDsaShake256s: slhDsa }),
    publicKeys,
  }
}

/**
 * Recomputes canonical DER SPKI fingerprint for a fast-turn public key pair (`Ed25519 || ML-DSA-87`).
 * @param {{ ed25519PublicPem: string, mlDsa87PublicPem: string }} keys
 */
function parseFastSignerKeys(keys) {
  if (!keys || typeof keys !== "object") {
    throw new TypeError("Fast turn signerKeys must be an object")
  }
  const edKey = createPublicKey(keys.ed25519PublicPem)
  if (edKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Fast turn slot 1 public key must be ed25519")
  }
  const mlKey = createPublicKey(keys.mlDsa87PublicPem)
  if (mlKey.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Fast turn slot 2 public key must be ml-dsa-87")
  }
  const edDer = edKey.export({ format: "der", type: "spki" })
  const mlDer = mlKey.export({ format: "der", type: "spki" })
  const fingerprint = dualHash(Buffer.concat([edDer, mlDer])).combined
  return {
    edKey,
    mlKey,
    ed25519PublicPem: String(edKey.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: String(mlKey.export({ format: "pem", type: "spki" })),
    fingerprint,
  }
}

/**
 * Recomputes canonical DER SPKI fingerprint for a Merkle-root Triple-Witness public key bundle.
 * Accepts either `mosler-mtr/v1` `signerKeys`/`publicKeys` or `generateTripleWitnessKeyPair().publicKeys`.
 * @param {{
 *   ed25519PublicPem: string,
 *   mlDsa87PublicPem: string,
 *   slhDsaAlgorithm?: string,
 *   slhDsaPublicPem?: string,
 *   slhDsaShake256sPublicPem?: string,
 *   slhDsaShake256fPublicPem?: string,
 * }} keys
 */
function parseRootSignerKeys(keys) {
  if (!keys || typeof keys !== "object") {
    throw new TypeError("Merkle root signerKeys must be an object")
  }
  const edKey = createPublicKey(keys.ed25519PublicPem)
  if (edKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Merkle root slot 1 public key must be ed25519")
  }
  const mlKey = createPublicKey(keys.mlDsa87PublicPem)
  if (mlKey.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Merkle root slot 2 public key must be ml-dsa-87")
  }
  const slhPem = keys.slhDsaPublicPem ?? keys.slhDsaShake256sPublicPem ?? keys.slhDsaShake256fPublicPem
  if (typeof slhPem !== "string" || slhPem.length === 0) {
    throw new TypeError("Merkle root slot 3 SLH-DSA public key PEM is required")
  }
  const slhKey = createPublicKey(slhPem)
  const slhAlg = slhKey.asymmetricKeyType
  if (slhAlg !== "slh-dsa-shake-256s" && slhAlg !== "slh-dsa-shake-256f") {
    throw new TypeError(`Merkle root slot 3 public key must be slh-dsa-shake-256s or slh-dsa-shake-256f, got ${String(slhAlg)}`)
  }
  if (keys.slhDsaAlgorithm !== undefined && keys.slhDsaAlgorithm !== slhAlg) {
    throw new TypeError("Declared slhDsaAlgorithm does not match SLH-DSA public key SPKI algorithm")
  }
  const edDer = edKey.export({ format: "der", type: "spki" })
  const mlDer = mlKey.export({ format: "der", type: "spki" })
  const slhDer = slhKey.export({ format: "der", type: "spki" })
  const fingerprint = dualHash(Buffer.concat([edDer, mlDer, slhDer])).combined
  return {
    edKey,
    mlKey,
    slhKey,
    slhDsaAlgorithm: /** @type {"slh-dsa-shake-256s" | "slh-dsa-shake-256f"} */ (slhAlg),
    ed25519PublicPem: String(edKey.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: String(mlKey.export({ format: "pem", type: "spki" })),
    slhDsaPublicPem: String(slhKey.export({ format: "pem", type: "spki" })),
    fingerprint,
  }
}

// ---------------------------------------------------------------------------
// 4. Fast Per-Turn Leaf Signature Helper (Ed25519 || ML-DSA-87, ~1ms / 4.7 KiB)
// ---------------------------------------------------------------------------

/**
 * Signs a single turn payload under `Ed25519 || ML-DSA-87` (~1ms, ~4.7 KiB total signatures),
 * binding `schema: "mosler-mtr/v1"`, `payloadDigest`, and `signerKeys` inside canonical signed bytes.
 * Accepts key bundles from `generateFastTurnKeyPair()`, `generateMerkleReceiptKeyPair()`,
 * or `generateTripleWitnessKeyPair()`.
 *
 * @param {Buffer | Uint8Array | string | Record<string, unknown>} turnPayload
 * @param {{
 *   ed25519: { privateKey: import("node:crypto").KeyObject },
 *   mlDsa87: { privateKey: import("node:crypto").KeyObject },
 * }} keyBundle
 * @param {{ domain?: string }} [options]
 */
export function signFastTurnReceipt(turnPayload, keyBundle, { domain = FAST_TURN_RECEIPT_DOMAIN } = {}) {
  assertNativePqc("Fast Turn Receipt sign")
  assertCleanDomain(domain, "Fast turn receipt domain")
  if (keyBundle?.ed25519?.privateKey?.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Fast turn receipt signing requires an ed25519 private key in slot 1")
  }
  if (keyBundle?.mlDsa87?.privateKey?.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Fast turn receipt signing requires an ml-dsa-87 private key in slot 2")
  }

  const edPub = createPublicKey(keyBundle.ed25519.privateKey)
  const mlPub = createPublicKey(keyBundle.mlDsa87.privateKey)
  const edDer = edPub.export({ format: "der", type: "spki" })
  const mlDer = mlPub.export({ format: "der", type: "spki" })
  const signerKeys = {
    ed25519PublicPem: String(edPub.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: String(mlPub.export({ format: "pem", type: "spki" })),
    fingerprint: dualHash(Buffer.concat([edDer, mlDer])).combined,
  }

  const payloadBytes = normalizePayloadBytes(turnPayload)
  const payloadDigest = dualHash(payloadBytes)
  const signedBody = {
    schema: MERKLE_RECEIPT_SCHEMA,
    kind: "fast-turn-receipt",
    domain,
    payloadDigest: payloadDigest.combined,
    signerKeys,
  }
  const canonicalBytes = Buffer.from(canonicalJson(signedBody), "utf8")
  const signingInput = tripleWitnessSigningInput(domain, dualHashRaw64(canonicalBytes))

  const edSig = sign(null, signingInput, keyBundle.ed25519.privateKey)
  const mlSig = sign(null, signingInput, keyBundle.mlDsa87.privateKey)

  return {
    schema: MERKLE_RECEIPT_SCHEMA,
    kind: "fast-turn-receipt",
    domain,
    payloadDigest,
    signerKeys,
    signatures: {
      ed25519: edSig.toString("base64url"),
      ml_dsa_87: mlSig.toString("base64url"),
    },
    sizes: {
      ed25519Bytes: edSig.length,
      mlDsa87Bytes: mlSig.length,
      totalSignatureBytes: edSig.length + mlSig.length,
    },
  }
}

/**
 * Verifies a fast per-turn hybrid receipt (`Ed25519 || ML-DSA-87`). Fails closed if either
 * signature fails, the payload dual-hash mismatches, the canonical `signerKeys` DER SPKI
 * fingerprint mismatches, or the optional `expectedPublicKeys` pin disagrees.
 *
 * @param {Buffer | Uint8Array | string | Record<string, unknown>} turnPayload
 * @param {any} receipt
 * @param {string | { ed25519PublicPem?: string, mlDsa87PublicPem?: string, fingerprint?: string } | null} [expectedPublicKeys]
 * @param {{ domain?: string }} [options]
 */
export function verifyFastTurnReceipt(
  turnPayload,
  receipt,
  expectedPublicKeys = null,
  { domain = FAST_TURN_RECEIPT_DOMAIN } = {},
) {
  assertNativePqc("Fast Turn Receipt verify")
  const fail = (/** @type {string} */ reason) => ({
    verified: false,
    reason,
    families: { ed25519: false, mlDsa87: false },
  })
  if (typeof domain !== "string" || domain.length === 0 || CONTROL_CHAR_RE.test(domain)) {
    return fail("invalid_domain")
  }
  if (
    !receipt ||
    typeof receipt !== "object" ||
    receipt.schema !== MERKLE_RECEIPT_SCHEMA ||
    receipt.kind !== "fast-turn-receipt" ||
    !receipt.signatures ||
    !receipt.signerKeys
  ) {
    return fail("invalid_receipt_structure")
  }
  if (receipt.domain !== domain) {
    return fail("domain_mismatch")
  }

  /** @type {Buffer} */
  let payloadBytes
  try {
    payloadBytes = normalizePayloadBytes(turnPayload)
  } catch {
    return fail("invalid_payload")
  }
  const expectedDigest = dualHash(payloadBytes)
  if (
    receipt.payloadDigest?.sha256 !== expectedDigest.sha256 ||
    receipt.payloadDigest?.sha3_256 !== expectedDigest.sha3_256
  ) {
    return fail("payload_digest_mismatch")
  }

  let parsed
  try {
    parsed = parseFastSignerKeys(receipt.signerKeys)
  } catch {
    return fail("invalid_signer_keys")
  }
  if (
    receipt.signerKeys.ed25519PublicPem !== parsed.ed25519PublicPem ||
    receipt.signerKeys.mlDsa87PublicPem !== parsed.mlDsa87PublicPem ||
    receipt.signerKeys.fingerprint !== parsed.fingerprint
  ) {
    return fail("signer_key_fingerprint_mismatch")
  }

  if (expectedPublicKeys !== null && expectedPublicKeys !== undefined) {
    if (typeof expectedPublicKeys === "string") {
      if (expectedPublicKeys !== parsed.fingerprint) return fail("expected_key_pin_mismatch")
    } else if (typeof expectedPublicKeys === "object") {
      if (expectedPublicKeys.ed25519PublicPem || expectedPublicKeys.mlDsa87PublicPem) {
        try {
          const pinned = parseFastSignerKeys(
            /** @type {{ ed25519PublicPem: string, mlDsa87PublicPem: string }} */ (expectedPublicKeys),
          )
          if (pinned.fingerprint !== parsed.fingerprint) return fail("expected_key_pin_mismatch")
        } catch {
          return fail("invalid_expected_public_keys")
        }
      }
      if (expectedPublicKeys.fingerprint !== undefined && expectedPublicKeys.fingerprint !== parsed.fingerprint) {
        return fail("expected_key_pin_mismatch")
      }
    } else {
      return fail("invalid_expected_public_keys")
    }
  }

  const signedBody = {
    schema: MERKLE_RECEIPT_SCHEMA,
    kind: "fast-turn-receipt",
    domain,
    payloadDigest: expectedDigest.combined,
    signerKeys: {
      ed25519PublicPem: parsed.ed25519PublicPem,
      mlDsa87PublicPem: parsed.mlDsa87PublicPem,
      fingerprint: parsed.fingerprint,
    },
  }
  const canonicalBytes = Buffer.from(canonicalJson(signedBody), "utf8")
  const signingInput = tripleWitnessSigningInput(domain, dualHashRaw64(canonicalBytes))

  let edOk = false
  let mlOk = false
  const edSig = decodeCanonicalBase64Url(receipt.signatures.ed25519)
  const mlSig = decodeCanonicalBase64Url(receipt.signatures.ml_dsa_87)
  try {
    if (edSig) edOk = verify(null, signingInput, parsed.edKey, edSig)
  } catch {}
  try {
    if (mlSig) mlOk = verify(null, signingInput, parsed.mlKey, mlSig)
  } catch {}

  const verified = edOk && mlOk
  return {
    verified,
    reason: verified ? "ok" : (!edOk ? "ed25519_invalid" : "ml_dsa_87_invalid"),
    families: { ed25519: edOk, mlDsa87: mlOk },
    payloadDigest: expectedDigest,
    keyFingerprint: parsed.fingerprint,
  }
}

// ---------------------------------------------------------------------------
// 5. Batch/Session Merkle-Root Triple-Witness Anchor (mosler-mtr/v1)
// ---------------------------------------------------------------------------

/**
 * Signs a `mosler-mtr/v1` Merkle root anchor under all three independent signature families:
 *   `Ed25519 || ML-DSA-87 || SLH-DSA-SHAKE-256s` (or `SLH-DSA-SHAKE-256f`).
 *
 * Binds `schema: "mosler-mtr/v1"`, `root`, `leafCount`, and `signerKeys` (plus optional `metadata`)
 * directly INSIDE the canonical signed bytes, preventing key substitution, algorithm downgrade,
 * or leaf-count manipulation without invalidating all three witnesses.
 *
 * @param {{ root: string, leafCount: number }} treeOrDescriptor
 * @param {{
 *   ed25519: { privateKey: import("node:crypto").KeyObject },
 *   mlDsa87: { privateKey: import("node:crypto").KeyObject },
 *   slhDsa?: { privateKey: import("node:crypto").KeyObject },
 *   slhDsaShake256s?: { privateKey: import("node:crypto").KeyObject },
 *   slhDsaShake256f?: { privateKey: import("node:crypto").KeyObject },
 * }} keyBundle
 * @param {{ domain?: string, metadata?: Record<string, unknown> | null }} [options]
 */
export function signMerkleReceiptRoot(
  treeOrDescriptor,
  keyBundle,
  { domain = MERKLE_ROOT_ANCHOR_DOMAIN, metadata = null } = {},
) {
  assertNativePqc("Merkle Receipt Root sign")
  assertCleanDomain(domain, "Merkle receipt root domain")

  if (!treeOrDescriptor || typeof treeOrDescriptor !== "object") {
    throw new TypeError("signMerkleReceiptRoot requires a { root, leafCount } descriptor")
  }
  const { root, leafCount } = treeOrDescriptor
  if (!parseDualHash64(root)) {
    throw new TypeError("Merkle root must be a canonical dual-hash string (<64-hex>:<64-hex>)")
  }
  if (!Number.isInteger(leafCount) || leafCount < 1) {
    throw new RangeError(`Merkle leafCount must be a positive integer, got ${String(leafCount)}`)
  }

  const edPriv = keyBundle?.ed25519?.privateKey
  if (edPriv?.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Merkle root signing requires an ed25519 private key in slot 1")
  }
  const mlPriv = keyBundle?.mlDsa87?.privateKey
  if (mlPriv?.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Merkle root signing requires an ml-dsa-87 private key in slot 2")
  }
  const slhPriv =
    keyBundle?.slhDsa?.privateKey ??
    keyBundle?.slhDsaShake256s?.privateKey ??
    keyBundle?.slhDsaShake256f?.privateKey
  const slhAlg = slhPriv?.asymmetricKeyType
  if (slhAlg !== "slh-dsa-shake-256s" && slhAlg !== "slh-dsa-shake-256f") {
    throw new TypeError(
      `Merkle root signing requires an slh-dsa-shake-256s or slh-dsa-shake-256f private key in slot 3, got ${String(slhAlg)}`,
    )
  }

  const edPub = createPublicKey(edPriv)
  const mlPub = createPublicKey(mlPriv)
  const slhPub = createPublicKey(/** @type {import("node:crypto").KeyObject} */ (slhPriv))
  const edDer = edPub.export({ format: "der", type: "spki" })
  const mlDer = mlPub.export({ format: "der", type: "spki" })
  const slhDer = slhPub.export({ format: "der", type: "spki" })

  const signerKeys = {
    ed25519PublicPem: String(edPub.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: String(mlPub.export({ format: "pem", type: "spki" })),
    slhDsaAlgorithm: /** @type {"slh-dsa-shake-256s" | "slh-dsa-shake-256f"} */ (slhAlg),
    slhDsaPublicPem: String(slhPub.export({ format: "pem", type: "spki" })),
    fingerprint: dualHash(Buffer.concat([edDer, mlDer, slhDer])).combined,
  }

  const signedObject = {
    schema: MERKLE_RECEIPT_SCHEMA,
    root,
    leafCount,
    signerKeys,
    ...(metadata !== null && metadata !== undefined ? { metadata } : {}),
  }
  const canonicalSignedBytes = Buffer.from(canonicalJson(signedObject), "utf8")
  const canonicalDigest = dualHash(canonicalSignedBytes)
  const signingInput = tripleWitnessSigningInput(domain, dualHashRaw64(canonicalSignedBytes))

  const edSig = sign(null, signingInput, edPriv)
  const mlSig = sign(null, signingInput, mlPriv)
  const slhSig = sign(null, signingInput, /** @type {import("node:crypto").KeyObject} */ (slhPriv))

  return {
    schema: MERKLE_RECEIPT_SCHEMA,
    domain,
    root,
    leafCount,
    ...(metadata !== null && metadata !== undefined ? { metadata } : {}),
    signerKeys,
    slhAlgorithm: /** @type {"slh-dsa-shake-256s" | "slh-dsa-shake-256f"} */ (slhAlg),
    canonicalDigest,
    signatures: {
      ed25519: edSig.toString("base64url"),
      ml_dsa_87: mlSig.toString("base64url"),
      slh_dsa: slhSig.toString("base64url"),
    },
    sizes: {
      ed25519Bytes: edSig.length,
      mlDsa87Bytes: mlSig.length,
      slhDsaBytes: slhSig.length,
      totalSignatureBytes: edSig.length + mlSig.length + slhSig.length,
    },
  }
}

/**
 * Verifies a `mosler-mtr/v1` Merkle-root Triple-Witness anchor (`Ed25519 || ML-DSA-87 ||
 * SLH-DSA-SHAKE-256s/256f`). Fails closed if ANY signature fails, if `schema`/`root`/`leafCount`/
 * `signerKeys` canonical bytes mismatch, if any key slot algorithm is downgraded, or if the
 * optional `expectedPublicKeys` / `expectedRoot` / `expectedLeafCount` pins disagree.
 *
 * @param {any} anchor
 * @param {string | {
 *   ed25519PublicPem?: string,
 *   mlDsa87PublicPem?: string,
 *   slhDsaAlgorithm?: string,
 *   slhDsaPublicPem?: string,
 *   slhDsaShake256sPublicPem?: string,
 *   slhDsaShake256fPublicPem?: string,
 *   fingerprint?: string,
 * } | null} [expectedPublicKeys]
 * @param {{ domain?: string, expectedRoot?: string | null, expectedLeafCount?: number | null }} [options]
 */
export function verifyMerkleReceiptRoot(
  anchor,
  expectedPublicKeys = null,
  { domain = MERKLE_ROOT_ANCHOR_DOMAIN, expectedRoot = null, expectedLeafCount = null } = {},
) {
  assertNativePqc("Merkle Receipt Root verify")
  const fail = (/** @type {string} */ reason) => ({
    verified: false,
    reason,
    families: { ed25519: false, mlDsa87: false, slhDsa: false },
  })
  if (typeof domain !== "string" || domain.length === 0 || CONTROL_CHAR_RE.test(domain)) {
    return fail("invalid_domain")
  }
  if (
    !anchor ||
    typeof anchor !== "object" ||
    anchor.schema !== MERKLE_RECEIPT_SCHEMA ||
    !anchor.signerKeys ||
    !anchor.signatures
  ) {
    return fail("invalid_anchor_structure")
  }
  if (anchor.domain !== domain) {
    return fail("domain_mismatch")
  }
  if (!parseDualHash64(anchor.root)) {
    return fail("invalid_root")
  }
  if (!Number.isInteger(anchor.leafCount) || anchor.leafCount < 1) {
    return fail("invalid_leaf_count")
  }
  if (expectedRoot !== null && expectedRoot !== undefined && anchor.root !== expectedRoot) {
    return fail("root_mismatch")
  }
  if (expectedLeafCount !== null && expectedLeafCount !== undefined && anchor.leafCount !== expectedLeafCount) {
    return fail("leaf_count_mismatch")
  }

  let parsed
  try {
    parsed = parseRootSignerKeys(anchor.signerKeys)
  } catch {
    return fail("invalid_signer_keys")
  }
  if (
    anchor.signerKeys.ed25519PublicPem !== parsed.ed25519PublicPem ||
    anchor.signerKeys.mlDsa87PublicPem !== parsed.mlDsa87PublicPem ||
    anchor.signerKeys.slhDsaPublicPem !== parsed.slhDsaPublicPem ||
    anchor.signerKeys.slhDsaAlgorithm !== parsed.slhDsaAlgorithm ||
    anchor.signerKeys.fingerprint !== parsed.fingerprint
  ) {
    return fail("signer_key_fingerprint_mismatch")
  }
  if (anchor.slhAlgorithm !== undefined && anchor.slhAlgorithm !== parsed.slhDsaAlgorithm) {
    return fail("slh_algorithm_mismatch")
  }

  if (expectedPublicKeys !== null && expectedPublicKeys !== undefined) {
    if (typeof expectedPublicKeys === "string") {
      if (expectedPublicKeys !== parsed.fingerprint) return fail("expected_key_pin_mismatch")
    } else if (typeof expectedPublicKeys === "object") {
      const hasPems =
        Boolean(expectedPublicKeys.ed25519PublicPem) ||
        Boolean(expectedPublicKeys.mlDsa87PublicPem) ||
        Boolean(expectedPublicKeys.slhDsaPublicPem) ||
        Boolean(expectedPublicKeys.slhDsaShake256sPublicPem) ||
        Boolean(expectedPublicKeys.slhDsaShake256fPublicPem)
      if (hasPems) {
        try {
          const pinned = parseRootSignerKeys(
            /** @type {{ ed25519PublicPem: string, mlDsa87PublicPem: string }} */ (expectedPublicKeys),
          )
          if (pinned.fingerprint !== parsed.fingerprint) return fail("expected_key_pin_mismatch")
        } catch {
          return fail("invalid_expected_public_keys")
        }
      }
      if (expectedPublicKeys.fingerprint !== undefined && expectedPublicKeys.fingerprint !== parsed.fingerprint) {
        return fail("expected_key_pin_mismatch")
      }
    } else {
      return fail("invalid_expected_public_keys")
    }
  }

  const signedObject = {
    schema: MERKLE_RECEIPT_SCHEMA,
    root: anchor.root,
    leafCount: anchor.leafCount,
    signerKeys: {
      ed25519PublicPem: parsed.ed25519PublicPem,
      mlDsa87PublicPem: parsed.mlDsa87PublicPem,
      slhDsaAlgorithm: parsed.slhDsaAlgorithm,
      slhDsaPublicPem: parsed.slhDsaPublicPem,
      fingerprint: parsed.fingerprint,
    },
    ...(anchor.metadata !== undefined ? { metadata: anchor.metadata } : {}),
  }
  const canonicalSignedBytes = Buffer.from(canonicalJson(signedObject), "utf8")
  const expectedCanonicalDigest = dualHash(canonicalSignedBytes)
  if (
    anchor.canonicalDigest?.sha256 !== expectedCanonicalDigest.sha256 ||
    anchor.canonicalDigest?.sha3_256 !== expectedCanonicalDigest.sha3_256
  ) {
    return fail("canonical_digest_mismatch")
  }

  const signingInput = tripleWitnessSigningInput(domain, dualHashRaw64(canonicalSignedBytes))
  let edOk = false
  let mlOk = false
  let slhOk = false
  const edSig = decodeCanonicalBase64Url(anchor.signatures.ed25519)
  const mlSig = decodeCanonicalBase64Url(anchor.signatures.ml_dsa_87)
  const slhSig = decodeCanonicalBase64Url(anchor.signatures.slh_dsa)

  try {
    if (edSig) edOk = verify(null, signingInput, parsed.edKey, edSig)
  } catch {}
  try {
    if (mlSig) mlOk = verify(null, signingInput, parsed.mlKey, mlSig)
  } catch {}
  try {
    if (slhSig) slhOk = verify(null, signingInput, parsed.slhKey, slhSig)
  } catch {}

  const verified = edOk && mlOk && slhOk
  return {
    verified,
    reason: verified ? "ok" : (!edOk ? "ed25519_invalid" : !mlOk ? "ml_dsa_87_invalid" : "slh_dsa_invalid"),
    schema: MERKLE_RECEIPT_SCHEMA,
    root: anchor.root,
    leafCount: anchor.leafCount,
    slhAlgorithm: parsed.slhDsaAlgorithm,
    keyFingerprint: parsed.fingerprint,
    canonicalDigest: expectedCanonicalDigest,
    families: { ed25519: edOk, mlDsa87: mlOk, slhDsa: slhOk },
  }
}
