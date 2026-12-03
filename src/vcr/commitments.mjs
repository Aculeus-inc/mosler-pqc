// @ts-nocheck
// Hash-chained zero-plaintext commitments and salted Sensitive-Corpus Merkle
// Tree (R_secrets) for Verifiable Compliance Receipts (VCR).
// Zero external dependencies (Node 22+ built-ins only).

import crypto from "node:crypto"

export const GENESIS_HASH = "0".repeat(64)
export const COMMITMENT_SALT_DOMAIN = "mosler-commit-salt/v1"
export const EMPTY_MERKLE_ROOT = crypto
  .createHash("sha256")
  .update("zef-vcr:empty-merkle:v1")
  .digest("hex")

const HEX64_RE = /^[0-9a-f]{64}$/
const HEX_MIN32_RE = /^[0-9a-f]{32,}$/i
const FORBIDDEN_META_KEY_RE =
  /^(?:plaintext|prompt|prompts|raw|raw_?body|raw_?input|raw_?text|body|content|messages|secret|secrets|vault|vault_?entries|password|passwd|api_?key|authorization|cookie|cookies|pre_?mask_?input|wire_?bytes|salt|salts)$/i

export function sha256Hex(data) {
  const hash = crypto.createHash("sha256")
  if (typeof data === "string") hash.update(data, "utf8")
  else if (Buffer.isBuffer(data) || data instanceof Uint8Array) hash.update(data)
  else hash.update(canonicalJson(data), "utf8")
  return hash.digest("hex")
}

export function sha3_256Hex(data) {
  const hash = crypto.createHash("sha3-256")
  if (typeof data === "string") hash.update(data, "utf8")
  else if (Buffer.isBuffer(data) || data instanceof Uint8Array) hash.update(data)
  else hash.update(canonicalJson(data), "utf8")
  return hash.digest("hex")
}

// Deterministic JSON encoding with lexicographically sorted object keys so
// hash-chain entries and signatures are invariant to JS property order.
export function canonicalJson(value) {
  if (value === null || value === undefined) return "null"
  if (typeof value === "boolean" || typeof value === "number") {
    if (typeof value === "number" && !Number.isFinite(value)) return "null"
    return JSON.stringify(value)
  }
  if (typeof value === "string") return JSON.stringify(value)
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return JSON.stringify(Buffer.from(value).toString("base64"))
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]"
  }
  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
    return (
      "{" +
      keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",") +
      "}"
    )
  }
  return JSON.stringify(String(value))
}

function toPayloadBuffer(payload) {
  if (Buffer.isBuffer(payload)) return payload
  if (payload instanceof Uint8Array) return Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength)
  if (typeof payload === "string") return Buffer.from(payload, "utf8")
  if (payload === undefined || payload === null) return Buffer.alloc(0)
  return Buffer.from(canonicalJson(payload), "utf8")
}

function normalizeSeedBuffer(localVaultSeed) {
  let seedBuf
  if (Buffer.isBuffer(localVaultSeed)) {
    seedBuf = localVaultSeed
  } else if (localVaultSeed instanceof Uint8Array) {
    seedBuf = Buffer.from(localVaultSeed.buffer, localVaultSeed.byteOffset, localVaultSeed.byteLength)
  } else if (typeof localVaultSeed === "string" && localVaultSeed.length > 0) {
    seedBuf = Buffer.from(localVaultSeed, "utf8")
  } else {
    throw new TypeError("localVaultSeed must be a non-empty Buffer, Uint8Array, or string")
  }
  if (seedBuf.length < 16) {
    throw new RangeError("localVaultSeed must be at least 16 bytes")
  }
  return seedBuf
}

function normalizeSaltScope(scope) {
  if (typeof scope === "string") {
    const trimmed = scope.trim()
    if (trimmed.length === 0) {
      throw new TypeError("Commitment salt scope string must be non-empty")
    }
    const info = trimmed.startsWith(`${COMMITMENT_SALT_DOMAIN}|`)
      ? trimmed
      : `${COMMITMENT_SALT_DOMAIN}|${trimmed}`
    return { info, normalizedScope: trimmed }
  }
  if (scope && typeof scope === "object" && !Array.isArray(scope)) {
    const runId = scope.runId !== undefined && scope.runId !== null ? String(scope.runId) : "default"
    if (runId.length === 0) {
      throw new TypeError("Commitment salt scope.runId must be non-empty")
    }
    const seq = scope.seq !== undefined && scope.seq !== null ? String(scope.seq) : "0"
    const slot = scope.slot !== undefined && scope.slot !== null ? String(scope.slot) : ""
    if (slot.length === 0) {
      throw new TypeError("Commitment salt scope.slot must be a non-empty string")
    }
    const info = `${COMMITMENT_SALT_DOMAIN}|${runId}|${seq}|${slot}`
    return {
      info,
      normalizedScope: Object.freeze({ runId, seq: scope.seq ?? 0, slot }),
    }
  }
  throw new TypeError("Commitment salt scope must be a string or an object { runId, seq, slot }")
}

function normalizeSaltBuffer(salt) {
  let saltBuf
  if (Buffer.isBuffer(salt)) {
    saltBuf = salt
  } else if (salt instanceof Uint8Array) {
    saltBuf = Buffer.from(salt.buffer, salt.byteOffset, salt.byteLength)
  } else if (typeof salt === "string") {
    if (salt.length % 2 !== 0 || !HEX_MIN32_RE.test(salt)) {
      throw new RangeError("Hiding commitment salt hex string must be even-length hex representing at least 16 bytes")
    }
    saltBuf = Buffer.from(salt, "hex")
  } else {
    throw new TypeError("Hiding commitment salt must be a Buffer, Uint8Array, or hex string")
  }
  if (saltBuf.length < 16) {
    throw new RangeError("Hiding commitment salt must be at least 16 bytes")
  }
  return saltBuf
}

// Deterministically derives a 32-byte (64-hex) local opening salt from a
// customer-held `localVaultSeed` via:
//   HMAC-SHA3-256(localVaultSeed, "mosler-commit-salt/v1|" + runId + "|" + seq + "|" + slot)
// The customer can later recompute the exact opening salt locally for selective
// audit or ZK proving without ever exporting salts into public VCR records.
export function deriveCommitmentSalt(localVaultSeed, scope) {
  const seedBuf = normalizeSeedBuffer(localVaultSeed)
  const { info } = normalizeSaltScope(scope)
  return crypto.createHmac("sha3-256", seedBuf).update(info, "utf8").digest("hex")
}

// Salted dual-hash hiding commitment:
//   commitment = SHA256(salt || payload)
//   sha3_256   = SHA3-256(salt || payload)
// Accepts either an explicit salt (Buffer/Uint8Array/hex string) or an options
// object `{ salt, localVaultSeed, scope, runId, seq, slot }`.
// Returns `{ commitment, sha3_256, saltHex, algorithm, opening }`; callers
// persist ONLY `commitment` (and optionally `sha3_256`) in public records.
export function createHidingCommitment(payload, saltOrOptions) {
  let saltBuf
  let derivation = "random"
  let scopeMeta = null

  if (saltOrOptions === undefined || saltOrOptions === null) {
    saltBuf = crypto.randomBytes(32)
    derivation = "random"
  } else if (
    Buffer.isBuffer(saltOrOptions) ||
    saltOrOptions instanceof Uint8Array ||
    typeof saltOrOptions === "string"
  ) {
    saltBuf = normalizeSaltBuffer(saltOrOptions)
    derivation = "explicit"
  } else if (typeof saltOrOptions === "object" && !Array.isArray(saltOrOptions)) {
    if (saltOrOptions.salt !== undefined) {
      saltBuf = normalizeSaltBuffer(saltOrOptions.salt)
      derivation = "explicit"
    } else if (saltOrOptions.localVaultSeed !== undefined) {
      const scopeInput =
        saltOrOptions.scope ?? {
          runId: saltOrOptions.runId ?? "default",
          seq: saltOrOptions.seq ?? 0,
          slot: saltOrOptions.slot ?? "payload",
        }
      const { normalizedScope } = normalizeSaltScope(scopeInput)
      const derivedHex = deriveCommitmentSalt(saltOrOptions.localVaultSeed, scopeInput)
      saltBuf = Buffer.from(derivedHex, "hex")
      derivation = "hmac-sha3-256"
      scopeMeta = normalizedScope
    } else {
      saltBuf = crypto.randomBytes(32)
      derivation = "random"
    }
  } else {
    throw new TypeError("createHidingCommitment second argument must be a salt or options object")
  }

  const payloadBuf = toPayloadBuffer(payload)
  const commitment = crypto.createHash("sha256").update(saltBuf).update(payloadBuf).digest("hex")
  const sha3_256 = crypto.createHash("sha3-256").update(saltBuf).update(payloadBuf).digest("hex")
  const saltHex = saltBuf.toString("hex")

  return {
    commitment,
    sha3_256,
    saltHex,
    algorithm: "sha256+sha3-256",
    opening: Object.freeze({
      saltHex,
      derivation,
      scope: scopeMeta,
      algorithm: "sha256+sha3-256",
    }),
  }
}

// Locally opens a hiding commitment against `(payload, saltHex)` in constant
// time. Supports either a 64-hex SHA-256 commitment string or a dual-hash
// commitment object `{ commitment, sha3_256 }`. Always fails closed.
export function openHidingCommitment(commitmentHex, payload, saltHex, { expectedSha3_256 } = {}) {
  const reject = (reason) => ({
    valid: false,
    ok: false,
    reason,
    commitment: null,
    sha3_256: null,
  })

  let targetSha256 = null
  let targetSha3 = expectedSha3_256 ?? null

  if (typeof commitmentHex === "string") {
    targetSha256 = commitmentHex
  } else if (commitmentHex && typeof commitmentHex === "object" && !Array.isArray(commitmentHex)) {
    targetSha256 = commitmentHex.commitment ?? commitmentHex.sha256 ?? null
    if (targetSha3 === null && commitmentHex.sha3_256 !== undefined) {
      targetSha3 = commitmentHex.sha3_256
    }
  }

  if (typeof targetSha256 !== "string" || !HEX64_RE.test(targetSha256)) {
    return reject("invalid_commitment: expected 64-character lowercase hex SHA-256 digest")
  }
  if (targetSha3 !== null && (typeof targetSha3 !== "string" || !HEX64_RE.test(targetSha3))) {
    return reject("invalid_sha3_commitment: expectedSha3_256 must be a 64-character lowercase hex digest")
  }

  let saltBuf
  try {
    saltBuf = normalizeSaltBuffer(saltHex)
  } catch (err) {
    return reject(`invalid_salt: ${err.message}`)
  }

  try {
    const { commitment, sha3_256 } = createHidingCommitment(payload, saltBuf)
    const sha256Match = crypto.timingSafeEqual(
      Buffer.from(commitment, "hex"),
      Buffer.from(targetSha256, "hex"),
    )
    if (!sha256Match) {
      return reject("commitment_mismatch: opened payload+salt does not match SHA-256 commitment")
    }
    if (targetSha3 !== null) {
      const sha3Match = crypto.timingSafeEqual(
        Buffer.from(sha3_256, "hex"),
        Buffer.from(targetSha3, "hex"),
      )
      if (!sha3Match) {
        return reject("sha3_commitment_mismatch: opened payload+salt does not match SHA3-256 commitment")
      }
    }
    return {
      valid: true,
      ok: true,
      reason: "ok",
      commitment,
      sha3_256,
    }
  } catch (err) {
    return reject(`opening_error: ${err.message}`)
  }
}

export function verifyHidingCommitment(payload, saltHex, expectedCommitment) {
  return openHidingCommitment(expectedCommitment, payload, saltHex).valid
}

function hashMerkleLeaf(secretBytes, saltBuf) {
  return crypto
    .createHash("sha256")
    .update(Buffer.from([0x00]))
    .update(saltBuf)
    .update(secretBytes)
    .digest("hex")
}

function hashMerkleNode(leftHex, rightHex) {
  return crypto
    .createHash("sha256")
    .update(Buffer.from([0x01]))
    .update(Buffer.from(leftHex, "hex"))
    .update(Buffer.from(rightHex, "hex"))
    .digest("hex")
}

function extractSecretEntries(secrets) {
  if (!secrets) return []
  const items = []
  const pushItem = (entry) => {
    if (entry === null || entry === undefined) return
    if (typeof entry === "string") {
      if (entry.length > 0) items.push(Buffer.from(entry, "utf8"))
      return
    }
    if (Buffer.isBuffer(entry) || entry instanceof Uint8Array) {
      if (entry.length > 0) items.push(Buffer.from(entry))
      return
    }
    if (typeof entry === "object") {
      const candidate = entry.real ?? entry.value ?? entry.term ?? entry.secret ?? entry.plaintext
      if (typeof candidate === "string" && candidate.length > 0) {
        items.push(Buffer.from(candidate, "utf8"))
      } else if (Buffer.isBuffer(candidate) || candidate instanceof Uint8Array) {
        if (candidate.length > 0) items.push(Buffer.from(candidate))
      }
    }
  }
  if (secrets instanceof Map) {
    for (const [k, v] of secrets.entries()) {
      pushItem(typeof v === "string" || Buffer.isBuffer(v) ? v : k)
    }
  } else if (typeof secrets[Symbol.iterator] === "function") {
    for (const entry of secrets) pushItem(entry)
  } else if (typeof secrets === "object") {
    for (const value of Object.values(secrets)) pushItem(value)
  }
  return items
}

function buildMerkleLevels(sortedLeaves) {
  if (sortedLeaves.length === 0) return []
  const levels = [sortedLeaves]
  let current = sortedLeaves
  while (current.length > 1) {
    const next = []
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i]
      const right = i + 1 < current.length ? current[i + 1] : left
      next.push(hashMerkleNode(left, right))
    }
    levels.push(next)
    current = next
  }
  return levels
}

function buildInclusionProofFromLevels(levels, index) {
  if (!levels.length || index < 0 || index >= levels[0].length) {
    throw new RangeError(`Merkle leaf index out of bounds: ${index}`)
  }
  const siblings = []
  let idx = index
  for (let level = 0; level < levels.length - 1; level++) {
    const row = levels[level]
    const isRight = idx % 2 === 1
    const siblingIdx = isRight ? idx - 1 : Math.min(idx + 1, row.length - 1)
    siblings.push({
      side: isRight ? "left" : "right",
      hash: row[siblingIdx],
    })
    idx = Math.floor(idx / 2)
  }
  return {
    index,
    leafHash: levels[0][index],
    leafCount: levels[0].length,
    siblings,
  }
}

// Builds a hiding SHA-256 salted Merkle tree R_secrets over sensitive terms /
// vault entries. Supports deterministic local opening salt derivation via
// `localVaultSeed` (`HMAC-SHA3-256(localVaultSeed, "mosler-commit-salt/v1|" + runId + "|" + seq + "|R_secrets[" + i + "]")`)
// so the customer can locally open leaves later for selective audit or ZK proving.
// Zero raw secrets and zero salts are ever exported in the returned object or
// its JSON serialization.
export function buildSecretMerkleRoot(
  secrets,
  { saltProvider, localVaultSeed, runId = "default", seq = 0 } = {},
) {
  const entries = extractSecretEntries(secrets)
  const localLeafOpenings = []
  const saltDerivation = saltProvider
    ? "custom"
    : localVaultSeed !== undefined
      ? "hmac-sha3-256"
      : "random"

  const rawLeafHashes = entries.map((secretBuf, i) => {
    let saltBuf
    let scope = null
    if (saltProvider) {
      const provided = saltProvider(i)
      saltBuf = typeof provided === "string" && HEX_MIN32_RE.test(provided) && provided.length % 2 === 0
        ? Buffer.from(provided, "hex")
        : Buffer.from(provided)
    } else if (localVaultSeed !== undefined) {
      scope = Object.freeze({ runId: String(runId), seq, slot: `R_secrets[${i}]` })
      const derivedHex = deriveCommitmentSalt(localVaultSeed, scope)
      saltBuf = Buffer.from(derivedHex, "hex")
    } else {
      saltBuf = crypto.randomBytes(16)
    }
    if (saltBuf.length < 16) {
      throw new RangeError("Merkle leaf salt must be at least 16 bytes")
    }
    const leafHash = hashMerkleLeaf(secretBuf, saltBuf)
    localLeafOpenings.push(
      Object.freeze({
        inputIndex: i,
        leafHash,
        saltHex: saltBuf.toString("hex"),
        derivation: saltDerivation,
        scope,
      }),
    )
    return leafHash
  })
  // Sort lexicographically to enable deterministic sorted-leaf boundary
  // non-membership proofs without revealing any secret values.
  const sortedLeaves = [...new Set(rawLeafHashes)].sort()
  const levels = buildMerkleLevels(sortedLeaves)
  const root = levels.length ? levels[levels.length - 1][0] : EMPTY_MERKLE_ROOT
  const sha3_256 = sha3_256Hex(sortedLeaves.length ? sortedLeaves : "zef-vcr:empty-merkle:v1")
  const treeDepth = levels.length ? levels.length - 1 : 0
  const count = sortedLeaves.length

  const proveInclusion = (indexOrLeafHash) => {
    const index =
      typeof indexOrLeafHash === "number"
        ? indexOrLeafHash
        : sortedLeaves.indexOf(indexOrLeafHash)
    if (index < 0 || index >= count) {
      throw new RangeError("Requested leaf is not present in the secret Merkle tree")
    }
    return buildInclusionProofFromLevels(levels, index)
  }

  const proveNonMembership = (candidateLeafHash) => {
    if (typeof candidateLeafHash !== "string" || !HEX64_RE.test(candidateLeafHash)) {
      throw new TypeError("candidateLeafHash must be a 64-character lowercase hex SHA-256 digest")
    }
    if (count === 0) {
      return {
        mode: "empty",
        candidateLeafHash,
        leafCount: 0,
      }
    }
    // Binary search on sortedLeaves
    let lo = 0
    let hi = count - 1
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1
      if (sortedLeaves[mid] === candidateLeafHash) {
        throw new Error("Cannot construct non-membership proof for a leaf present in the tree")
      }
      if (sortedLeaves[mid] < candidateLeafHash) lo = mid + 1
      else hi = mid - 1
    }
    // Insertion point is `lo`.
    if (lo === 0) {
      return {
        mode: "below_min",
        candidateLeafHash,
        leafCount: count,
        rightBoundary: buildInclusionProofFromLevels(levels, 0),
      }
    }
    if (lo === count) {
      return {
        mode: "above_max",
        candidateLeafHash,
        leafCount: count,
        leftBoundary: buildInclusionProofFromLevels(levels, count - 1),
      }
    }
    return {
      mode: "between",
      candidateLeafHash,
      leafCount: count,
      leftBoundary: buildInclusionProofFromLevels(levels, lo - 1),
      rightBoundary: buildInclusionProofFromLevels(levels, lo),
    }
  }

  // Function-only local opening accessor (automatically omitted by JSON.stringify
  // so raw salts NEVER leak into public VCR receipts or serialized JSON).
  const localOpenings = () =>
    localLeafOpenings.map((item) => ({
      ...item,
      sortedIndex: sortedLeaves.indexOf(item.leafHash),
    }))

  return {
    schema: "zef.vcr.secret-merkle.v1",
    algorithm: "sha256-salted-merkle-v1",
    root,
    sha3_256,
    saltDerivation,
    count,
    treeDepth,
    sorted: true,
    leafDomain: "0x00||salt||secret_utf8",
    nodeDomain: "0x01||left32||right32",
    leafCommitments: [...sortedLeaves],
    nonMembership: {
      mode: "sorted-leaf-boundary",
      count,
      minLeaf: sortedLeaves[0] ?? null,
      maxLeaf: sortedLeaves[count - 1] ?? null,
      boundaryDigest: sha256Hex(sortedLeaves),
    },
    proveInclusion,
    proveNonMembership,
    localOpenings,
  }
}

// Locally opens a secret leaf inside R_secrets given `(root, secret, saltHex, inclusionProof)`.
// Enables customer-side selective audit or ZK witness generation for R_secrets.
export function openSecretMerkleLeaf(root, secret, saltHex, inclusionProof) {
  const reject = (reason) => ({ valid: false, ok: false, reason, leafHash: null })
  if (typeof root !== "string" || !HEX64_RE.test(root)) {
    return reject("invalid_root: root must be a 64-character lowercase hex digest")
  }
  const secretBuf =
    Buffer.isBuffer(secret)
      ? secret
      : secret instanceof Uint8Array
        ? Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength)
        : typeof secret === "string" && secret.length > 0
          ? Buffer.from(secret, "utf8")
          : null
  if (!secretBuf || secretBuf.length === 0) {
    return reject("invalid_secret: secret must be a non-empty string or Buffer")
  }
  let saltBuf
  try {
    saltBuf = normalizeSaltBuffer(saltHex)
  } catch (err) {
    return reject(`invalid_salt: ${err.message}`)
  }
  const leafHash = hashMerkleLeaf(secretBuf, saltBuf)
  if (!verifyMerkleInclusion(root, leafHash, inclusionProof)) {
    return reject("merkle_opening_mismatch: recomputed leaf hash does not match inclusion proof/root")
  }
  return { valid: true, ok: true, reason: "ok", leafHash }
}

export function verifyMerkleInclusion(root, leafHash, proof) {
  if (typeof root !== "string" || !HEX64_RE.test(root)) return false
  if (typeof leafHash !== "string" || !HEX64_RE.test(leafHash)) return false
  if (!proof || typeof proof !== "object" || !Array.isArray(proof.siblings)) return false
  if (proof.leafHash !== leafHash) return false
  if (!Number.isInteger(proof.index) || proof.index < 0) return false
  if (proof.leafCount !== undefined && (!Number.isInteger(proof.leafCount) || proof.index >= proof.leafCount)) {
    return false
  }
  let current = leafHash
  let expectedIndex = proof.index
  for (const step of proof.siblings) {
    if (!step || typeof step.hash !== "string" || !HEX64_RE.test(step.hash)) return false
    const isRight = expectedIndex % 2 === 1
    if (isRight && step.side !== "left") return false
    if (!isRight && step.side !== "right") return false
    current = step.side === "left" ? hashMerkleNode(step.hash, current) : hashMerkleNode(current, step.hash)
    expectedIndex = Math.floor(expectedIndex / 2)
  }
  if (expectedIndex !== 0) return false
  return crypto.timingSafeEqual(Buffer.from(current, "hex"), Buffer.from(root, "hex"))
}

export function verifyMerkleNonMembership(root, candidateLeafHash, proof) {
  if (typeof root !== "string" || !HEX64_RE.test(root)) return false
  if (typeof candidateLeafHash !== "string" || !HEX64_RE.test(candidateLeafHash)) return false
  if (!proof || typeof proof !== "object" || proof.candidateLeafHash !== candidateLeafHash) return false

  if (proof.mode === "empty") {
    return proof.leafCount === 0 && root === EMPTY_MERKLE_ROOT
  }
  if (proof.mode === "below_min") {
    const right = proof.rightBoundary
    if (!right || right.index !== 0) return false
    if (!(candidateLeafHash < right.leafHash)) return false
    return verifyMerkleInclusion(root, right.leafHash, right)
  }
  if (proof.mode === "above_max") {
    const left = proof.leftBoundary
    if (!left || !Number.isInteger(proof.leafCount) || left.index !== proof.leafCount - 1) return false
    if (!(left.leafHash < candidateLeafHash)) return false
    return verifyMerkleInclusion(root, left.leafHash, left)
  }
  if (proof.mode === "between") {
    const left = proof.leftBoundary
    const right = proof.rightBoundary
    if (!left || !right) return false
    if (right.index !== left.index + 1) return false
    if (!(left.leafHash < candidateLeafHash && candidateLeafHash < right.leafHash)) return false
    return (
      verifyMerkleInclusion(root, left.leafHash, left) &&
      verifyMerkleInclusion(root, right.leafHash, right)
    )
  }
  return false
}

function sanitizeMetaValue(value, keyPath, depth = 0) {
  if (depth > 4) {
    throw new TypeError(`Commitment metadata nested too deeply at ${keyPath}`)
  }
  if (value === null || typeof value === "boolean") return value
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError(`Non-finite metadata number at ${keyPath}`)
    return value
  }
  if (typeof value === "string") {
    if (value.length > 256) {
      throw new RangeError(`Commitment metadata string at ${keyPath} exceeds 256-character cap; commit large payloads via C_X/C_V instead`)
    }
    return value
  }
  if (Array.isArray(value)) {
    return value.map((item, i) => sanitizeMetaValue(item, `${keyPath}[${i}]`, depth + 1))
  }
  if (typeof value === "object") {
    const clean = {}
    for (const key of Object.keys(value).sort()) {
      if (value[key] === undefined) continue
      if (FORBIDDEN_META_KEY_RE.test(key)) {
        throw new Error(`Forbidden plaintext/secret metadata field "${key}" cannot be stored in a VCR commitment entry`)
      }
      clean[key] = sanitizeMetaValue(value[key], keyPath ? `${keyPath}.${key}` : key, depth + 1)
    }
    return clean
  }
  throw new TypeError(`Unsupported metadata value type at ${keyPath}`)
}

export function computeEntryHash({ prevHash, meta, cX, cV, cK, policyHash, sha3_256 }) {
  const hash = crypto
    .createHash("sha256")
    .update("zef-vcr:chain-entry:v1\0")
    .update(String(prevHash))
    .update("\0")
    .update(canonicalJson(meta))
    .update("\0")
    .update(String(cX))
    .update("\0")
    .update(String(cV))
    .update("\0")
    .update(String(cK))
    .update("\0")
    .update(String(policyHash))
  if (sha3_256 && typeof sha3_256 === "object") {
    hash
      .update("\0sha3-256\0")
      .update(String(sha3_256.C_X ?? ""))
      .update("\0")
      .update(String(sha3_256.C_V ?? ""))
      .update("\0")
      .update(String(sha3_256.C_K ?? ""))
  }
  return hash.digest("hex")
}

// Locally opens C_X, C_V, and/or C_K on a public commitment chain entry using
// either deterministic `localVaultSeed` + `runId` or explicit `salts` ({ C_X, C_V, C_K }).
export function openCommitmentEntry(
  entry,
  { preMaskInput, wireBytes, secretMerkleRoot, localVaultSeed, runId = "default", salts } = {},
) {
  const reject = (reason, opened = {}) => ({ valid: false, ok: false, reason, opened })
  if (!entry || typeof entry !== "object" || !entry.commitments) {
    return reject("invalid_entry: commitment entry is missing commitments")
  }
  const seq = entry.seq
  if (!Number.isInteger(seq) || seq < 1) {
    return reject("invalid_entry_seq: entry.seq must be a positive integer")
  }

  const resolveSalt = (slot, explicit) => {
    if (explicit !== undefined) return explicit
    if (localVaultSeed !== undefined) {
      return deriveCommitmentSalt(localVaultSeed, { runId, seq, slot })
    }
    return undefined
  }

  const opened = {}
  let checkedCount = 0

  if (preMaskInput !== undefined) {
    checkedCount++
    const salt = resolveSalt("C_X", salts?.C_X ?? salts?.x)
    const res = openHidingCommitment(entry.commitments.C_X, preMaskInput, salt, {
      expectedSha3_256: entry.commitments.sha3_256?.C_X,
    })
    opened.C_X = res
    if (!res.valid) return reject(`C_X opening failed: ${res.reason}`, opened)
  }

  if (wireBytes !== undefined) {
    checkedCount++
    const salt = resolveSalt("C_V", salts?.C_V ?? salts?.v)
    const res = openHidingCommitment(entry.commitments.C_V, wireBytes, salt, {
      expectedSha3_256: entry.commitments.sha3_256?.C_V,
    })
    opened.C_V = res
    if (!res.valid) return reject(`C_V opening failed: ${res.reason}`, opened)
  }

  if (secretMerkleRoot !== undefined) {
    checkedCount++
    const merkleRootHex =
      typeof secretMerkleRoot === "string"
        ? secretMerkleRoot
        : secretMerkleRoot && typeof secretMerkleRoot.root === "string"
          ? secretMerkleRoot.root
          : null
    const salt = resolveSalt("C_K", salts?.C_K ?? salts?.k)
    const res = openHidingCommitment(entry.commitments.C_K, merkleRootHex, salt, {
      expectedSha3_256: entry.commitments.sha3_256?.C_K,
    })
    opened.C_K = res
    if (!res.valid) return reject(`C_K opening failed: ${res.reason}`, opened)
  }

  if (checkedCount === 0) {
    return reject("no_payloads_provided: provide at least one of preMaskInput, wireBytes, or secretMerkleRoot", opened)
  }

  return { valid: true, ok: true, reason: "ok", opened }
}

// Hash-chained commitment log:
//   H_t = SHA256(H_{t-1} || meta_t || C_X || C_V || C_K || policyHash || sha3_256)
// where C_X, C_V, C_K are salted dual-hash (SHA-256 + SHA3-256) hiding
// commitments to pre-mask input, exact wire bytes, and secret Merkle root
// R_secrets. Supports deterministic local opening salt derivation via
// `localVaultSeed` (`HMAC-SHA3-256(localVaultSeed, "mosler-commit-salt/v1|...")`).
// Never stores plaintext or salts in public entries or JSON exports.
export function createCommitmentChain({
  policyHash,
  genesis = GENESIS_HASH,
  localVaultSeed,
  runId = "default",
} = {}) {
  if (typeof policyHash !== "string" || policyHash.trim().length === 0) {
    throw new TypeError("createCommitmentChain requires a non-empty policyHash")
  }
  if (typeof genesis !== "string" || !HEX64_RE.test(genesis)) {
    throw new TypeError("genesis must be a 64-character lowercase hex SHA-256 digest")
  }
  const chainSeedBuf = localVaultSeed !== undefined ? normalizeSeedBuffer(localVaultSeed) : null

  const entries = []
  const localOpeningsBySeq = new Map()
  let currentHead = genesis

  function append({
    preMaskInput,
    wireBytes,
    secretMerkleRoot,
    meta = {},
    policyHash: entryPolicyHash = policyHash,
    salts,
    localVaultSeed: entryVaultSeed,
    runId: entryRunId = runId,
  } = {}) {
    if (typeof entryPolicyHash !== "string" || entryPolicyHash.trim().length === 0) {
      throw new TypeError("entry policyHash must be a non-empty string")
    }
    const merkleRootHex =
      typeof secretMerkleRoot === "string"
        ? secretMerkleRoot
        : secretMerkleRoot && typeof secretMerkleRoot.root === "string"
          ? secretMerkleRoot.root
          : EMPTY_MERKLE_ROOT

    const safeMeta = sanitizeMetaValue(
      {
        timestamp: new Date().toISOString(),
        ...meta,
      },
      "meta",
    )

    const seq = entries.length + 1
    const effectiveSeed = entryVaultSeed !== undefined ? normalizeSeedBuffer(entryVaultSeed) : chainSeedBuf
    const effectiveRunId = String(entryRunId ?? "default")

    const commitSlot = (payload, explicitSalt, slot) => {
      if (explicitSalt !== undefined) {
        return createHidingCommitment(payload, explicitSalt)
      }
      if (effectiveSeed !== null) {
        return createHidingCommitment(payload, {
          localVaultSeed: effectiveSeed,
          scope: { runId: effectiveRunId, seq, slot },
        })
      }
      return createHidingCommitment(payload)
    }

    const resX = commitSlot(preMaskInput, salts?.x ?? salts?.C_X, "C_X")
    const resV = commitSlot(wireBytes, salts?.v ?? salts?.C_V, "C_V")
    const resK = commitSlot(merkleRootHex, salts?.k ?? salts?.C_K, "C_K")

    const sha3Block = Object.freeze({
      C_X: resX.sha3_256,
      C_V: resV.sha3_256,
      C_K: resK.sha3_256,
    })

    const prevHash = currentHead
    const hash = computeEntryHash({
      prevHash,
      meta: safeMeta,
      cX: resX.commitment,
      cV: resV.commitment,
      cK: resK.commitment,
      policyHash: entryPolicyHash,
      sha3_256: sha3Block,
    })

    const entry = Object.freeze({
      seq,
      prevHash,
      hash,
      policyHash: entryPolicyHash,
      meta: safeMeta,
      commitments: Object.freeze({
        C_X: resX.commitment,
        C_V: resV.commitment,
        C_K: resK.commitment,
        sha3_256: sha3Block,
      }),
    })

    // Retain local opening metadata privately (never serialized into public entries/JSON).
    localOpeningsBySeq.set(
      seq,
      Object.freeze({
        seq,
        runId: effectiveRunId,
        derivation: resX.opening.derivation,
        salts: Object.freeze({
          C_X: resX.saltHex,
          C_V: resV.saltHex,
          C_K: resK.saltHex,
        }),
        scopes: Object.freeze({
          C_X: resX.opening.scope,
          C_V: resV.opening.scope,
          C_K: resK.opening.scope,
        }),
        commitments: entry.commitments,
      }),
    )

    entries.push(entry)
    currentHead = hash
    return entry
  }

  return {
    genesis,
    policyHash,
    append,
    entries: () => entries.map((entry) => structuredClone(entry)),
    head: () => currentHead,
    get length() {
      return entries.length
    },
    getOpeningMetadata: (seq) => {
      const record = localOpeningsBySeq.get(seq)
      return record ? structuredClone(record) : null
    },
    exportLocalOpenings: () =>
      Array.from(localOpeningsBySeq.values()).map((record) => structuredClone(record)),
    openEntry: (seq, payloads = {}) => {
      const entry = entries[seq - 1]
      if (!entry) {
        return { valid: false, ok: false, reason: `entry seq ${seq} not found`, opened: {} }
      }
      const retained = localOpeningsBySeq.get(seq)
      return openCommitmentEntry(entry, {
        ...payloads,
        runId: payloads.runId ?? retained?.runId ?? runId,
        salts: payloads.salts ?? (payloads.localVaultSeed === undefined ? retained?.salts : undefined),
      })
    },
    verify: (options = {}) =>
      verifyCommitmentChain(entries, {
        genesis,
        expectedPolicyHash: options.expectedPolicyHash ?? policyHash,
      }),
    toJSON: () => ({
      schema: "zef.vcr.commitment-chain.v1",
      genesis,
      head: currentHead,
      policyHash,
      length: entries.length,
      entries: entries.map((entry) => structuredClone(entry)),
    }),
  }
}

export function verifyCommitmentChain(entries, { genesis = GENESIS_HASH, expectedPolicyHash } = {}) {
  const errors = []
  if (typeof genesis !== "string" || !HEX64_RE.test(genesis)) {
    errors.push("Invalid genesis hash format")
  }
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      count: 0,
      genesis,
      head: genesis,
      errors: [...errors, "entries must be an array"],
    }
  }

  let expectedPrev = genesis
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]
    const label = `entry[${i}]`
    if (!entry || typeof entry !== "object") {
      errors.push(`${label}: entry must be an object`)
      continue
    }
    if (entry.seq !== i + 1) {
      errors.push(`${label}: expected seq ${i + 1}, got ${entry.seq}`)
    }
    if (typeof entry.prevHash !== "string" || !HEX64_RE.test(entry.prevHash)) {
      errors.push(`${label}: invalid prevHash`)
    } else if (entry.prevHash !== expectedPrev) {
      errors.push(`${label}: chain break (prevHash ${entry.prevHash} !== expected ${expectedPrev})`)
    }
    if (typeof entry.hash !== "string" || !HEX64_RE.test(entry.hash)) {
      errors.push(`${label}: invalid hash`)
    }
    if (typeof entry.policyHash !== "string" || entry.policyHash.length === 0) {
      errors.push(`${label}: missing policyHash`)
    } else if (expectedPolicyHash !== undefined && entry.policyHash !== expectedPolicyHash) {
      errors.push(`${label}: policyHash mismatch (${entry.policyHash} !== ${expectedPolicyHash})`)
    }
    const c = entry.commitments
    if (
      !c ||
      typeof c !== "object" ||
      !HEX64_RE.test(c.C_X ?? "") ||
      !HEX64_RE.test(c.C_V ?? "") ||
      !HEX64_RE.test(c.C_K ?? "")
    ) {
      errors.push(`${label}: invalid hiding commitments (C_X, C_V, C_K must be 64-hex SHA-256 digests)`)
    }
    const sha3Block = c?.sha3_256
    if (sha3Block !== undefined) {
      if (
        !sha3Block ||
        typeof sha3Block !== "object" ||
        !HEX64_RE.test(sha3Block.C_X ?? "") ||
        !HEX64_RE.test(sha3Block.C_V ?? "") ||
        !HEX64_RE.test(sha3Block.C_K ?? "")
      ) {
        errors.push(`${label}: invalid sha3_256 hiding commitments (C_X, C_V, C_K must be 64-hex SHA3-256 digests)`)
      }
    }
    if (!entry.meta || typeof entry.meta !== "object" || Array.isArray(entry.meta)) {
      errors.push(`${label}: meta must be a plain object`)
    } else {
      try {
        sanitizeMetaValue(entry.meta, `${label}.meta`)
      } catch (err) {
        errors.push(`${label}: ${err.message}`)
      }
    }

    if (
      typeof entry.prevHash === "string" &&
      typeof entry.hash === "string" &&
      HEX64_RE.test(entry.hash) &&
      c &&
      HEX64_RE.test(c.C_X ?? "") &&
      HEX64_RE.test(c.C_V ?? "") &&
      HEX64_RE.test(c.C_K ?? "") &&
      (sha3Block === undefined ||
        (sha3Block &&
          HEX64_RE.test(sha3Block.C_X ?? "") &&
          HEX64_RE.test(sha3Block.C_V ?? "") &&
          HEX64_RE.test(sha3Block.C_K ?? ""))) &&
      entry.meta &&
      typeof entry.meta === "object"
    ) {
      const recomputed = computeEntryHash({
        prevHash: entry.prevHash,
        meta: entry.meta,
        cX: c.C_X,
        cV: c.C_V,
        cK: c.C_K,
        policyHash: entry.policyHash,
        sha3_256: sha3Block,
      })
      if (!crypto.timingSafeEqual(Buffer.from(recomputed, "hex"), Buffer.from(entry.hash, "hex"))) {
        errors.push(`${label}: hash mismatch (recomputed ${recomputed} !== stored ${entry.hash})`)
      }
    }

    if (typeof entry.hash === "string" && HEX64_RE.test(entry.hash)) {
      expectedPrev = entry.hash
    }
  }

  return {
    valid: errors.length === 0,
    count: entries.length,
    genesis,
    head: entries.length > 0 && typeof entries[entries.length - 1]?.hash === "string"
      ? entries[entries.length - 1].hash
      : genesis,
    errors,
  }
}
