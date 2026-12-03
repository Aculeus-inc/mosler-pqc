// @ts-nocheck
// Analytical circuit gate-cost & bandwidth estimator and statement-structure
// specification for planned async post-hoc QuickSilver VOLE-IZK proving.
//
// IMPORTANT HONESTY BOUNDARY:
// This module is STRICTLY an analytical circuit cost model (`isCryptographicProof: false`,
// `kind: "analytical_circuit_cost_model"`). It does NOT execute an interactive or
// non-interactive zero-knowledge prover and does NOT emit cryptographic ZK proofs.
// Statements produced here MUST NEVER be placed inside `cryptographically_proven`
// in a Verifiable Compliance Receipt (VCR); they belong strictly under
// `empirically_estimated.analytical_circuit_estimates` / `analytical_estimates`.
//
// Structural soundness rules enforced by this specification model:
// 1. Explicitly REFUSES compressed upstreams (zstd, gzip, br, deflate): LZ77/FSE
//    decompression inside a ZK circuit is prohibitive; compressed upstreams must
//    use Enterprise VPC TEE attested egress (tee-egress.mjs).
// 2. Explicitly REFUSES naive selective TLS record skipping on stateless APIs:
//    all N observed client TLS 1.3 application_data records must be covered.
//    Delta-only scope is permitted ONLY for `apiStyle === "stateful_delta"`
//    anchored to a non-empty `previous_response_id`.
//
// Zero external dependencies (Node 22+ built-ins only). Zero plaintext exported.

import { canonicalJson, sha256Hex } from "./commitments.mjs"

export const VOLE_IZK_SCHEMA = "zef.vcr.vole-izk-statement.v1"
export const ANALYTICAL_CIRCUIT_MODEL_KIND = "analytical_circuit_cost_model"

// Boyar-Peralta AES-128 S-box = 32 AND gates.
// 10 rounds * 16 S-boxes = 5,120 ANDs/16B block (fixed round keys);
// including 40 key-schedule S-boxes = 6,400 ANDs/16B block.
export const AES_128_CTR_ANDS_PER_BLOCK_MIN = 5120
export const AES_128_CTR_ANDS_PER_BLOCK_MAX = 6400
export const AES_BLOCK_BYTES = 16
export const TLS_RECORD_MAX_PLAINTEXT = 16_384

// Bristol Fashion SHA-256 compression circuit cost (~22,573 AND gates)
const SHA256_COMPRESSION_ANDS = 22_573
// QuickSilver VOLE-IZK amortized proof communication: ~1 bit per AND gate
// plus ~64 KiB fixed VOLE correlation & consistency-check overhead.
const VOLE_BASE_OVERHEAD_BYTES = 65_536
// Live 2PC-GC TLSNotary communication model: ~25 MiB base + ~10 MiB per KiB.
const TLSNOTARY_BASE_BYTES = 25 * 1024 * 1024
const TLSNOTARY_BYTES_PER_KIB = 10 * 1024 * 1024
// Reference CPU throughput for QuickSilver VOLE-IZK prover (~30M ANDs/s).
const QUICKSILVER_ANDS_PER_SEC = 30_000_000

export const STANDARD_PAYLOAD_SIZES = Object.freeze([
  100 * 1024, // 100 KiB
  512 * 1024, // 512 KiB
  2 * 1024 * 1024, // 2 MiB
])

export class VoleIzkUnsupportedEncodingError extends Error {
  constructor(encoding) {
    super(
      `VOLE-IZK refuses compressed upstream encoding "${encoding}": LZ77/FSE decompression inside ZK circuits is prohibitive. Use identity encoding for async VOLE-IZK or Enterprise VPC TEE egress (tee-egress.mjs) for compressed upstreams.`,
    )
    this.name = "VoleIzkUnsupportedEncodingError"
    this.code = "VOLE_IZK_UNSUPPORTED_ENCODING"
    this.encoding = encoding
  }
}

export class VoleIzkPartialRecordError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = "VoleIzkPartialRecordError"
    this.code = "VOLE_IZK_PARTIAL_RECORD_SKIP"
    this.details = details
  }
}

function normalizeEncoding(encoding) {
  if (encoding === undefined || encoding === null || encoding === "") return "identity"
  if (typeof encoding !== "string") {
    throw new TypeError("encoding must be a string")
  }
  return encoding.trim().toLowerCase()
}

function toBuffer(wireBytes) {
  if (Buffer.isBuffer(wireBytes)) return wireBytes
  if (wireBytes instanceof Uint8Array) {
    return Buffer.from(wireBytes.buffer, wireBytes.byteOffset, wireBytes.byteLength)
  }
  if (typeof wireBytes === "string") return Buffer.from(wireBytes, "utf8")
  throw new TypeError("wireBytes must be a Buffer, Uint8Array, or string")
}

function tryExtractPreviousResponseId(wireBuf) {
  try {
    const parsed = JSON.parse(wireBuf.toString("utf8"))
    if (parsed && typeof parsed === "object" && typeof parsed.previous_response_id === "string") {
      return parsed.previous_response_id
    }
  } catch {}
  return null
}

// Measures AES-128-CTR decryption AND-gate budget (5,120..6,400 ANDs/16B block)
// vs. policy predicate Phi(M) gate budget (rolling-hash non-membership +
// Merkle consistency + JSON structural media-key exclusion, alongside naive
// Aho-Corasick DFA comparison) and compares live 2PC-GC TLSNotary bandwidth
// (~25 MB + 10 MB/KB) vs. async QuickSilver VOLE-IZK (~1 bit/AND).
export function benchmarkVoleIzkCircuit({
  payloadBytes,
  vaultEntries = 100,
  avgTermBytes = 16,
  aesAndsPerBlock = AES_128_CTR_ANDS_PER_BLOCK_MIN,
} = {}) {
  if (!Number.isInteger(payloadBytes) || payloadBytes <= 0) {
    throw new RangeError("payloadBytes must be a positive integer")
  }
  if (!Number.isInteger(vaultEntries) || vaultEntries < 0) {
    throw new RangeError("vaultEntries must be a non-negative integer")
  }
  if (
    aesAndsPerBlock < AES_128_CTR_ANDS_PER_BLOCK_MIN ||
    aesAndsPerBlock > AES_128_CTR_ANDS_PER_BLOCK_MAX
  ) {
    throw new RangeError(
      `aesAndsPerBlock must lie within [${AES_128_CTR_ANDS_PER_BLOCK_MIN}, ${AES_128_CTR_ANDS_PER_BLOCK_MAX}]`,
    )
  }

  const aesBlocks = Math.ceil(payloadBytes / AES_BLOCK_BYTES)
  // One-time AES-128 key schedule expansion = 40 S-boxes * 32 ANDs = 1,280 ANDs.
  const aesKeyScheduleAnds = 1280
  const aesMinAnds = aesBlocks * AES_128_CTR_ANDS_PER_BLOCK_MIN + aesKeyScheduleAnds
  const aesMaxAnds = aesBlocks * AES_128_CTR_ANDS_PER_BLOCK_MAX
  const aesSelectedAnds =
    aesAndsPerBlock === AES_128_CTR_ANDS_PER_BLOCK_MAX
      ? aesMaxAnds
      : aesBlocks * aesAndsPerBlock + aesKeyScheduleAnds

  // Policy predicate Phi(M):
  // 1) Polynomial rolling-hash non-membership over GF(2^64) + lookup against
  //    vaultEntries (linear hash update + ~64 + 8*ceil(log2(K+1)) ANDs/byte)
  //    plus one-time R_secrets Merkle root verification over committed leaves.
  const treeDepth = vaultEntries > 1 ? Math.ceil(Math.log2(vaultEntries)) : 1
  const rollingHashAndsPerByte = 64 + 8 * Math.ceil(Math.log2(Math.max(2, vaultEntries + 1)))
  const rollingHashScanAnds = payloadBytes * rollingHashAndsPerByte
  const merkleBindingCompressions = vaultEntries > 0 ? 2 * vaultEntries - 1 : 0
  const merkleBindingAnds = merkleBindingCompressions * SHA256_COMPRESSION_ANDS
  const rollingHashTotalAnds = rollingHashScanAnds + merkleBindingAnds

  // Comparison reference: naive oblivious Aho-Corasick DFA transition scan
  // without ROM/lookup optimization scales as O(payloadBytes * states).
  const ahoCorasickStates = Math.max(1, vaultEntries * avgTermBytes)
  const ahoCorasickNaiveAnds = payloadBytes * ahoCorasickStates * 2

  // 2) Streaming JSON structural media-key exclusion DFA
  //    (image_url, file_data, input_audio, binary data: URIs).
  const jsonMediaExclusionAndsPerByte = 96
  const jsonMediaExclusionAnds = payloadBytes * jsonMediaExclusionAndsPerByte

  const phiOptimizedAnds = rollingHashTotalAnds + jsonMediaExclusionAnds
  const totalAndsMin = aesMinAnds + phiOptimizedAnds
  const totalAndsMax = aesMaxAnds + phiOptimizedAnds
  const totalAnds = aesSelectedAnds + phiOptimizedAnds

  const payloadKiB = payloadBytes / 1024
  const tlsNotaryBytes = Math.round(TLSNOTARY_BASE_BYTES + payloadKiB * TLSNOTARY_BYTES_PER_KIB)
  const voleIzkBytes = Math.ceil(totalAnds / 8) + VOLE_BASE_OVERHEAD_BYTES
  const voleIzkBytesMin = Math.ceil(totalAndsMin / 8) + VOLE_BASE_OVERHEAD_BYTES
  const voleIzkBytesMax = Math.ceil(totalAndsMax / 8) + VOLE_BASE_OVERHEAD_BYTES

  const bandwidthReductionFactor = Number((tlsNotaryBytes / voleIzkBytes).toFixed(2))
  const estimatedAsyncProverSec = Number((totalAnds / QUICKSILVER_ANDS_PER_SEC).toFixed(2))
  const phiShareOfTotal = Number((phiOptimizedAnds / totalAnds).toFixed(4))
  const aesShareOfTotal = Number((aesSelectedAnds / totalAnds).toFixed(4))

  return {
    kind: ANALYTICAL_CIRCUIT_MODEL_KIND,
    isCryptographicProof: false,
    payloadBytes,
    payloadKiB: Number(payloadKiB.toFixed(2)),
    vaultEntries,
    aes128Ctr: {
      blocks: aesBlocks,
      andsPerBlockRange: [AES_128_CTR_ANDS_PER_BLOCK_MIN, AES_128_CTR_ANDS_PER_BLOCK_MAX],
      andsPerBlockUsed: aesAndsPerBlock,
      minAnds: aesMinAnds,
      maxAnds: aesMaxAnds,
      totalAnds: aesSelectedAnds,
    },
    phiPredicate: {
      model: "rolling-hash-non-membership + json-media-key-exclusion",
      merkleDepth: treeDepth,
      rollingHashAndsPerByte,
      rollingHashScanAnds,
      merkleBindingAnds,
      rollingHashTotalAnds,
      jsonMediaExclusionAndsPerByte,
      jsonMediaExclusionAnds,
      totalAnds: phiOptimizedAnds,
      ahoCorasickNaiveComparison: {
        states: ahoCorasickStates,
        totalAnds: ahoCorasickNaiveAnds,
        reductionVsNaiveFactor: Number((ahoCorasickNaiveAnds / Math.max(1, rollingHashTotalAnds)).toFixed(2)),
      },
    },
    totals: {
      totalAnds,
      totalAndsRange: [totalAndsMin, totalAndsMax],
      aesShareOfTotal,
      phiShareOfTotal,
      estimatedAsyncProverSec,
    },
    bandwidthComparison: {
      tlsNotaryLive2pcGcBytes: tlsNotaryBytes,
      tlsNotaryLive2pcGcMiB: Number((tlsNotaryBytes / (1024 * 1024)).toFixed(2)),
      voleIzkAsyncQuickSilverBytes: voleIzkBytes,
      voleIzkAsyncQuickSilverMiB: Number((voleIzkBytes / (1024 * 1024)).toFixed(2)),
      voleIzkBytesRange: [voleIzkBytesMin, voleIzkBytesMax],
      bandwidthReductionFactor,
      tlsNotaryModel: "~25 MiB + 10 MiB/KiB (live 2PC-GC MPC-TLS)",
      voleIzkModel: "~1 bit/AND + 64 KiB base (async post-hoc QuickSilver VOLE-IZK)",
    },
  }
}

export function benchmarkStandardPayloadSizes({ vaultEntries = 100, sizes = STANDARD_PAYLOAD_SIZES } = {}) {
  return sizes.map((payloadBytes) => benchmarkVoleIzkCircuit({ payloadBytes, vaultEntries }))
}

function computeStatementHash(statementWithoutHash) {
  return sha256Hex("zef-vcr:vole-izk-statement:v1\0" + canonicalJson(statementWithoutHash))
}

export function buildVoleIzkStatement({
  wireBytes,
  encoding = "identity",
  observerCommitment,
  secretMerkleRoot,
  policyHash,
  apiStyle = "stateless",
  coveredRecordIndices,
  totalObservedRecords,
  previousResponseId,
  deltaOnly = false,
  vaultEntries = 100,
  cipherSuite = "TLS_AES_128_GCM_SHA256",
} = {}) {
  // 1. Refuse any compressed upstream encoding.
  const normalizedEncoding = normalizeEncoding(encoding)
  if (normalizedEncoding !== "identity") {
    throw new VoleIzkUnsupportedEncodingError(normalizedEncoding)
  }

  // 2. Validate API style and wire inputs.
  if (apiStyle !== "stateless" && apiStyle !== "stateful_delta") {
    throw new TypeError(`Unsupported apiStyle "${apiStyle}"; expected "stateless" or "stateful_delta"`)
  }
  const wireBuf = toBuffer(wireBytes)
  if (wireBuf.length === 0) {
    throw new RangeError("wireBytes must be non-empty")
  }
  if (typeof policyHash !== "string" || policyHash.trim().length === 0) {
    throw new TypeError("buildVoleIzkStatement requires a non-empty policyHash")
  }
  const merkleRootHex =
    typeof secretMerkleRoot === "string"
      ? secretMerkleRoot
      : secretMerkleRoot && typeof secretMerkleRoot.root === "string"
        ? secretMerkleRoot.root
        : null
  if (!merkleRootHex || !/^[0-9a-f]{64}$/.test(merkleRootHex)) {
    throw new TypeError("buildVoleIzkStatement requires a 64-hex secretMerkleRoot")
  }

  // 3. Determine observed client TLS 1.3 application_data record count N.
  const observedAppRecords = Array.isArray(observerCommitment?.tls?.clientApplicationRecords)
    ? observerCommitment.tls.clientApplicationRecords
    : []
  const observedRecordCount =
    observedAppRecords.length > 0
      ? observedAppRecords.length
      : Number.isInteger(totalObservedRecords) && totalObservedRecords > 0
        ? totalObservedRecords
        : Math.max(1, Math.ceil(wireBuf.length / TLS_RECORD_MAX_PLAINTEXT))

  // Determine requested covered record indices.
  const allIndices = Array.from({ length: observedRecordCount }, (_, idx) => idx)
  const effectiveCovered =
    coveredRecordIndices !== undefined
      ? [...new Set(coveredRecordIndices)].sort((a, b) => a - b)
      : deltaOnly
        ? [observedRecordCount - 1]
        : allIndices

  if (
    effectiveCovered.length === 0 ||
    effectiveCovered.some((idx) => !Number.isInteger(idx) || idx < 0 || idx >= observedRecordCount)
  ) {
    throw new VoleIzkPartialRecordError(
      `Invalid coveredRecordIndices for ${observedRecordCount} observed TLS records`,
      { observedRecordCount, coveredRecordIndices: effectiveCovered },
    )
  }

  const coversAllRecords =
    effectiveCovered.length === observedRecordCount &&
    effectiveCovered.every((idx, pos) => idx === pos)

  // 4. Refuse selective record skipping on stateless APIs; permit delta proving
  //    ONLY on stateful_delta APIs bound to previous_response_id.
  const resolvedPreviousResponseId =
    typeof previousResponseId === "string" && previousResponseId.trim().length > 0
      ? previousResponseId.trim()
      : tryExtractPreviousResponseId(wireBuf)

  if (apiStyle === "stateless") {
    if (deltaOnly || !coversAllRecords) {
      throw new VoleIzkPartialRecordError(
        `VOLE-IZK refuses naive selective TLS record skipping on stateless APIs: proved ${effectiveCovered.length}/${observedRecordCount} records. Stateless endpoints resend full conversation history and require covering all N=${observedRecordCount} observed client TLS 1.3 records.`,
        { apiStyle, observedRecordCount, coveredRecordIndices: effectiveCovered },
      )
    }
  } else {
    // apiStyle === "stateful_delta"
    if (!resolvedPreviousResponseId) {
      throw new VoleIzkPartialRecordError(
        'VOLE-IZK stateful_delta proving requires a non-empty previous_response_id anchoring prior server-side turns.',
        { apiStyle, observedRecordCount, coveredRecordIndices: effectiveCovered },
      )
    }
  }

  // 5. Build zero-plaintext cryptographic statement + exact circuit benchmark.
  const wireSha256 = sha256Hex(wireBuf)
  const coveredRecordHashes = observedAppRecords.length
    ? effectiveCovered.map((idx) => ({
        index: idx,
        length: observedAppRecords[idx].length,
        sha256: observedAppRecords[idx].sha256,
      }))
    : effectiveCovered.map((idx) => ({ index: idx }))

  const circuitBenchmark = benchmarkVoleIzkCircuit({
    payloadBytes: wireBuf.length,
    vaultEntries,
  })

  const unsignedStatement = {
    schema: VOLE_IZK_SCHEMA,
    kind: ANALYTICAL_CIRCUIT_MODEL_KIND,
    isCryptographicProof: false,
    proverExecuted: false,
    protocol: "quicksilver-vole-izk-async-v1",
    cipherSuite,
    encoding: "identity",
    apiStyle,
    provingScope: coversAllRecords ? "full_transcript" : "stateful_delta",
    wireSha256,
    wireByteLength: wireBuf.length,
    secretMerkleRoot: merkleRootHex,
    policyHash,
    observerBinding: observerCommitment
      ? {
          transcriptId: observerCommitment.transcriptId ?? null,
          target: observerCommitment.target ?? null,
          clientCiphertextSha256: observerCommitment.clientCiphertextSha256 ?? null,
          clientBytes: observerCommitment.clientBytes ?? null,
        }
      : null,
    recordCoverage: {
      observedRecordCount,
      coveredRecordIndices: effectiveCovered,
      complete: coversAllRecords,
      previousResponseIdBound: Boolean(resolvedPreviousResponseId),
      previousResponseIdSha256: resolvedPreviousResponseId ? sha256Hex(resolvedPreviousResponseId) : null,
      coveredRecords: coveredRecordHashes,
    },
    predicate: {
      name: "Phi(M)",
      claims: [
        "wire_bytes_decrypt_from_observed_tls13_records",
        "zero_secret_merkle_leaf_substrings_in_plaintext",
        "zero_forbidden_raw_media_keys_in_json_structure",
      ],
    },
    circuitBenchmark,
    note: "Analytical QuickSilver VOLE-IZK circuit cost model and record-coverage specification only; no cryptographic ZK proof was generated or verified.",
    plaintextIncluded: false,
  }

  const statementHash = computeStatementHash(unsignedStatement)
  return Object.freeze({
    ...unsignedStatement,
    statementHash,
  })
}

export function verifyVoleIzkStatement(statement) {
  const errors = []
  if (!statement || typeof statement !== "object") {
    return {
      valid: false,
      errors: ["statement must be an object"],
      isCryptographicProof: false,
      kind: ANALYTICAL_CIRCUIT_MODEL_KIND,
    }
  }
  if (statement.schema !== VOLE_IZK_SCHEMA) {
    errors.push(`Unexpected VOLE-IZK schema: ${statement.schema}`)
  }
  if (statement.isCryptographicProof === true || statement.proverExecuted === true) {
    errors.push("Analytical VOLE-IZK cost-model statement cannot claim isCryptographicProof: true or proverExecuted: true")
  }
  if (statement.kind !== undefined && statement.kind !== ANALYTICAL_CIRCUIT_MODEL_KIND) {
    errors.push(`Unexpected analytical estimate kind: ${statement.kind} (expected ${ANALYTICAL_CIRCUIT_MODEL_KIND})`)
  }
  if (statement.encoding !== "identity") {
    errors.push(`VOLE-IZK statement encoding must be "identity", got "${statement.encoding}"`)
  }
  if (statement.plaintextIncluded !== false) {
    errors.push("VOLE-IZK statement must set plaintextIncluded: false")
  }
  if (statement.apiStyle === "stateless" && !statement.recordCoverage?.complete) {
    errors.push("Stateless VOLE-IZK statement must cover all observed TLS records")
  }
  if (
    statement.apiStyle === "stateful_delta" &&
    !statement.recordCoverage?.previousResponseIdBound
  ) {
    errors.push("stateful_delta VOLE-IZK statement must bind previous_response_id")
  }
  if (typeof statement.statementHash !== "string" || !/^[0-9a-f]{64}$/.test(statement.statementHash)) {
    errors.push("Missing or malformed statementHash")
  } else {
    const { statementHash, ...rest } = statement
    const recomputed = computeStatementHash(rest)
    if (recomputed !== statementHash) {
      errors.push(`statementHash mismatch (recomputed ${recomputed} !== stored ${statementHash})`)
    }
  }
  return {
    valid: errors.length === 0,
    errors,
    isCryptographicProof: false,
    kind: ANALYTICAL_CIRCUIT_MODEL_KIND,
  }
}
