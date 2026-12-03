// @ts-nocheck
// Horizon 2 Tier H2-A RA-TLS Attested Confidential-GPU Verifier.
//
// Enforces fail-closed verification of real binary hardware attestation quotes
// (Intel TDX DCAP v4 and AMD SEV-SNP v2) with X.509 certificate-chain pinning
// against trusted vendor root SPKIs, 48-byte hardware measurement pinning,
// 64-byte `report_data` channel binding to `SHA3-256(tlsExporterKey || enclavePqPubKeyHash)`,
// and replay-protected freshness nonces via `NonceCache`.
//
// Test-only Ed25519 JSON mock quotes (`createMockHardwareQuote`) are strictly
// quarantined: `verifyRaTlsQuote` defaults to `allowMockAttestation = false`
// and rejects mock quotes with `"mock_attestation_rejected_in_production"`.
//
// Zero external dependencies (Node 24 `node:crypto` only). Fails closed on
// every mismatch, expiry, replay, missing policy pin, or malformed input.

import crypto from "node:crypto"

export const RA_TLS_QUOTE_SCHEMA = "zef.ra-tls.cc-gpu-quote.v1"
export const HARDWARE_QUOTE_ENVELOPE_SCHEMA = "mosler.ra-tls.hardware-quote.v1"
export const HARDWARE_QUOTE_FORMATS = Object.freeze(["intel-tdx-dcap-v4", "amd-sev-snp-v2"])
export const TDX_DCAP_V4_VERSION = 0x0004
export const TDX_TEE_TYPE = 0x00000081
export const TDX_HEADER_BYTES = 48
export const TDX_TD10_BODY_BYTES = 584
export const TDX_SIGNED_BYTES = TDX_HEADER_BYTES + TDX_TD10_BODY_BYTES // 632
export const TDX_ATT_KEY_TYPES = Object.freeze({ ECDSA_P256: 2, ECDSA_P384: 3 })
export const SEV_SNP_V2_MIN_VERSION = 2
export const SEV_SNP_REPORT_BYTES = 1184 // 0x4A0
export const SEV_SNP_SIGNED_BYTES = 672 // 0x2A0
export const SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384 = 1

export const DEFAULT_TLS_EXPORTER_LABEL = "EXPORTER-aculeus-ra-tls"
export const DEFAULT_TLS_EXPORTER_LENGTH = 32
export const DEFAULT_QUOTE_TTL_MS = 5 * 60 * 1000 // 5 minutes
export const DEFAULT_NONCE_CACHE_TTL_MS = 10 * 60 * 1000 // 10 minutes
export const DEFAULT_NONCE_CACHE_MAX_ENTRIES = 100_000

const REPORT_DATA_DOMAIN = "zef-ra-tls:report-data:v1\0"
const HARDWARE_NONCE_DOMAIN = "mosler-ra-tls-nonce/v1|"
const QUOTE_SIG_DOMAIN = "zef-ra-tls:hardware-quote:v1\n"
const HEX64_RE = /^[0-9a-f]{64}$/
const HEX64_CI_RE = /^[0-9a-f]{64}$/i
const HEX96_CI_RE = /^[0-9a-f]{96}$/i
const MAX_CERT_CHAIN_DEPTH = 8

const POLICY_NONCE_CACHES = new WeakMap()

export class RaTlsSessionError extends Error {
  constructor(message, code = "ERR_RA_TLS_NO_SESSION") {
    super(message)
    this.name = "RaTlsSessionError"
    this.code = code
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function sha256Buf(data) {
  return crypto.createHash("sha256").update(data).digest()
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex")
}

function constantTimeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false
  return crypto.timingSafeEqual(sha256Buf(Buffer.from(a, "utf8")), sha256Buf(Buffer.from(b, "utf8")))
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]"
  }
  const keys = Object.keys(value).sort()
  const parts = []
  for (const key of keys) {
    if (value[key] === undefined) continue
    parts.push(JSON.stringify(key) + ":" + canonicalJson(value[key]))
  }
  return "{" + parts.join(",") + "}"
}

function encodeLengthPrefixedUtf8(text) {
  const bytes = Buffer.from(text, "utf8")
  const header = Buffer.alloc(4)
  header.writeUInt32BE(bytes.length, 0)
  return Buffer.concat([header, bytes])
}

function requireNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new TypeError(`${fieldName} must be a non-empty string`)
  }
  return value
}

function normalizeBinaryOrString(value, fieldName) {
  if (Buffer.isBuffer(value)) {
    if (value.length === 0) throw new TypeError(`${fieldName} must be non-empty`)
    return value.toString("hex")
  }
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0) throw new TypeError(`${fieldName} must be non-empty`)
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("hex")
  }
  if (typeof value === "string" && value.length > 0) {
    return value
  }
  throw new TypeError(`${fieldName} must be a non-empty Buffer, Uint8Array, or string`)
}

function normalizePrivateEd25519Key(signingKey) {
  const raw = isPlainObject(signingKey) && signingKey.privateKey ? signingKey.privateKey : signingKey
  if (!raw) {
    throw new TypeError("hardwareSigningKey is required")
  }
  const privateKey =
    typeof raw === "string" || Buffer.isBuffer(raw)
      ? crypto.createPrivateKey(raw)
      : raw
  if (typeof privateKey !== "object" || privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("hardwareSigningKey must be an Ed25519 private key")
  }
  const publicKey = crypto.createPublicKey(privateKey)
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
  return { privateKey, publicKey, publicKeyPem, fingerprint: sha256Hex(publicKeyPem) }
}

function normalizePublicEd25519Key(publicKeyInput) {
  const raw = isPlainObject(publicKeyInput) && publicKeyInput.publicKey ? publicKeyInput.publicKey : publicKeyInput
  if (!raw) {
    throw new TypeError("hardware public key is required")
  }
  const key =
    typeof raw === "string" || Buffer.isBuffer(raw)
      ? crypto.createPublicKey(raw)
      : raw
  if (typeof key !== "object" || key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("hardware public key must be an Ed25519 public key")
  }
  const publicKeyPem = key.export({ type: "spki", format: "pem" }).toString()
  return { key, publicKeyPem, fingerprint: sha256Hex(publicKeyPem) }
}

function quoteSigningPayload(quote) {
  const { signature: _ignored, ...unsigned } = quote
  return Buffer.from(QUOTE_SIG_DOMAIN + canonicalJson(unsigned), "utf8")
}

function resolveAllowlist(policy, singleFieldNames, listFieldNames) {
  const values = new Set()
  let provided = false

  for (const field of singleFieldNames) {
    if (policy[field] !== undefined) {
      provided = true
      if (typeof policy[field] !== "string" || policy[field].trim().length === 0) {
        return { ok: false, reason: `invalid_policy_${field}: must be a non-empty string`, values: null }
      }
      values.add(policy[field])
    }
  }

  for (const field of listFieldNames) {
    if (policy[field] !== undefined) {
      provided = true
      const raw = policy[field]
      const iterable = raw instanceof Set ? [...raw] : Array.isArray(raw) ? raw : null
      if (!iterable || iterable.length === 0) {
        return { ok: false, reason: `invalid_policy_${field}: must be a non-empty array or Set`, values: null }
      }
      for (const item of iterable) {
        if (typeof item !== "string" || item.trim().length === 0) {
          return { ok: false, reason: `invalid_policy_${field}: entries must be non-empty strings`, values: null }
        }
        values.add(item)
      }
    }
  }

  if (!provided || values.size === 0) {
    return { ok: false, reason: `missing_policy_${listFieldNames[0] ?? singleFieldNames[0]}: required allowlist/pin not configured`, values: null }
  }
  return { ok: true, values }
}

function matchInAllowlist(candidate, allowlistSet) {
  let matched = false
  for (const allowed of allowlistSet) {
    if (constantTimeEqualStrings(candidate, allowed)) {
      matched = true
    }
  }
  return matched
}

function resolveTrustedHardwareKeys(policy) {
  const rawKeys = []
  if (policy.hardwarePublicKey !== undefined) {
    rawKeys.push(policy.hardwarePublicKey)
  }
  if (policy.trustedHardwarePublicKeys !== undefined) {
    const list = policy.trustedHardwarePublicKeys instanceof Set
      ? [...policy.trustedHardwarePublicKeys]
      : Array.isArray(policy.trustedHardwarePublicKeys)
        ? policy.trustedHardwarePublicKeys
        : null
    if (!list || list.length === 0) {
      return { ok: false, reason: "invalid_policy_trustedHardwarePublicKeys: must be a non-empty array or Set" }
    }
    rawKeys.push(...list)
  }
  if (rawKeys.length === 0) {
    return { ok: false, reason: "missing_hardware_root_key: expectedPolicy.hardwarePublicKey or trustedHardwarePublicKeys is required" }
  }
  const normalized = []
  for (const rawKey of rawKeys) {
    try {
      normalized.push(normalizePublicEd25519Key(rawKey))
    } catch (err) {
      return { ok: false, reason: `invalid_hardware_root_key: ${err.message}` }
    }
  }
  return { ok: true, keys: normalized }
}

/**
 * Generates an Ed25519 key pair for mock hardware root attestation in tests
 * and protocol simulations.
 */
export function generateHardwareAttestationKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519")
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
  return {
    privateKey,
    publicKey,
    publicKeyPem,
    fingerprint: sha256Hex(publicKeyPem),
  }
}

/**
 * Computes the domain-separated SHA-256 `reportData` binding:
 * SHA256(domain || len(tlsExporterKey) || tlsExporterKey || len(nonce) || nonce
 *        || len(weightMerkleRoot) || weightMerkleRoot || len(runtimeDigest) || runtimeDigest
 *        || len(zeroLoggingConfigHash) || zeroLoggingConfigHash)
 */
export function computeReportData({
  tlsExporterKey,
  nonce,
  weightMerkleRoot,
  runtimeDigest,
  zeroLoggingConfigHash,
} = {}) {
  const exporterStr = normalizeBinaryOrString(tlsExporterKey, "tlsExporterKey")
  const nonceStr = normalizeBinaryOrString(nonce, "nonce")
  const merkleStr = requireNonEmptyString(weightMerkleRoot, "weightMerkleRoot")
  const runtimeStr = requireNonEmptyString(runtimeDigest, "runtimeDigest")
  const zeroLogStr = requireNonEmptyString(zeroLoggingConfigHash, "zeroLoggingConfigHash")

  const hash = crypto.createHash("sha256")
  hash.update(Buffer.from(REPORT_DATA_DOMAIN, "utf8"))
  hash.update(encodeLengthPrefixedUtf8(exporterStr))
  hash.update(encodeLengthPrefixedUtf8(nonceStr))
  hash.update(encodeLengthPrefixedUtf8(merkleStr))
  hash.update(encodeLengthPrefixedUtf8(runtimeStr))
  hash.update(encodeLengthPrefixedUtf8(zeroLogStr))
  return hash.digest("hex")
}

/**
 * Replay-protection nonce cache rejecting reused attestation nonces.
 * Fails closed if cache capacity is exhausted after pruning expired entries.
 */
export class NonceCache {
  #entries = new Map()
  #maxEntries
  #defaultTtlMs
  #nowFn

  constructor({
    maxEntries = DEFAULT_NONCE_CACHE_MAX_ENTRIES,
    defaultTtlMs = DEFAULT_NONCE_CACHE_TTL_MS,
    nowFn = Date.now,
  } = {}) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer")
    }
    if (!Number.isFinite(defaultTtlMs) || defaultTtlMs < 0) {
      throw new RangeError("defaultTtlMs must be a non-negative finite number")
    }
    if (typeof nowFn !== "function") {
      throw new TypeError("nowFn must be a function")
    }
    this.#maxEntries = maxEntries
    this.#defaultTtlMs = defaultTtlMs
    this.#nowFn = nowFn
  }

  get size() {
    return this.#entries.size
  }

  prune(nowMs = this.#nowFn()) {
    let removed = 0
    for (const [nonce, expiryMs] of this.#entries) {
      if (expiryMs < nowMs) {
        this.#entries.delete(nonce)
        removed++
      }
    }
    return removed
  }

  has(nonce, nowMs = this.#nowFn()) {
    if (typeof nonce !== "string" || nonce.length === 0) return false
    const expiryMs = this.#entries.get(nonce)
    if (expiryMs === undefined) return false
    if (expiryMs < nowMs) {
      this.#entries.delete(nonce)
      return false
    }
    return true
  }

  consume(nonce, { expiresAtMs, nowMs = this.#nowFn() } = {}) {
    if (typeof nonce !== "string" || nonce.length === 0) {
      return { ok: false, reason: "invalid_nonce: nonce must be a non-empty string" }
    }
    if (!Number.isFinite(nowMs)) {
      return { ok: false, reason: "invalid_clock: nowMs must be a finite number" }
    }
    const existingExpiry = this.#entries.get(nonce)
    if (existingExpiry !== undefined) {
      if (existingExpiry >= nowMs) {
        return { ok: false, reason: "nonce_replay: attestation nonce has already been used" }
      }
      this.#entries.delete(nonce)
    }

    if (this.#entries.size >= this.#maxEntries) {
      this.prune(nowMs)
      if (this.#entries.size >= this.#maxEntries) {
        return { ok: false, reason: "nonce_cache_full: replay cache capacity exceeded (fail closed)" }
      }
    }

    const retainUntil = Math.max(
      nowMs + this.#defaultTtlMs,
      Number.isFinite(expiresAtMs) ? expiresAtMs : 0,
    )
    this.#entries.set(nonce, retainUntil)
    return { ok: true, reason: "ok", retainUntil }
  }

  clear() {
    this.#entries.clear()
  }
}

export function createNonceCache(options) {
  return new NonceCache(options)
}

/**
 * TEST-ONLY mock hardware attestation quote generator.
 *
 * Constructs an Ed25519-signed mock JSON quote marked `mock: true` binding
 * `reportData = SHA256(tlsExporterKey || nonce || weightMerkleRoot || runtimeDigest || zeroLoggingConfigHash)`.
 * `verifyRaTlsQuote` REJECTS mock quotes by default (`allowMockAttestation = false`)
 * with `"mock_attestation_rejected_in_production"`.
 * Note: `tlsExporterKey` itself is never serialized into the quote; only its
 * cryptographic binding (`reportData`) is attested.
 */
export function createMockHardwareQuote({
  cpuMeasurement,
  gpuMeasurement,
  runtimeDigest,
  weightMerkleRoot,
  zeroLoggingConfigHash,
  tlsExporterKey,
  nonce,
  issuedAtMs = Date.now(),
  expiresAtMs = issuedAtMs + DEFAULT_QUOTE_TTL_MS,
  hardwareSigningKey,
  cpuPlatform = "intel-tdx",
  gpuPlatform = "nvidia-h100-cc",
} = {}) {
  requireNonEmptyString(cpuMeasurement, "cpuMeasurement")
  requireNonEmptyString(gpuMeasurement, "gpuMeasurement")
  requireNonEmptyString(runtimeDigest, "runtimeDigest")
  requireNonEmptyString(weightMerkleRoot, "weightMerkleRoot")
  requireNonEmptyString(zeroLoggingConfigHash, "zeroLoggingConfigHash")
  requireNonEmptyString(cpuPlatform, "cpuPlatform")
  requireNonEmptyString(gpuPlatform, "gpuPlatform")

  if (!Number.isFinite(issuedAtMs)) {
    throw new TypeError("issuedAtMs must be a finite number")
  }
  if (!Number.isFinite(expiresAtMs)) {
    throw new TypeError("expiresAtMs must be a finite number")
  }

  const normalizedNonce = normalizeBinaryOrString(nonce, "nonce")
  const { privateKey, fingerprint } = normalizePrivateEd25519Key(hardwareSigningKey)

  const reportData = computeReportData({
    tlsExporterKey,
    nonce: normalizedNonce,
    weightMerkleRoot,
    runtimeDigest,
    zeroLoggingConfigHash,
  })

  const unsigned = {
    schema: RA_TLS_QUOTE_SCHEMA,
    version: 1,
    mock: true,
    cpuPlatform,
    gpuPlatform,
    cpuMeasurement,
    gpuMeasurement,
    runtimeDigest,
    weightMerkleRoot,
    zeroLoggingConfigHash,
    nonce: normalizedNonce,
    reportData,
    issuedAtMs,
    expiresAtMs,
    hardwareKeyFingerprint: fingerprint,
    signatureAlgorithm: "Ed25519",
  }

  const signature = crypto
    .sign(null, quoteSigningPayload(unsigned), privateKey)
    .toString("base64")

  return Object.freeze({ ...unsigned, signature })
}

// ---------------------------------------------------------------------------
// Hardware Binary Attestation Quotes (Intel TDX DCAP v4 & AMD SEV-SNP v2)
// ---------------------------------------------------------------------------

function normalizeRawBytesInput(value, fieldName) {
  if (Buffer.isBuffer(value)) {
    if (value.length === 0) throw new TypeError(`${fieldName} must be non-empty`)
    return value
  }
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0) throw new TypeError(`${fieldName} must be non-empty`)
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength)
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const trimmed = value.trim()
    if (HEX64_CI_RE.test(trimmed)) {
      return Buffer.from(trimmed, "hex")
    }
    return Buffer.from(trimmed, "utf8")
  }
  throw new TypeError(`${fieldName} must be a non-empty Buffer, Uint8Array, or string`)
}

function decodeBinaryQuoteInput(input) {
  if (Buffer.isBuffer(input)) return input
  if (input instanceof Uint8Array) {
    return Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  }
  if (typeof input === "string" && input.trim().length > 0) {
    const trimmed = input.trim()
    if (/^[0-9a-f]+$/i.test(trimmed) && trimmed.length % 2 === 0 && trimmed.length >= 1272) {
      return Buffer.from(trimmed, "hex")
    }
    const decoded = Buffer.from(trimmed, "base64")
    if (decoded.length === 0) return null
    return decoded
  }
  return null
}

function isAllZeroBuffer(buf) {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) return false
  }
  return true
}

function reverseBuffer(buf) {
  const out = Buffer.allocUnsafe(buf.length)
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[buf.length - 1 - i]
  }
  return out
}

function normalizeSpkiPin(rawPin) {
  if (typeof rawPin !== "string") return null
  const stripped = rawPin.trim().replace(/^sha256[:/]/i, "").toLowerCase()
  if (!HEX64_RE.test(stripped)) return null
  return stripped
}

/**
 * Computes the canonical lowercase SHA-256 hex digest of an X.509 certificate
 * or public key's DER-encoded SubjectPublicKeyInfo (SPKI).
 */
export function computeSpkiSha256(certOrKey) {
  if (certOrKey instanceof crypto.X509Certificate) {
    return sha256Hex(certOrKey.publicKey.export({ type: "spki", format: "der" }))
  }
  if (typeof certOrKey === "string" || Buffer.isBuffer(certOrKey)) {
    const text = Buffer.isBuffer(certOrKey) ? certOrKey.toString("utf8") : certOrKey
    if (text.includes("BEGIN CERTIFICATE")) {
      const cert = new crypto.X509Certificate(certOrKey)
      return sha256Hex(cert.publicKey.export({ type: "spki", format: "der" }))
    }
    const key = crypto.createPublicKey(certOrKey)
    return sha256Hex(key.export({ type: "spki", format: "der" }))
  }
  if (certOrKey && typeof certOrKey === "object" && typeof certOrKey.export === "function") {
    return sha256Hex(certOrKey.export({ type: "spki", format: "der" }))
  }
  throw new TypeError("certOrKey must be an X509Certificate, PEM certificate, or public KeyObject")
}

/**
 * Computes the 64-byte hardware `report_data` channel binding:
 *   bytes  0..31: SHA3-256(tlsExporterKey || enclavePqPubKeyHash)
 *   bytes 32..63: SHA3-256("mosler-ra-tls-nonce/v1|" || nonce) when `nonce` is
 *                 provided, otherwise 32 zero bytes.
 */
export function computeHardwareReportData({ tlsExporterKey, enclavePqPubKeyHash, nonce } = {}) {
  const exporterBuf = normalizeRawBytesInput(tlsExporterKey, "tlsExporterKey")
  const pqPubHashBuf = normalizeRawBytesInput(enclavePqPubKeyHash, "enclavePqPubKeyHash")
  const primary = crypto
    .createHash("sha3-256")
    .update(exporterBuf)
    .update(pqPubHashBuf)
    .digest()
  let secondary
  if (nonce !== undefined && nonce !== null) {
    const normalizedNonce = normalizeBinaryOrString(nonce, "nonce")
    secondary = crypto
      .createHash("sha3-256")
      .update(Buffer.from(HARDWARE_NONCE_DOMAIN, "utf8"))
      .update(Buffer.from(normalizedNonce, "utf8"))
      .digest()
  } else {
    secondary = Buffer.alloc(32, 0)
  }
  return Buffer.concat([primary, secondary])
}

/**
 * Strictly parses an Intel TDX DCAP v4 binary quote (`sgx_quote4_t` / TD10 body).
 * Validates exact header version `0x0004`, `att_key_type` (2=ECDSA-P256 or
 * 3=ECDSA-P384), `tee_type` `0x00000081` (TDX), non-zero QE vendor ID & 48-byte
 * MRTD, RTMR[0..3], 64-byte `report_data`, and exact signature data length.
 * Never throws on untrusted binary input; returns `{ ok: false, reason }`.
 */
export function parseTdxDcapV4Quote(quoteBytes) {
  const reject = (reason) => ({ ok: false, reason })
  const buf = decodeBinaryQuoteInput(quoteBytes)
  if (!buf) {
    return reject("invalid_tdx_quote_bytes: quoteBytes must be a non-empty Buffer, Uint8Array, or base64 string")
  }
  if (buf.length < TDX_SIGNED_BYTES + 4) {
    return reject(`tdx_quote_truncated: expected at least ${TDX_SIGNED_BYTES + 4} bytes, got ${buf.length}`)
  }

  const version = buf.readUInt16LE(0)
  if (version !== TDX_DCAP_V4_VERSION) {
    return reject(`invalid_tdx_version: expected 0x0004 (4), got 0x${version.toString(16).padStart(4, "0")}`)
  }

  const attKeyType = buf.readUInt16LE(2)
  if (attKeyType !== TDX_ATT_KEY_TYPES.ECDSA_P256 && attKeyType !== TDX_ATT_KEY_TYPES.ECDSA_P384) {
    return reject(`unsupported_tdx_att_key_type: expected 2 (ECDSA-P256) or 3 (ECDSA-P384), got ${attKeyType}`)
  }

  const teeType = buf.readUInt32LE(4)
  if (teeType !== TDX_TEE_TYPE) {
    return reject(`invalid_tdx_tee_type: expected 0x00000081 (TDX), got 0x${teeType.toString(16).padStart(8, "0")}`)
  }

  const qeSvn = buf.readUInt16LE(8)
  const pceSvn = buf.readUInt16LE(10)
  const qeVendorId = buf.subarray(12, 28)
  if (isAllZeroBuffer(qeVendorId)) {
    return reject("invalid_tdx_qe_vendor_id: QE vendor ID cannot be all zeros")
  }
  const userData = buf.subarray(28, 48)

  // TD10 Report Body (584 bytes starting at offset 48)
  const body = buf.subarray(TDX_HEADER_BYTES, TDX_SIGNED_BYTES)
  const teeTcbSvn = body.subarray(0, 16)
  const mrseam = body.subarray(16, 64)
  const mrsignerseam = body.subarray(64, 112)
  const seamAttributes = body.subarray(112, 120)
  const tdAttributes = body.subarray(120, 128)
  const xfam = body.subarray(128, 136)
  const mrtdBuf = body.subarray(136, 184)
  if (isAllZeroBuffer(mrtdBuf)) {
    return reject("invalid_tdx_mrtd: 48-byte MRTD measurement cannot be all zeros")
  }
  const mrconfigid = body.subarray(184, 232)
  const mrowner = body.subarray(232, 280)
  const mrownerconfig = body.subarray(280, 328)
  const rtmr0 = body.subarray(328, 376).toString("hex")
  const rtmr1 = body.subarray(376, 424).toString("hex")
  const rtmr2 = body.subarray(424, 472).toString("hex")
  const rtmr3 = body.subarray(472, 520).toString("hex")
  const reportData = Buffer.from(body.subarray(520, 584))

  const signatureDataLen = buf.readUInt32LE(TDX_SIGNED_BYTES)
  const minSigBytes = attKeyType === TDX_ATT_KEY_TYPES.ECDSA_P384 ? 96 : 64
  if (signatureDataLen < minSigBytes) {
    return reject(`invalid_tdx_signature_length: signature_data_len ${signatureDataLen} < minimum ${minSigBytes} bytes`)
  }
  if (buf.length !== TDX_SIGNED_BYTES + 4 + signatureDataLen) {
    return reject(
      `tdx_quote_length_mismatch: buffer length ${buf.length} !== declared ${TDX_SIGNED_BYTES + 4 + signatureDataLen}`,
    )
  }

  const signatureData = buf.subarray(TDX_SIGNED_BYTES + 4)
  const signatureBytes = Buffer.from(signatureData.subarray(0, minSigBytes))
  const coordBytes = minSigBytes / 2
  if (isAllZeroBuffer(signatureBytes.subarray(0, coordBytes)) || isAllZeroBuffer(signatureBytes.subarray(coordBytes))) {
    return reject("invalid_tdx_signature: ECDSA r or s component is all zeros")
  }

  const debugEnabled = (tdAttributes[0] & 0x01) !== 0

  return {
    ok: true,
    format: "intel-tdx-dcap-v4",
    version,
    attKeyType,
    teeType,
    qeSvn,
    pceSvn,
    qeVendorIdHex: qeVendorId.toString("hex"),
    userDataHex: userData.toString("hex"),
    teeTcbSvnHex: teeTcbSvn.toString("hex"),
    mrseam: mrseam.toString("hex"),
    mrsignerseam: mrsignerseam.toString("hex"),
    seamAttributesHex: seamAttributes.toString("hex"),
    tdAttributesHex: tdAttributes.toString("hex"),
    xfamHex: xfam.toString("hex"),
    debugEnabled,
    mrtd: mrtdBuf.toString("hex"),
    mrconfigid: mrconfigid.toString("hex"),
    mrowner: mrowner.toString("hex"),
    mrownerconfig: mrownerconfig.toString("hex"),
    rtmrs: Object.freeze([rtmr0, rtmr1, rtmr2, rtmr3]),
    reportData,
    reportDataHex: reportData.toString("hex"),
    signatureDataLen,
    signatureBytes,
    signedRegion: Buffer.from(buf.subarray(0, TDX_SIGNED_BYTES)),
  }
}

/**
 * Strictly parses an AMD SEV-SNP v2+ binary attestation report (1184 bytes / 0x4A0).
 * Validates exact length, `version >= 2`, `vmpl` in 0..3, `signature_algo === 1`
 * (ECDSA P-384 with SHA-384), non-zero 48-byte launch `measurement`, 64-byte
 * `report_data`, and little-endian padded `(r, s)` ECDSA P-384 signature block.
 * Never throws on untrusted binary input; returns `{ ok: false, reason }`.
 */
export function parseSevSnpV2Report(reportBytes) {
  const reject = (reason) => ({ ok: false, reason })
  const buf = decodeBinaryQuoteInput(reportBytes)
  if (!buf) {
    return reject("invalid_sev_snp_report_bytes: reportBytes must be a non-empty Buffer, Uint8Array, or base64 string")
  }
  if (buf.length !== SEV_SNP_REPORT_BYTES) {
    return reject(`invalid_sev_snp_report_length: expected ${SEV_SNP_REPORT_BYTES} bytes, got ${buf.length}`)
  }

  const version = buf.readUInt32LE(0x000)
  if (version < SEV_SNP_V2_MIN_VERSION || version > 16) {
    return reject(`invalid_sev_snp_version: expected version >= ${SEV_SNP_V2_MIN_VERSION}, got ${version}`)
  }

  const guestSvn = buf.readUInt32LE(0x004)
  const policy = buf.readBigUInt64LE(0x008)
  const familyId = buf.subarray(0x010, 0x020).toString("hex")
  const imageId = buf.subarray(0x020, 0x030).toString("hex")
  const vmpl = buf.readUInt32LE(0x030)
  if (vmpl > 3) {
    return reject(`invalid_sev_snp_vmpl: expected vmpl in 0..3, got ${vmpl}`)
  }

  const signatureAlgo = buf.readUInt32LE(0x034)
  if (signatureAlgo !== SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384) {
    return reject(`unsupported_sev_snp_signature_algo: expected 1 (ECDSA-P384-SHA384), got ${signatureAlgo}`)
  }

  const currentTcb = buf.readBigUInt64LE(0x038)
  const platformInfo = buf.readBigUInt64LE(0x040)
  const flags = buf.readUInt32LE(0x048)

  const reportData = Buffer.from(buf.subarray(0x050, 0x090))
  const measurementBuf = buf.subarray(0x090, 0x0c0)
  if (isAllZeroBuffer(measurementBuf)) {
    return reject("invalid_sev_snp_measurement: 48-byte launch measurement cannot be all zeros")
  }
  const hostData = buf.subarray(0x0c0, 0x0e0).toString("hex")
  const idKeyDigest = buf.subarray(0x0e0, 0x110).toString("hex")
  const authorKeyDigest = buf.subarray(0x110, 0x140).toString("hex")
  const reportId = buf.subarray(0x140, 0x160).toString("hex")
  const reportedTcb = buf.readBigUInt64LE(0x180)
  const chipId = buf.subarray(0x1a0, 0x1e0).toString("hex")

  // Signature block at 0x2A0..0x49F: r (72B LE), s (72B LE)
  const rField = buf.subarray(0x2a0, 0x2e8)
  const sField = buf.subarray(0x2e8, 0x330)
  if (!isAllZeroBuffer(rField.subarray(48, 72)) || !isAllZeroBuffer(sField.subarray(48, 72))) {
    return reject("invalid_sev_snp_signature_padding: non-zero upper padding bytes in ECDSA P-384 r/s fields")
  }
  const rBE = reverseBuffer(rField.subarray(0, 48))
  const sBE = reverseBuffer(sField.subarray(0, 48))
  if (isAllZeroBuffer(rBE) || isAllZeroBuffer(sBE)) {
    return reject("invalid_sev_snp_signature: ECDSA r or s component is all zeros")
  }
  const signatureBytes = Buffer.concat([rBE, sBE])
  const debugEnabled = ((policy >> 19n) & 1n) !== 0n

  return {
    ok: true,
    format: "amd-sev-snp-v2",
    version,
    guestSvn,
    policy: policy.toString(16),
    vmpl,
    signatureAlgo,
    currentTcb: currentTcb.toString(16),
    platformInfo: platformInfo.toString(16),
    flags,
    debugEnabled,
    familyId,
    imageId,
    measurement: measurementBuf.toString("hex"),
    hostData,
    idKeyDigest,
    authorKeyDigest,
    reportId,
    reportedTcb: reportedTcb.toString(16),
    chipId,
    reportData,
    reportDataHex: reportData.toString("hex"),
    signatureBytes,
    signedRegion: Buffer.from(buf.subarray(0, SEV_SNP_SIGNED_BYTES)),
  }
}

function resolveVendorRootSpkiPins(policy) {
  const pins = new Set()
  if (policy.trustedVendorRootSpkis !== undefined) {
    const raw =
      policy.trustedVendorRootSpkis instanceof Set
        ? [...policy.trustedVendorRootSpkis]
        : Array.isArray(policy.trustedVendorRootSpkis)
          ? policy.trustedVendorRootSpkis
          : null
    if (!raw || raw.length === 0) {
      return { ok: false, reason: "invalid_vendor_root_pin: trustedVendorRootSpkis must be a non-empty array or Set" }
    }
    for (const item of raw) {
      const pin = normalizeSpkiPin(item)
      if (!pin) {
        return { ok: false, reason: "invalid_vendor_root_pin: SPKI pins must be 64-character hex SHA-256 digests" }
      }
      pins.add(pin)
    }
  }
  if (policy.trustedVendorRootCertsPem !== undefined) {
    const certs = Array.isArray(policy.trustedVendorRootCertsPem)
      ? policy.trustedVendorRootCertsPem
      : [policy.trustedVendorRootCertsPem]
    if (certs.length === 0) {
      return { ok: false, reason: "invalid_vendor_root_pin: trustedVendorRootCertsPem must be non-empty" }
    }
    for (const pem of certs) {
      try {
        pins.add(computeSpkiSha256(pem))
      } catch (err) {
        return { ok: false, reason: `invalid_vendor_root_cert: ${err.message}` }
      }
    }
  }
  if (pins.size === 0) {
    return {
      ok: false,
      reason: "missing_vendor_root_pin: expectedPolicy.trustedVendorRootSpkis or trustedVendorRootCertsPem is required",
    }
  }
  return { ok: true, pins }
}

function resolveHardwareMeasurementPins(policy, format) {
  const singleFields =
    format === "intel-tdx-dcap-v4"
      ? ["expectedMrtd", "mrtd", "expectedCpuMeasurement", "cpuMeasurement", "expectedMeasurement"]
      : ["expectedMeasurement", "measurement", "expectedCpuMeasurement", "cpuMeasurement"]
  const listFields =
    format === "intel-tdx-dcap-v4"
      ? ["allowedMrtds", "allowedCpuMeasurements", "allowedMeasurements"]
      : ["allowedMeasurements", "allowedCpuMeasurements"]

  const rawRes = resolveAllowlist(policy, singleFields, listFields)
  if (!rawRes.ok) {
    return {
      ok: false,
      reason: rawRes.reason.startsWith("missing_policy_")
        ? `missing_measurement_pin: ${rawRes.reason}`
        : rawRes.reason,
    }
  }
  const normalized = new Set()
  for (const val of rawRes.values) {
    const clean = val.trim().toLowerCase()
    if (!HEX96_CI_RE.test(clean)) {
      return {
        ok: false,
        reason: `invalid_measurement_pin: hardware measurement pin must be a 96-character hex SHA-384 digest (48 bytes), got length ${clean.length}`,
      }
    }
    normalized.add(clean)
  }
  return { ok: true, values: normalized }
}

function verifyX509CertificateChain(certChainPem, trustedRootSpkis, { nowMs, maxClockSkewMs = 0 }) {
  if (!Array.isArray(certChainPem) || certChainPem.length === 0) {
    return { ok: false, reason: "missing_cert_chain: envelope.certChainPem must be a non-empty array of PEM X.509 certificates" }
  }
  if (certChainPem.length > MAX_CERT_CHAIN_DEPTH) {
    return { ok: false, reason: `cert_chain_too_deep: certificate chain exceeds max depth ${MAX_CERT_CHAIN_DEPTH}` }
  }

  const certs = []
  for (let i = 0; i < certChainPem.length; i++) {
    try {
      const entry = certChainPem[i]
      const cert = entry instanceof crypto.X509Certificate ? entry : new crypto.X509Certificate(entry)
      certs.push(cert)
    } catch (err) {
      return { ok: false, reason: `invalid_x509_cert: certChainPem[${i}] failed to parse (${err.message})` }
    }
  }

  // Validate temporal validity for every certificate in the chain.
  for (let i = 0; i < certs.length; i++) {
    const validFromMs = Date.parse(certs[i].validFrom)
    const validToMs = Date.parse(certs[i].validTo)
    if (!Number.isFinite(validFromMs) || !Number.isFinite(validToMs)) {
      return { ok: false, reason: `invalid_x509_validity: certChainPem[${i}] has unparseable validity window` }
    }
    if (nowMs + maxClockSkewMs < validFromMs) {
      return { ok: false, reason: `x509_cert_not_yet_valid: certChainPem[${i}] validFrom ${certs[i].validFrom}` }
    }
    if (nowMs - maxClockSkewMs > validToMs) {
      return { ok: false, reason: `x509_cert_expired: certChainPem[${i}] validTo ${certs[i].validTo}` }
    }
  }

  // Verify every parent link cryptographically and enforce CA constraint on issuers.
  for (let i = 0; i < certs.length - 1; i++) {
    const subject = certs[i]
    const issuer = certs[i + 1]
    if (!issuer.ca) {
      return { ok: false, reason: `x509_issuer_not_ca: certChainPem[${i + 1}] lacks Basic Constraints CA:TRUE` }
    }
    if (!subject.checkIssued(issuer)) {
      return { ok: false, reason: `x509_issuer_mismatch: certChainPem[${i}] was not issued by certChainPem[${i + 1}]` }
    }
    let sigOk = false
    try {
      sigOk = subject.verify(issuer.publicKey)
    } catch {
      sigOk = false
    }
    if (!sigOk) {
      return { ok: false, reason: `x509_chain_signature_invalid: certChainPem[${i}] signature failed against certChainPem[${i + 1}]` }
    }
  }

  // Root must self-verify and match a pinned trusted vendor root SPKI.
  const root = certs[certs.length - 1]
  let rootSelfSigned = false
  try {
    rootSelfSigned = root.verify(root.publicKey)
  } catch {
    rootSelfSigned = false
  }
  if (!rootSelfSigned) {
    return { ok: false, reason: "x509_root_not_self_signed: root certificate failed self-signature verification" }
  }

  const rootSpkiSha256 = computeSpkiSha256(root)
  if (!matchInAllowlist(rootSpkiSha256, trustedRootSpkis)) {
    return {
      ok: false,
      reason: `untrusted_vendor_root_spki: root SPKI ${rootSpkiSha256} is not in trustedVendorRootSpkis`,
    }
  }

  const leaf = certs[0]
  const leafSpkiSha256 = computeSpkiSha256(leaf)
  return {
    ok: true,
    leaf,
    root,
    leafSpkiSha256,
    rootSpkiSha256,
    chainLength: certs.length,
  }
}

/**
 * Verifies a real binary hardware attestation quote envelope (Intel TDX DCAP v4
 * or AMD SEV-SNP v2) end-to-end:
 *   1. Exact binary header/body/signature parsing
 *   2. X.509 certificate chain validation & vendor root SPKI pinning (fail closed)
 *   3. Cryptographic ECDSA P-256 / P-384 hardware quote signature verification
 *   4. 48-byte MRTD / launch measurement pinning (and optional TDX RTMR / SNP VMPL pins)
 *   5. 64-byte `report_data` channel binding to `SHA3-256(tlsExporterKey || enclavePqPubKeyHash)`
 *      and `SHA3-256("mosler-ra-tls-nonce/v1|" || nonce)`
 *   6. Replay protection via `NonceCache` (consumed only after all checks pass)
 */
export function verifyHardwareQuoteEnvelope(envelope, expectedPolicy) {
  const reject = (reason) => ({ ok: false, reason, verifiedClaims: null })

  if (!isPlainObject(envelope)) {
    return reject("invalid_quote: hardware quote envelope must be a plain object")
  }
  if (!isPlainObject(expectedPolicy)) {
    return reject("invalid_policy: expectedPolicy must be a plain object")
  }
  if (envelope.mock === true) {
    return reject("mock_attestation_rejected_in_production: hardware quote verifier never accepts mock: true envelopes")
  }
  if (envelope.schema !== HARDWARE_QUOTE_ENVELOPE_SCHEMA) {
    return reject(`invalid_quote_schema: expected ${HARDWARE_QUOTE_ENVELOPE_SCHEMA}, got ${String(envelope.schema)}`)
  }
  if (!HARDWARE_QUOTE_FORMATS.includes(envelope.format)) {
    return reject(`unsupported_hardware_quote_format: ${String(envelope.format)}`)
  }

  // 1. Parse strict binary TDX DCAP v4 or SEV-SNP v2 structure.
  const rawQuoteInput = envelope.quoteBytes ?? envelope.rawQuote
  const parsed =
    envelope.format === "intel-tdx-dcap-v4"
      ? parseTdxDcapV4Quote(rawQuoteInput)
      : parseSevSnpV2Report(rawQuoteInput)
  if (!parsed.ok) {
    return reject(parsed.reason)
  }

  if (parsed.debugEnabled && expectedPolicy.allowDebugEnclave !== true) {
    return reject("debug_enclave_rejected: hardware quote indicates DEBUG mode enabled")
  }

  // 2. Resolve mandatory policy pins (vendor root SPKIs, measurement pin, TLS exporter, PQ pubkey hash, nonce).
  const rootPinResult = resolveVendorRootSpkiPins(expectedPolicy)
  if (!rootPinResult.ok) return reject(rootPinResult.reason)

  const measurementPinResult = resolveHardwareMeasurementPins(expectedPolicy, envelope.format)
  if (!measurementPinResult.ok) return reject(measurementPinResult.reason)

  let tlsExporterBuf
  let normalizedTlsExporterKey
  try {
    tlsExporterBuf = normalizeRawBytesInput(expectedPolicy.tlsExporterKey, "expectedPolicy.tlsExporterKey")
    normalizedTlsExporterKey = normalizeBinaryOrString(expectedPolicy.tlsExporterKey, "expectedPolicy.tlsExporterKey")
  } catch (err) {
    return reject(`missing_tls_exporter_key: ${err.message}`)
  }

  const rawPqHash = envelope.enclavePqPubKeyHash
  if (typeof rawPqHash !== "string" || rawPqHash.trim().length === 0) {
    return reject("missing_enclave_pq_pubkey_hash: envelope.enclavePqPubKeyHash is required")
  }
  if (expectedPolicy.expectedEnclavePqPubKeyHash !== undefined) {
    if (typeof expectedPolicy.expectedEnclavePqPubKeyHash !== "string" || expectedPolicy.expectedEnclavePqPubKeyHash.trim().length === 0) {
      return reject("invalid_policy_enclave_pq_pubkey_hash: expectedEnclavePqPubKeyHash must be a non-empty string")
    }
    if (!constantTimeEqualStrings(rawPqHash.trim().toLowerCase(), expectedPolicy.expectedEnclavePqPubKeyHash.trim().toLowerCase())) {
      return reject("enclave_pq_pubkey_hash_mismatch: envelope.enclavePqPubKeyHash does not match expectedEnclavePqPubKeyHash")
    }
  }

  let normalizedNonce
  try {
    normalizedNonce = normalizeBinaryOrString(envelope.nonce, "envelope.nonce")
  } catch (err) {
    return reject(`missing_quote_nonce: ${err.message}`)
  }

  let expectedNonce = null
  const hasExpectedNonce = expectedPolicy.expectedNonce !== undefined
  const hasAliasNonce = expectedPolicy.nonce !== undefined
  if (hasExpectedNonce || hasAliasNonce) {
    try {
      const n1 = hasExpectedNonce ? normalizeBinaryOrString(expectedPolicy.expectedNonce, "expectedPolicy.expectedNonce") : null
      const n2 = hasAliasNonce ? normalizeBinaryOrString(expectedPolicy.nonce, "expectedPolicy.nonce") : null
      if (n1 !== null && n2 !== null && !constantTimeEqualStrings(n1, n2)) {
        return reject("conflicting_policy_nonce: expectedNonce and nonce disagree")
      }
      expectedNonce = n1 ?? n2
    } catch (err) {
      return reject(`invalid_expected_nonce: ${err.message}`)
    }
  } else if (expectedPolicy.allowAnyFreshNonce !== true) {
    return reject("missing_expected_nonce: expectedPolicy.expectedNonce (or nonce) is required")
  }

  const nowMs =
    expectedPolicy.nowMs !== undefined
      ? expectedPolicy.nowMs
      : typeof expectedPolicy.nowFn === "function"
        ? expectedPolicy.nowFn()
        : Date.now()
  if (!Number.isFinite(nowMs)) {
    return reject("invalid_policy_clock: nowMs must be a finite number")
  }
  const maxClockSkewMs = expectedPolicy.maxClockSkewMs ?? 0
  if (!Number.isFinite(maxClockSkewMs) || maxClockSkewMs < 0) {
    return reject("invalid_policy_clock_skew: maxClockSkewMs must be a non-negative finite number")
  }

  // 3. Validate X.509 certificate chain and vendor root SPKI pin.
  const chainResult = verifyX509CertificateChain(envelope.certChainPem, rootPinResult.pins, {
    nowMs,
    maxClockSkewMs,
  })
  if (!chainResult.ok) {
    return reject(chainResult.reason)
  }

  // 4. Cryptographically verify the binary hardware quote signature against leaf cert public key.
  const leafPubKey = chainResult.leaf.publicKey
  const expectedCurve =
    envelope.format === "intel-tdx-dcap-v4" && parsed.attKeyType === TDX_ATT_KEY_TYPES.ECDSA_P256
      ? "prime256v1"
      : "secp384r1"
  const hashAlg = expectedCurve === "prime256v1" ? "sha256" : "sha384"

  if (leafPubKey.asymmetricKeyType !== "ec" || leafPubKey.asymmetricKeyDetails?.namedCurve !== expectedCurve) {
    return reject(
      `invalid_leaf_key_curve: expected EC ${expectedCurve} for ${envelope.format}, got ${String(leafPubKey.asymmetricKeyType)}/${String(leafPubKey.asymmetricKeyDetails?.namedCurve)}`,
    )
  }

  let quoteSigOk = false
  try {
    quoteSigOk = crypto.verify(
      hashAlg,
      parsed.signedRegion,
      { key: leafPubKey, dsaEncoding: "ieee-p1363" },
      parsed.signatureBytes,
    )
  } catch {
    quoteSigOk = false
  }
  if (!quoteSigOk) {
    return reject("invalid_hardware_quote_signature: binary hardware quote ECDSA signature verification failed")
  }

  // 5. Optional envelope temporal window check.
  if (envelope.issuedAtMs !== undefined || envelope.expiresAtMs !== undefined) {
    if (!Number.isFinite(envelope.issuedAtMs) || !Number.isFinite(envelope.expiresAtMs)) {
      return reject("invalid_quote_timestamps: issuedAtMs and expiresAtMs must be finite numbers")
    }
    if (envelope.expiresAtMs <= envelope.issuedAtMs) {
      return reject("invalid_quote_window: expiresAtMs must be strictly greater than issuedAtMs")
    }
    if (expectedPolicy.maxQuoteLifetimeMs !== undefined) {
      if (!Number.isFinite(expectedPolicy.maxQuoteLifetimeMs) || expectedPolicy.maxQuoteLifetimeMs <= 0) {
        return reject("invalid_policy_max_lifetime: maxQuoteLifetimeMs must be a positive finite number")
      }
      if (envelope.expiresAtMs - envelope.issuedAtMs > expectedPolicy.maxQuoteLifetimeMs) {
        return reject("quote_lifetime_exceeded: quote validity window exceeds policy maxQuoteLifetimeMs")
      }
    }
    if (nowMs > envelope.expiresAtMs) {
      return reject(`quote_expired: quote expired at ${envelope.expiresAtMs} (now=${nowMs})`)
    }
    if (nowMs + maxClockSkewMs < envelope.issuedAtMs) {
      return reject(`quote_not_yet_valid: quote issuedAtMs ${envelope.issuedAtMs} is in the future (now=${nowMs})`)
    }
  }

  // 6. Verify challenge nonce match.
  if (expectedNonce !== null && !constantTimeEqualStrings(normalizedNonce, expectedNonce)) {
    return reject("nonce_mismatch: quote nonce does not match expected challenge nonce")
  }

  // 7. Verify 64-byte hardware report_data binding:
  //    bytes 0..31  === SHA3-256(tlsExporterKey || enclavePqPubKeyHash)
  //    bytes 32..63 === SHA3-256("mosler-ra-tls-nonce/v1|" || nonce)
  const expectedReportDataBuf = computeHardwareReportData({
    tlsExporterKey: tlsExporterBuf,
    enclavePqPubKeyHash: rawPqHash.trim(),
    nonce: normalizedNonce,
  })
  if (!crypto.timingSafeEqual(parsed.reportData.subarray(0, 32), expectedReportDataBuf.subarray(0, 32))) {
    return reject(
      "report_data_mismatch: hardware report_data[0..31] does not match SHA3-256(tlsExporterKey || enclavePqPubKeyHash)",
    )
  }
  if (!crypto.timingSafeEqual(parsed.reportData.subarray(32, 64), expectedReportDataBuf.subarray(32, 64))) {
    return reject(
      "report_data_nonce_mismatch: hardware report_data[32..63] does not bind freshness nonce",
    )
  }

  // 8. Verify 48-byte hardware measurement pin (MRTD for TDX, launch measurement for SEV-SNP).
  const hwMeasurement = envelope.format === "intel-tdx-dcap-v4" ? parsed.mrtd : parsed.measurement
  if (!matchInAllowlist(hwMeasurement, measurementPinResult.values)) {
    return reject(`untrusted_hardware_measurement: measurement ${hwMeasurement} is not in trusted hardware allowlist`)
  }

  // Optional TDX RTMR pinning and SEV-SNP VMPL cap.
  if (envelope.format === "intel-tdx-dcap-v4" && expectedPolicy.expectedRtmrs !== undefined) {
    const rtmrPins = expectedPolicy.expectedRtmrs
    for (let i = 0; i < 4; i++) {
      const pin = Array.isArray(rtmrPins) ? rtmrPins[i] : rtmrPins?.[`rtmr${i}`]
      if (pin === undefined || pin === null) continue
      if (typeof pin !== "string" || !HEX96_CI_RE.test(pin.trim())) {
        return reject(`invalid_rtmr_pin: expectedRtmrs[${i}] must be a 96-character hex SHA-384 digest`)
      }
      if (!constantTimeEqualStrings(parsed.rtmrs[i], pin.trim().toLowerCase())) {
        return reject(`untrusted_tdx_rtmr: RTMR[${i}] ${parsed.rtmrs[i]} does not match pinned digest`)
      }
    }
  }
  if (envelope.format === "amd-sev-snp-v2" && expectedPolicy.maxVmpl !== undefined) {
    if (!Number.isInteger(expectedPolicy.maxVmpl) || expectedPolicy.maxVmpl < 0 || expectedPolicy.maxVmpl > 3) {
      return reject("invalid_policy_max_vmpl: maxVmpl must be an integer in 0..3")
    }
    if (parsed.vmpl > expectedPolicy.maxVmpl) {
      return reject(`untrusted_sev_snp_vmpl: report VMPL ${parsed.vmpl} exceeds maxVmpl ${expectedPolicy.maxVmpl}`)
    }
  }

  // Optional extra claim pins (when configured on policy).
  if (
    expectedPolicy.pinnedWeightMerkleRoot !== undefined ||
    expectedPolicy.expectedWeightMerkleRoot !== undefined ||
    expectedPolicy.allowedWeightMerkleRoots !== undefined
  ) {
    const weightAllow = resolveAllowlist(
      expectedPolicy,
      ["pinnedWeightMerkleRoot", "expectedWeightMerkleRoot"],
      ["allowedWeightMerkleRoots"],
    )
    if (!weightAllow.ok) return reject(weightAllow.reason)
    if (typeof envelope.weightMerkleRoot !== "string" || !matchInAllowlist(envelope.weightMerkleRoot, weightAllow.values)) {
      return reject("unpinned_weight_merkle_root: hardware quote weightMerkleRoot does not match pinned model weights")
    }
  }
  if (expectedPolicy.expectedRuntimeDigest !== undefined || expectedPolicy.allowedRuntimeDigests !== undefined) {
    const runtimeAllow = resolveAllowlist(expectedPolicy, ["expectedRuntimeDigest"], ["allowedRuntimeDigests"])
    if (!runtimeAllow.ok) return reject(runtimeAllow.reason)
    if (typeof envelope.runtimeDigest !== "string" || !matchInAllowlist(envelope.runtimeDigest, runtimeAllow.values)) {
      return reject("unapproved_runtime_digest: hardware quote runtimeDigest is not approved")
    }
  }

  // 9. Enforce replay protection via NonceCache ONLY after all crypto & policy checks pass.
  let nonceCache = expectedPolicy.nonceCache
  if (nonceCache === undefined) {
    nonceCache = POLICY_NONCE_CACHES.get(expectedPolicy)
    if (!nonceCache) {
      nonceCache = new NonceCache()
      POLICY_NONCE_CACHES.set(expectedPolicy, nonceCache)
    }
  } else if (!(nonceCache instanceof NonceCache) && typeof nonceCache?.consume !== "function") {
    return reject("invalid_nonce_cache: expectedPolicy.nonceCache must be a NonceCache instance")
  }

  const replayCheck = nonceCache.consume(normalizedNonce, {
    expiresAtMs: envelope.expiresAtMs,
    nowMs,
  })
  if (!replayCheck.ok) {
    return reject(replayCheck.reason)
  }

  return {
    ok: true,
    reason: "ok",
    verifiedClaims: Object.freeze({
      schema: envelope.schema,
      format: envelope.format,
      attestationKind: "hardware_binary_quote",
      mock: false,
      cpuPlatform: envelope.format === "intel-tdx-dcap-v4" ? "intel-tdx" : "amd-sev-snp",
      cpuMeasurement: hwMeasurement,
      measurement: hwMeasurement,
      ...(envelope.format === "intel-tdx-dcap-v4"
        ? { mrtd: parsed.mrtd, rtmrs: parsed.rtmrs, attKeyType: parsed.attKeyType, teeType: parsed.teeType }
        : { vmpl: parsed.vmpl, guestSvn: parsed.guestSvn, chipId: parsed.chipId }),
      reportData: parsed.reportDataHex,
      enclavePqPubKeyHash: rawPqHash.trim().toLowerCase(),
      rootSpkiSha256: chainResult.rootSpkiSha256,
      leafSpkiSha256: chainResult.leafSpkiSha256,
      certChainLength: chainResult.chainLength,
      nonce: normalizedNonce,
      tlsExporterBindingSha256: sha256Hex(Buffer.from(normalizedTlsExporterKey, "utf8")),
      weightMerkleRoot: envelope.weightMerkleRoot ?? null,
      runtimeDigest: envelope.runtimeDigest ?? null,
      zeroLoggingConfigHash: envelope.zeroLoggingConfigHash ?? null,
      issuedAtMs: envelope.issuedAtMs ?? null,
      expiresAtMs: envelope.expiresAtMs ?? null,
      verifiedAtMs: nowMs,
    }),
  }
}

/**
 * Verifies an RA-TLS hardware attestation quote against `expectedPolicy`.
 *
 * Production default: `allowMockAttestation = false`.
 * - Real binary hardware envelopes (`HARDWARE_QUOTE_ENVELOPE_SCHEMA`) are verified
 *   strictly via `verifyHardwareQuoteEnvelope`.
 * - Any quote with `mock: true` or using the test-only Ed25519 JSON mock schema
 *   (`RA_TLS_QUOTE_SCHEMA` from `createMockHardwareQuote`) FAILS CLOSED with
 *   `"mock_attestation_rejected_in_production"` unless `expectedPolicy.allowMockAttestation === true`.
 */
export function verifyRaTlsQuote(quote, expectedPolicy) {
  const reject = (reason) => ({ ok: false, reason, verifiedClaims: null })

  if (!isPlainObject(quote)) {
    return reject("invalid_quote: quote must be a plain object")
  }
  if (!isPlainObject(expectedPolicy)) {
    return reject("invalid_policy: expectedPolicy must be a plain object")
  }

  const allowMockAttestation = expectedPolicy.allowMockAttestation === true

  // 0. Dispatch real binary hardware envelopes directly to verifyHardwareQuoteEnvelope.
  if (
    quote.schema === HARDWARE_QUOTE_ENVELOPE_SCHEMA ||
    (quote.mock !== true && (quote.quoteBytes !== undefined || quote.rawQuote !== undefined))
  ) {
    return verifyHardwareQuoteEnvelope(quote, expectedPolicy)
  }

  // 1. Quarantine mock quotes strictly by default (allowMockAttestation defaults to false).
  if (quote.mock === true || quote.schema === RA_TLS_QUOTE_SCHEMA) {
    if (!allowMockAttestation) {
      return reject(
        "mock_attestation_rejected_in_production: mock Ed25519 RA-TLS quote rejected because allowMockAttestation is not explicitly enabled",
      )
    }
  }

  // 2. Validate mock quote schema and mandatory fields (only reachable when allowMockAttestation === true).
  if (quote.schema !== RA_TLS_QUOTE_SCHEMA || quote.version !== 1) {
    return reject(`invalid_quote_schema: unsupported schema ${String(quote.schema)} v${String(quote.version)}`)
  }
  if (quote.signatureAlgorithm !== "Ed25519") {
    return reject(`unsupported_signature_algorithm: expected Ed25519, got ${String(quote.signatureAlgorithm)}`)
  }
  for (const field of [
    "cpuPlatform",
    "gpuPlatform",
    "cpuMeasurement",
    "gpuMeasurement",
    "runtimeDigest",
    "weightMerkleRoot",
    "zeroLoggingConfigHash",
    "nonce",
    "signature",
  ]) {
    if (typeof quote[field] !== "string" || quote[field].trim().length === 0) {
      return reject(`missing_quote_field: ${field} must be a non-empty string`)
    }
  }
  if (typeof quote.reportData !== "string" || !HEX64_RE.test(quote.reportData)) {
    return reject("invalid_report_data: reportData must be a 64-character lowercase hex SHA-256 digest")
  }
  if (!Number.isFinite(quote.issuedAtMs) || !Number.isFinite(quote.expiresAtMs)) {
    return reject("invalid_quote_timestamps: issuedAtMs and expiresAtMs must be finite numbers")
  }
  if (quote.expiresAtMs <= quote.issuedAtMs) {
    return reject("invalid_quote_window: expiresAtMs must be strictly greater than issuedAtMs")
  }

  // 2. Resolve and validate all mandatory policy anchors (fail closed if any omitted).
  const keyResult = resolveTrustedHardwareKeys(expectedPolicy)
  if (!keyResult.ok) return reject(keyResult.reason)

  let normalizedTlsExporterKey
  try {
    normalizedTlsExporterKey = normalizeBinaryOrString(expectedPolicy.tlsExporterKey, "expectedPolicy.tlsExporterKey")
  } catch (err) {
    return reject(`missing_tls_exporter_key: ${err.message}`)
  }

  const cpuAllow = resolveAllowlist(expectedPolicy, ["expectedCpuMeasurement", "cpuMeasurement"], ["allowedCpuMeasurements"])
  if (!cpuAllow.ok) return reject(cpuAllow.reason)

  const gpuAllow = resolveAllowlist(expectedPolicy, ["expectedGpuMeasurement", "gpuMeasurement"], ["allowedGpuMeasurements"])
  if (!gpuAllow.ok) return reject(gpuAllow.reason)

  const runtimeAllow = resolveAllowlist(expectedPolicy, ["expectedRuntimeDigest", "runtimeDigest"], ["allowedRuntimeDigests"])
  if (!runtimeAllow.ok) return reject(runtimeAllow.reason)

  const weightAllow = resolveAllowlist(
    expectedPolicy,
    ["pinnedWeightMerkleRoot", "expectedWeightMerkleRoot", "weightMerkleRoot"],
    ["allowedWeightMerkleRoots"],
  )
  if (!weightAllow.ok) return reject(weightAllow.reason)

  const zeroLogAllow = resolveAllowlist(
    expectedPolicy,
    ["expectedZeroLoggingConfigHash", "zeroLoggingConfigHash"],
    ["allowedZeroLoggingConfigHashes"],
  )
  if (!zeroLogAllow.ok) return reject(zeroLogAllow.reason)

  let expectedNonce = null
  const hasExpectedNonce = expectedPolicy.expectedNonce !== undefined
  const hasAliasNonce = expectedPolicy.nonce !== undefined
  if (hasExpectedNonce || hasAliasNonce) {
    try {
      const n1 = hasExpectedNonce ? normalizeBinaryOrString(expectedPolicy.expectedNonce, "expectedPolicy.expectedNonce") : null
      const n2 = hasAliasNonce ? normalizeBinaryOrString(expectedPolicy.nonce, "expectedPolicy.nonce") : null
      if (n1 !== null && n2 !== null && !constantTimeEqualStrings(n1, n2)) {
        return reject("conflicting_policy_nonce: expectedNonce and nonce disagree")
      }
      expectedNonce = n1 ?? n2
    } catch (err) {
      return reject(`invalid_expected_nonce: ${err.message}`)
    }
  } else if (expectedPolicy.allowAnyFreshNonce !== true) {
    return reject("missing_expected_nonce: expectedPolicy.expectedNonce (or nonce) is required")
  }

  const nowMs =
    expectedPolicy.nowMs !== undefined
      ? expectedPolicy.nowMs
      : typeof expectedPolicy.nowFn === "function"
        ? expectedPolicy.nowFn()
        : Date.now()
  if (!Number.isFinite(nowMs)) {
    return reject("invalid_policy_clock: nowMs must be a finite number")
  }

  const maxClockSkewMs = expectedPolicy.maxClockSkewMs ?? 0
  if (!Number.isFinite(maxClockSkewMs) || maxClockSkewMs < 0) {
    return reject("invalid_policy_clock_skew: maxClockSkewMs must be a non-negative finite number")
  }

  if (expectedPolicy.maxQuoteLifetimeMs !== undefined) {
    if (!Number.isFinite(expectedPolicy.maxQuoteLifetimeMs) || expectedPolicy.maxQuoteLifetimeMs <= 0) {
      return reject("invalid_policy_max_lifetime: maxQuoteLifetimeMs must be a positive finite number")
    }
    if (quote.expiresAtMs - quote.issuedAtMs > expectedPolicy.maxQuoteLifetimeMs) {
      return reject("quote_lifetime_exceeded: quote validity window exceeds policy maxQuoteLifetimeMs")
    }
  }

  // 3. Verify Ed25519 hardware root signature BEFORE mutating any replay cache.
  let sigBytes
  try {
    sigBytes = Buffer.from(quote.signature, "base64")
    if (sigBytes.length !== 64) {
      return reject("invalid_signature_length: Ed25519 signature must be 64 bytes")
    }
  } catch {
    return reject("invalid_signature_encoding: signature must be valid base64")
  }

  const payload = quoteSigningPayload(quote)
  let verifiedKey = null
  for (const candidateKey of keyResult.keys) {
    if (
      quote.hardwareKeyFingerprint !== undefined &&
      !constantTimeEqualStrings(String(quote.hardwareKeyFingerprint), candidateKey.fingerprint)
    ) {
      continue
    }
    try {
      if (crypto.verify(null, payload, candidateKey.key, sigBytes)) {
        verifiedKey = candidateKey
        break
      }
    } catch {
      // Try next trusted root key if multiple are configured.
    }
  }
  if (!verifiedKey) {
    return reject("invalid_hardware_signature: Ed25519 quote signature failed verification against trusted hardware root key")
  }

  // 4. Verify temporal freshness (expired or future-dated quotes fail closed).
  if (nowMs > quote.expiresAtMs) {
    return reject(`quote_expired: quote expired at ${quote.expiresAtMs} (now=${nowMs})`)
  }
  if (nowMs + maxClockSkewMs < quote.issuedAtMs) {
    return reject(`quote_not_yet_valid: quote issuedAtMs ${quote.issuedAtMs} is in the future (now=${nowMs})`)
  }

  // 5. Verify challenge nonce match.
  if (expectedNonce !== null && !constantTimeEqualStrings(quote.nonce, expectedNonce)) {
    return reject("nonce_mismatch: quote nonce does not match expected challenge nonce")
  }

  // 6. Recompute and verify cryptographic reportData binding (TLS exporter key + nonce + pins).
  const expectedReportData = computeReportData({
    tlsExporterKey: normalizedTlsExporterKey,
    nonce: quote.nonce,
    weightMerkleRoot: quote.weightMerkleRoot,
    runtimeDigest: quote.runtimeDigest,
    zeroLoggingConfigHash: quote.zeroLoggingConfigHash,
  })
  if (!constantTimeEqualStrings(quote.reportData, expectedReportData)) {
    return reject("report_data_mismatch: quote reportData does not bind live tlsExporterKey and attested claims")
  }

  // 7. Enforce CPU, GPU, runtime, weight Merkle root, and zero-logging pins.
  if (!matchInAllowlist(quote.cpuMeasurement, cpuAllow.values)) {
    return reject(`untrusted_cpu_measurement: cpuMeasurement ${quote.cpuMeasurement} is not in trusted TDX/SEV-SNP allowlist`)
  }
  if (!matchInAllowlist(quote.gpuMeasurement, gpuAllow.values)) {
    return reject(`untrusted_gpu_measurement: gpuMeasurement ${quote.gpuMeasurement} is not in trusted H100/B200 CC allowlist`)
  }
  if (!matchInAllowlist(quote.runtimeDigest, runtimeAllow.values)) {
    return reject(`unapproved_runtime_digest: runtimeDigest ${quote.runtimeDigest} is not approved`)
  }
  if (!matchInAllowlist(quote.weightMerkleRoot, weightAllow.values)) {
    return reject(`unpinned_weight_merkle_root: weightMerkleRoot ${quote.weightMerkleRoot} does not match pinned model weights`)
  }
  if (!matchInAllowlist(quote.zeroLoggingConfigHash, zeroLogAllow.values)) {
    return reject(`non_zero_logging_config: zeroLoggingConfigHash ${quote.zeroLoggingConfigHash} does not match attested zero-logging policy`)
  }

  // 8. Enforce replay protection via NonceCache (only after all crypto & policy checks succeed).
  let nonceCache = expectedPolicy.nonceCache
  if (nonceCache === undefined) {
    nonceCache = POLICY_NONCE_CACHES.get(expectedPolicy)
    if (!nonceCache) {
      nonceCache = new NonceCache()
      POLICY_NONCE_CACHES.set(expectedPolicy, nonceCache)
    }
  } else if (!(nonceCache instanceof NonceCache) && typeof nonceCache?.consume !== "function") {
    return reject("invalid_nonce_cache: expectedPolicy.nonceCache must be a NonceCache instance")
  }

  const replayCheck = nonceCache.consume(quote.nonce, { expiresAtMs: quote.expiresAtMs, nowMs })
  if (!replayCheck.ok) {
    return reject(replayCheck.reason)
  }

  return {
    ok: true,
    reason: "ok",
    verifiedClaims: Object.freeze({
      schema: quote.schema,
      attestationKind: "mock_ed25519_test_only",
      mock: true,
      cpuPlatform: quote.cpuPlatform,
      gpuPlatform: quote.gpuPlatform,
      cpuMeasurement: quote.cpuMeasurement,
      gpuMeasurement: quote.gpuMeasurement,
      runtimeDigest: quote.runtimeDigest,
      weightMerkleRoot: quote.weightMerkleRoot,
      zeroLoggingConfigHash: quote.zeroLoggingConfigHash,
      nonce: quote.nonce,
      reportData: quote.reportData,
      tlsExporterBindingSha256: sha256Hex(Buffer.from(normalizedTlsExporterKey, "utf8")),
      hardwareKeyFingerprint: verifiedKey.fingerprint,
      issuedAtMs: quote.issuedAtMs,
      expiresAtMs: quote.expiresAtMs,
      verifiedAtMs: nowMs,
    }),
  }
}

/**
 * Convenience stateful RA-TLS verifier holding a dedicated replay-protection
 * NonceCache and reusable base policy for gateway upstream integrations.
 */
export function createRaTlsVerifier(basePolicy) {
  if (!isPlainObject(basePolicy)) {
    throw new TypeError("basePolicy must be a plain object")
  }
  const nonceCache = basePolicy.nonceCache ?? new NonceCache()
  return {
    nonceCache,
    verify(quote, perConnectionOverrides = {}) {
      return verifyRaTlsQuote(quote, {
        ...basePolicy,
        ...perConnectionOverrides,
        nonceCache,
      })
    },
  }
}

/**
 * Wraps Node's RFC 5705/8446 `tlsSocket.exportKeyingMaterial` to derive a
 * session-unique channel binding key tied strictly to the live TLS 1.3 session.
 * Fails closed with `RaTlsSessionError` if no active TLS 1.3 session is present.
 */
export function deriveTlsBinding(
  tlsSocket,
  label = DEFAULT_TLS_EXPORTER_LABEL,
  { length = DEFAULT_TLS_EXPORTER_LENGTH, context, requireTls13 = true } = {},
) {
  if (typeof label !== "string" || label.length === 0) {
    throw new TypeError("label must be a non-empty string")
  }
  if (!Number.isInteger(length) || length < 16 || length > 1024) {
    throw new RangeError("length must be an integer between 16 and 1024 bytes")
  }
  if (context !== undefined && !Buffer.isBuffer(context) && !(context instanceof Uint8Array)) {
    throw new TypeError("context must be a Buffer or Uint8Array when provided")
  }

  if (!tlsSocket || typeof tlsSocket !== "object") {
    throw new RaTlsSessionError("TLS session is absent: tlsSocket is required for RA-TLS channel binding")
  }
  if (tlsSocket.destroyed === true) {
    throw new RaTlsSessionError("TLS session is closed: cannot derive RA-TLS exporter binding from destroyed socket")
  }
  if ("encrypted" in tlsSocket && tlsSocket.encrypted !== true) {
    throw new RaTlsSessionError("TLS session is not encrypted: RA-TLS requires an active TLS transport")
  }
  if (typeof tlsSocket.exportKeyingMaterial !== "function") {
    throw new RaTlsSessionError(
      "TLS session does not expose exportKeyingMaterial (RFC 5705/8446); plain sockets cannot satisfy RA-TLS",
    )
  }

  if (typeof tlsSocket.getProtocol === "function") {
    const protocol = tlsSocket.getProtocol()
    if (!protocol) {
      throw new RaTlsSessionError("TLS handshake incomplete: no negotiated TLS protocol on socket")
    }
    if (requireTls13 && protocol !== "TLSv1.3") {
      throw new RaTlsSessionError(
        `RA-TLS requires TLSv1.3 for exporter binding; negotiated protocol was ${protocol}`,
        "ERR_RA_TLS_PROTOCOL_VERSION",
      )
    }
  }

  let exported
  try {
    exported =
      context !== undefined
        ? tlsSocket.exportKeyingMaterial(length, label, context)
        : tlsSocket.exportKeyingMaterial(length, label)
  } catch (err) {
    throw new RaTlsSessionError(`TLS exportKeyingMaterial failed: ${err.message}`, "ERR_RA_TLS_EXPORTER_FAILED")
  }

  if (!Buffer.isBuffer(exported) && !(exported instanceof Uint8Array)) {
    throw new RaTlsSessionError("TLS exportKeyingMaterial returned non-binary output", "ERR_RA_TLS_EXPORTER_FAILED")
  }
  const keyBuf = Buffer.from(exported.buffer, exported.byteOffset, exported.byteLength)
  if (keyBuf.length !== length) {
    throw new RaTlsSessionError(
      `TLS exportKeyingMaterial returned ${keyBuf.length} bytes, expected ${length}`,
      "ERR_RA_TLS_EXPORTER_FAILED",
    )
  }
  if (keyBuf.every((byte) => byte === 0)) {
    throw new RaTlsSessionError("TLS exportKeyingMaterial returned degenerate all-zero key material", "ERR_RA_TLS_EXPORTER_FAILED")
  }

  return keyBuf
}
