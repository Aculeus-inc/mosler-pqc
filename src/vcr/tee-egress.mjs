// @ts-nocheck
// Enterprise VPC TEE Attested Egress Proxy receipt wrapper (TDX / SEV-SNP /
// Nitro) for Verifiable Compliance Receipts (VCR).
//
// IMPORTANT MOCK QUARANTINE:
// Without a real binary `hardwareQuoteEnvelope` (TDX DCAP v4 / SEV-SNP v2)
// verified against pinned vendor root SPKIs, `createVpcTeeReceipt` produces a
// TEST-ONLY Ed25519 mock stamp (`quote.mock: true`). `verifyVpcTeeReceipt`
// defaults to `allowMockAttestation = false` and FAILS CLOSED on mock stamps
// with `"mock_attestation_rejected_in_production"` unless `allowMockAttestation: true`
// is explicitly passed in test environments.
//
// Zero external dependencies (Node 22+ built-ins only). Zero plaintext stored.

import crypto from "node:crypto"
import { verifyHardwareQuoteEnvelope } from "../ra-tls/attestation.mjs"
import { canonicalJson, sha256Hex } from "./commitments.mjs"

export const VPC_TEE_SCHEMA = "zef.vcr.vpc-tee-receipt.v1"
export const MAX_TEE_WIRE_BYTES = 64 * 1024 * 1024 // 64 MiB
export const MAX_TEE_RECEIPT_BYTES = 4096 // O(1) <= 4 KiB mock/compact receipt shape
export const MAX_TEE_HARDWARE_RECEIPT_BYTES = 16_384 // O(1) <= 16 KiB with embedded X.509 PEM chain
export const SUPPORTED_TEE_PLATFORMS = Object.freeze(["tdx", "sev-snp", "nitro"])
export const SUPPORTED_TEE_ENCODINGS = Object.freeze(["identity", "zstd", "gzip", "br", "deflate"])

const TEE_SIG_DOMAIN = "zef-vcr:vpc-tee-receipt:v1\n"
const HEX64_RE = /^[0-9a-f]{64}$/

const QUOTE_FORMATS = Object.freeze({
  tdx: "intel-tdx-quote-v4",
  "sev-snp": "amd-sev-snp-report-v2",
  nitro: "aws-nitro-cose-attestation-v1",
})

export function generateTeeKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519")
  return {
    privateKey,
    publicKey,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  }
}

function normalizeSigningKeys(signingKeyPair) {
  if (!signingKeyPair) {
    return generateTeeKeyPair()
  }
  const privateKey =
    typeof signingKeyPair.privateKey === "string"
      ? crypto.createPrivateKey(signingKeyPair.privateKey)
      : signingKeyPair.privateKey
  if (!privateKey) {
    throw new TypeError("signingKeyPair.privateKey is required when signingKeyPair is provided")
  }
  const publicKey = signingKeyPair.publicKey
    ? typeof signingKeyPair.publicKey === "string"
      ? crypto.createPublicKey(signingKeyPair.publicKey)
      : signingKeyPair.publicKey
    : crypto.createPublicKey(privateKey)
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
  return { privateKey, publicKey, publicKeyPem }
}

function normalizePublicKey(publicKeyPem) {
  const key =
    typeof publicKeyPem === "string" || Buffer.isBuffer(publicKeyPem)
      ? crypto.createPublicKey(publicKeyPem)
      : publicKeyPem
  const canonicalPem = key.export({ type: "spki", format: "pem" }).toString()
  return { key, canonicalPem, fingerprint: sha256Hex(canonicalPem) }
}

function computeReportDataSha256({ enclaveMeasurement, wireSha256, encoding, policyHash }) {
  return sha256Hex(
    canonicalJson({
      enclaveMeasurement,
      wireSha256,
      encoding,
      policyHash,
    }),
  )
}

function teeSigningPayload(receipt) {
  const { signature: _ignored, ...unsigned } = receipt
  return Buffer.from(TEE_SIG_DOMAIN + canonicalJson(unsigned), "utf8")
}

/**
 * Creates a VPC TEE egress receipt.
 *
 * TEST-ONLY MOCK STAMP WARNING:
 * Unless `hardwareQuoteEnvelope` (a real binary TDX DCAP v4 or SEV-SNP v2 quote
 * envelope) is supplied, this stamps `quote.mock = true` (`attestationKind: "mock_ed25519_test_only"`).
 * Passing `allowMockAttestation: false` without `hardwareQuoteEnvelope` throws
 * immediately (`mock_attestation_rejected_in_production`).
 * `verifyVpcTeeReceipt` defaults to `allowMockAttestation = false` and rejects
 * mock stamps in production.
 */
export function createVpcTeeReceipt({
  enclaveMeasurement,
  wireSha256,
  encoding = "zstd",
  policyHash,
  signingKeyPair,
  platform = "tdx",
  wireByteLength = null,
  secretMerkleRoot = null,
  target = null,
  quoteNonce,
  hardwareQuoteEnvelope = null,
  allowMockAttestation,
} = {}) {
  if (!hardwareQuoteEnvelope && allowMockAttestation === false) {
    throw new Error(
      "mock_attestation_rejected_in_production: createVpcTeeReceipt without a real hardwareQuoteEnvelope is test-only",
    )
  }
  if (typeof enclaveMeasurement !== "string" || enclaveMeasurement.trim().length < 16) {
    throw new TypeError("enclaveMeasurement must be a non-empty enclave digest string (>= 16 chars)")
  }
  if (typeof wireSha256 !== "string" || !HEX64_RE.test(wireSha256)) {
    throw new TypeError("wireSha256 must be a 64-character lowercase hex SHA-256 digest")
  }
  const normalizedEncoding = typeof encoding === "string" ? encoding.trim().toLowerCase() : ""
  if (!SUPPORTED_TEE_ENCODINGS.includes(normalizedEncoding)) {
    throw new TypeError(
      `Unsupported TEE egress encoding "${encoding}"; expected one of ${SUPPORTED_TEE_ENCODINGS.join(", ")}`,
    )
  }
  if (typeof policyHash !== "string" || policyHash.trim().length === 0) {
    throw new TypeError("policyHash must be a non-empty string")
  }
  const normalizedPlatform = typeof platform === "string" ? platform.trim().toLowerCase() : ""
  if (!SUPPORTED_TEE_PLATFORMS.includes(normalizedPlatform)) {
    throw new TypeError(
      `Unsupported TEE platform "${platform}"; expected one of ${SUPPORTED_TEE_PLATFORMS.join(", ")}`,
    )
  }
  if (wireByteLength !== null && wireByteLength !== undefined) {
    if (!Number.isInteger(wireByteLength) || wireByteLength < 0) {
      throw new RangeError("wireByteLength must be a non-negative integer")
    }
    if (wireByteLength > MAX_TEE_WIRE_BYTES) {
      throw new RangeError(
        `VPC TEE egress payload (${wireByteLength} bytes) exceeds 64 MiB limit (${MAX_TEE_WIRE_BYTES} bytes)`,
      )
    }
  }
  if (secretMerkleRoot !== null && secretMerkleRoot !== undefined) {
    const rootHex = typeof secretMerkleRoot === "string" ? secretMerkleRoot : secretMerkleRoot?.root
    if (typeof rootHex !== "string" || !HEX64_RE.test(rootHex)) {
      throw new TypeError("secretMerkleRoot must be null or a 64-character lowercase hex digest")
    }
    secretMerkleRoot = rootHex
  }

  const { privateKey, publicKeyPem } = normalizeSigningKeys(signingKeyPair)
  const enclavePublicKeyFingerprint = sha256Hex(publicKeyPem)
  const reportDataSha256 = computeReportDataSha256({
    enclaveMeasurement: enclaveMeasurement.trim(),
    wireSha256,
    encoding: normalizedEncoding,
    policyHash,
  })
  const hasHardwareQuote = Boolean(hardwareQuoteEnvelope && typeof hardwareQuoteEnvelope === "object")
  const maxBytes = hasHardwareQuote ? MAX_TEE_HARDWARE_RECEIPT_BYTES : MAX_TEE_RECEIPT_BYTES

  const unsigned = {
    schema: VPC_TEE_SCHEMA,
    receiptId: crypto.randomUUID(),
    platform: normalizedPlatform,
    enclaveMeasurement: enclaveMeasurement.trim(),
    wireSha256,
    wireByteLength: wireByteLength ?? null,
    maxSupportedWireBytes: MAX_TEE_WIRE_BYTES,
    encoding: normalizedEncoding,
    supportsCompressedUpstreams: true,
    policyHash,
    secretMerkleRoot: secretMerkleRoot ?? null,
    target: typeof target === "string" && target.length <= 256 ? target : null,
    issuedAt: new Date().toISOString(),
    quote: {
      format: QUOTE_FORMATS[normalizedPlatform],
      mock: !hasHardwareQuote,
      attestationKind: hasHardwareQuote ? "hardware_binary_quote" : "mock_ed25519_test_only",
      nonce:
        typeof quoteNonce === "string" && quoteNonce.length >= 16
          ? quoteNonce
          : crypto.randomBytes(16).toString("hex"),
      reportDataSha256,
      enclavePublicKeyFingerprint,
      zeroLoggingRuntime: true,
    },
    ...(hasHardwareQuote ? { hardwareQuoteEnvelope: structuredClone(hardwareQuoteEnvelope) } : {}),
    overheadModel: {
      receiptSizeClass: "O(1)",
      maxReceiptBytes: maxBytes,
      expectedProxyOverheadMs: "<1",
    },
    plaintextIncluded: false,
    signatureAlgorithm: "Ed25519",
  }

  const signature = crypto
    .sign(null, teeSigningPayload(unsigned), privateKey)
    .toString("base64")

  const receipt = Object.freeze({ ...unsigned, signature })
  const receiptBytes = Buffer.byteLength(JSON.stringify(receipt), "utf8")
  if (receiptBytes > maxBytes) {
    throw new RangeError(`VPC TEE receipt exceeded O(1) ${maxBytes}-byte cap (${receiptBytes} bytes)`)
  }
  return receipt
}

export function verifyVpcTeeReceipt(
  receipt,
  publicKeyPem,
  {
    expectedMeasurement,
    expectedPolicyHash,
    expectedWireSha256,
    allowMockAttestation = false,
    hardwareQuotePolicy,
  } = {},
) {
  const errors = []
  if (!receipt || typeof receipt !== "object") {
    return { valid: false, errors: ["receipt must be an object"], receiptBytes: 0, platform: null, encoding: null }
  }

  const hasHardwareQuote = Boolean(receipt.hardwareQuoteEnvelope && typeof receipt.hardwareQuoteEnvelope === "object")
  const maxBytes = hasHardwareQuote ? MAX_TEE_HARDWARE_RECEIPT_BYTES : MAX_TEE_RECEIPT_BYTES
  const receiptBytes = Buffer.byteLength(JSON.stringify(receipt), "utf8")
  if (receiptBytes > maxBytes) {
    errors.push(`Receipt exceeds O(1) ${maxBytes}-byte cap (${receiptBytes} bytes)`)
  }
  if (receipt.schema !== VPC_TEE_SCHEMA) {
    errors.push(`Unexpected VPC TEE schema: ${receipt.schema}`)
  }
  if (!SUPPORTED_TEE_PLATFORMS.includes(receipt.platform)) {
    errors.push(`Unsupported TEE platform: ${receipt.platform}`)
  }
  if (!SUPPORTED_TEE_ENCODINGS.includes(receipt.encoding)) {
    errors.push(`Unsupported TEE encoding: ${receipt.encoding}`)
  }
  if (typeof receipt.enclaveMeasurement !== "string" || receipt.enclaveMeasurement.length < 16) {
    errors.push("Missing or malformed enclaveMeasurement")
  }
  if (typeof receipt.wireSha256 !== "string" || !HEX64_RE.test(receipt.wireSha256)) {
    errors.push("Missing or malformed wireSha256")
  }
  if (receipt.wireByteLength !== null && receipt.wireByteLength !== undefined) {
    if (!Number.isInteger(receipt.wireByteLength) || receipt.wireByteLength < 0 || receipt.wireByteLength > MAX_TEE_WIRE_BYTES) {
      errors.push(`Invalid wireByteLength: ${receipt.wireByteLength}`)
    }
  }
  if (receipt.plaintextIncluded !== false) {
    errors.push("VPC TEE receipt must set plaintextIncluded: false")
  }
  if (!receipt.quote || typeof receipt.quote !== "object") {
    errors.push("Missing hardware quote block")
  } else {
    const expectedReportData = computeReportDataSha256({
      enclaveMeasurement: receipt.enclaveMeasurement,
      wireSha256: receipt.wireSha256,
      encoding: receipt.encoding,
      policyHash: receipt.policyHash,
    })
    if (receipt.quote.reportDataSha256 !== expectedReportData) {
      errors.push("Quote reportDataSha256 does not match receipt commitments")
    }
    if (receipt.quote.zeroLoggingRuntime !== true) {
      errors.push("Quote must attest zeroLoggingRuntime: true")
    }
  }

  // Enforce mock attestation quarantine (allowMockAttestation defaults to false).
  if (hasHardwareQuote) {
    if (!hardwareQuotePolicy || typeof hardwareQuotePolicy !== "object") {
      errors.push("hardwareQuotePolicy is required to verify embedded hardwareQuoteEnvelope")
    } else {
      const hwRes = verifyHardwareQuoteEnvelope(receipt.hardwareQuoteEnvelope, hardwareQuotePolicy)
      if (!hwRes.ok) {
        errors.push(`hardwareQuoteEnvelope verification failed: ${hwRes.reason}`)
      } else if (
        hwRes.verifiedClaims?.measurement &&
        receipt.enclaveMeasurement.toLowerCase() !== hwRes.verifiedClaims.measurement.toLowerCase()
      ) {
        errors.push("Receipt enclaveMeasurement does not match verified hardware quote measurement")
      }
    }
  } else if (allowMockAttestation !== true) {
    errors.push(
      "mock_attestation_rejected_in_production: VPC TEE receipt uses a test-only Ed25519 mock stamp without a verified hardwareQuoteEnvelope (pass allowMockAttestation: true only in tests)",
    )
  }

  if (expectedMeasurement !== undefined && receipt.enclaveMeasurement !== expectedMeasurement) {
    errors.push(`enclaveMeasurement mismatch (got ${receipt.enclaveMeasurement}, expected ${expectedMeasurement})`)
  }
  if (expectedPolicyHash !== undefined && receipt.policyHash !== expectedPolicyHash) {
    errors.push(`policyHash mismatch (got ${receipt.policyHash}, expected ${expectedPolicyHash})`)
  }
  if (expectedWireSha256 !== undefined && receipt.wireSha256 !== expectedWireSha256) {
    errors.push(`wireSha256 mismatch (got ${receipt.wireSha256}, expected ${expectedWireSha256})`)
  }

  if (!publicKeyPem) {
    errors.push("publicKeyPem is required to verify VPC TEE receipt signature")
  } else if (typeof receipt.signature !== "string" || receipt.signature.length === 0) {
    errors.push("Missing signature")
  } else {
    try {
      const { key, fingerprint } = normalizePublicKey(publicKeyPem)
      if (receipt.quote?.enclavePublicKeyFingerprint !== fingerprint) {
        errors.push("Enclave public key fingerprint does not match quote binding")
      }
      const sigOk = crypto.verify(
        null,
        teeSigningPayload(receipt),
        key,
        Buffer.from(receipt.signature, "base64"),
      )
      if (!sigOk) {
        errors.push("Ed25519 signature verification failed")
      }
    } catch (err) {
      errors.push(`Signature verification error: ${err.message}`)
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    receiptBytes,
    platform: receipt.platform ?? null,
    encoding: receipt.encoding ?? null,
    mock: !hasHardwareQuote,
  }
}
