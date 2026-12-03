// @ts-nocheck
// Unified exports for TLS-Bound Verifiable Compliance Receipts (VCR).
// Interface I9: zero external dependencies (Node 22+ built-ins only).

export {
  COMMITMENT_SALT_DOMAIN,
  EMPTY_MERKLE_ROOT,
  GENESIS_HASH,
  buildSecretMerkleRoot,
  canonicalJson,
  computeEntryHash,
  createCommitmentChain,
  createHidingCommitment,
  deriveCommitmentSalt,
  openCommitmentEntry,
  openHidingCommitment,
  openSecretMerkleLeaf,
  sha256Hex,
  sha3_256Hex,
  verifyCommitmentChain,
  verifyHidingCommitment,
  verifyMerkleInclusion,
  verifyMerkleNonMembership,
} from "./commitments.mjs"

export {
  OBSERVER_SCHEMA,
  createObserverProxy,
  createTlsRecordObserver,
  verifyObserverSignature,
} from "./observer-proxy.mjs"

export {
  AES_128_CTR_ANDS_PER_BLOCK_MAX,
  AES_128_CTR_ANDS_PER_BLOCK_MIN,
  AES_BLOCK_BYTES,
  ANALYTICAL_CIRCUIT_MODEL_KIND,
  STANDARD_PAYLOAD_SIZES,
  TLS_RECORD_MAX_PLAINTEXT,
  VOLE_IZK_SCHEMA,
  VoleIzkPartialRecordError,
  VoleIzkUnsupportedEncodingError,
  benchmarkStandardPayloadSizes,
  benchmarkVoleIzkCircuit,
  buildVoleIzkStatement,
  verifyVoleIzkStatement,
} from "./vole-izk.mjs"

export {
  MAX_TEE_HARDWARE_RECEIPT_BYTES,
  MAX_TEE_RECEIPT_BYTES,
  MAX_TEE_WIRE_BYTES,
  SUPPORTED_TEE_ENCODINGS,
  SUPPORTED_TEE_PLATFORMS,
  VPC_TEE_SCHEMA,
  createVpcTeeReceipt,
  generateTeeKeyPair,
  verifyVpcTeeReceipt,
} from "./tee-egress.mjs"

export {
  LEGACY_VCR_SCHEMA_VERSION,
  MANDATORY_NON_BYPASS_DISCLOSURE,
  SUPPORTED_VCR_SCHEMA_VERSIONS,
  VCR_PQ_ENVELOPE_SCHEMA,
  VCR_PQ_SIGNATURE_DOMAIN,
  VCR_SCHEMA_VERSION,
  buildVcrReceipt,
  computeReceiptDigest,
  signVcrReceiptPq,
  verifyVcrReceipt,
  verifyVcrReceiptPq,
} from "./receipt.mjs"
