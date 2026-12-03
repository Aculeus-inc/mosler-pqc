// @ts-nocheck
// Canonical 3-tier Verifiable Compliance Receipt (VCR) schema builder and
// fail-closed verifier. Explicitly partitions every claim into:
//   1. cryptographically_proven (hash-chain integrity, Tier-1 deterministic
//      wire predicate, Observer Proxy TLS ciphertext signatures, CEGIS <= 9-bit
//      cap & PRNG seed independence — NEVER empirical scores or analytical
//      VOLE-IZK circuit cost estimates)
//   2. hardware_attested (VPC TEE egress receipts & cryptographically verified
//      Horizon 2 RA-TLS quotes, rejecting mock attestation by default)
//   3. empirically_estimated (Tier-2 SLM lower-bound score + alpha_uplift +
//      non-cryptographic analytical_circuit_estimates)
// plus the mandatory non_bypass_boundary disclosure and optional Post-Quantum
// Triple-Witness signature envelope (Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256f).
//
// Zero external dependencies (Node 22+/24+ built-ins only). Zero plaintext stored.

import crypto from "node:crypto"
import {
  computeTripleWitnessFingerprint,
  signTripleWitness,
  verifyTripleWitness,
} from "../hybrid-pqc.mjs"
import { NonceCache, verifyRaTlsQuote } from "../ra-tls/attestation.mjs"
import {
  GENESIS_HASH,
  canonicalJson,
  sha256Hex,
  verifyCommitmentChain,
} from "./commitments.mjs"
import { verifyObserverSignature } from "./observer-proxy.mjs"
import { verifyVpcTeeReceipt } from "./tee-egress.mjs"
import { verifyVoleIzkStatement } from "./vole-izk.mjs"

export const VCR_SCHEMA_VERSION = "mosler.vcr.receipt.v1"
export const LEGACY_VCR_SCHEMA_VERSION = "zef.vcr.receipt.v1"
export const SUPPORTED_VCR_SCHEMA_VERSIONS = Object.freeze([
  VCR_SCHEMA_VERSION,
  LEGACY_VCR_SCHEMA_VERSION,
])
export const VCR_PQ_ENVELOPE_SCHEMA = "mosler.vcr.pq-envelope.v1"
export const VCR_PQ_SIGNATURE_DOMAIN = "aculeus.mosler.vcr.triple_witness.v1\n"

export const MANDATORY_NON_BYPASS_DISCLOSURE =
  "Cryptographic commitments, Observer Proxy transcripts, and VPC TEE receipts attest only to traffic routed through the Mosler Gateway. Proving that no parallel socket or unmanaged process bypassed the gateway requires corporate egress firewall enforcement or OS-level network containment."

const FORBIDDEN_PLAINTEXT_KEY_RE =
  /^(?:plaintext|prompt|prompts|raw_?body|raw_?input|raw_?prompt|raw_?text|secret|secrets|vault|password|api_?key|authorization|cookie|cookies|pre_?mask_?input|wire_?bytes)$/i
const COUNT_ONLY_VAULT_KEY_RE = /^vault_?entries$/i

const DISALLOWED_IN_CRYPTO_KEYS = new Set([
  "tier2_slm_lower_bound_score",
  "slmLowerBoundScore",
  "alpha_uplift",
  "alphaUplift",
  "uplifted_lower_bound",
  "vole_izk_statements",
  "voleIzkStatements",
  "analytical_circuit_estimates",
  "analytical_estimates",
])

function findForbiddenKeys(value, prefix = "", found = []) {
  if (!value || typeof value !== "object") return found
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      findForbiddenKeys(value[i], `${prefix}[${i}]`, found)
    }
    return found
  }
  for (const [key, child] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (FORBIDDEN_PLAINTEXT_KEY_RE.test(key)) {
      found.push(path)
    } else if (COUNT_ONLY_VAULT_KEY_RE.test(key) && !(typeof child === "number" && Number.isInteger(child))) {
      found.push(path)
    }
    findForbiddenKeys(child, path, found)
  }
  return found
}

function findDisallowedKeysInCrypto(value, prefix = "", found = []) {
  if (!value || typeof value !== "object") return found
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      findDisallowedKeysInCrypto(value[i], `${prefix}[${i}]`, found)
    }
    return found
  }
  for (const [key, child] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (DISALLOWED_IN_CRYPTO_KEYS.has(key)) found.push(path)
    findDisallowedKeysInCrypto(child, path, found)
  }
  return found
}

function assertNoForbiddenPlaintext(value, label) {
  const bad = findForbiddenKeys(value, label)
  if (bad.length > 0) {
    throw new Error(`Forbidden plaintext/secret field(s) in ${label}: ${bad.join(", ")}`)
  }
}

function normalizeConfinement(networkConfinement) {
  if (networkConfinement === undefined || networkConfinement === null) {
    return {
      mode: "unspecified",
      declaredControls: [],
      enforcedOutsideGateway: true,
    }
  }
  if (typeof networkConfinement === "string") {
    return {
      mode: networkConfinement.trim() || "unspecified",
      declaredControls: [],
      enforcedOutsideGateway: true,
    }
  }
  if (typeof networkConfinement === "object" && !Array.isArray(networkConfinement)) {
    assertNoForbiddenPlaintext(networkConfinement, "networkConfinement")
    const controls = Array.isArray(networkConfinement.controls)
      ? networkConfinement.controls.map(String)
      : Array.isArray(networkConfinement.declaredControls)
        ? networkConfinement.declaredControls.map(String)
        : []
    return {
      mode: typeof networkConfinement.mode === "string" ? networkConfinement.mode : "declared",
      firewallPolicyId:
        typeof networkConfinement.firewallPolicyId === "string"
          ? networkConfinement.firewallPolicyId
          : null,
      osContainment:
        typeof networkConfinement.osContainment === "string"
          ? networkConfinement.osContainment
          : null,
      declaredControls: controls,
      enforcedOutsideGateway: true,
    }
  }
  throw new TypeError("networkConfinement must be a string, object, or undefined")
}

export function computeReceiptDigest(receiptWithoutDigest) {
  const prefix =
    receiptWithoutDigest?.schema === LEGACY_VCR_SCHEMA_VERSION
      ? "zef-vcr:receipt:v1\0"
      : "mosler-vcr:receipt:v1\0"
  return sha256Hex(prefix + canonicalJson(receiptWithoutDigest))
}

function vcrPqSigningPayload(baseReceipt) {
  return Buffer.from(VCR_PQ_SIGNATURE_DOMAIN + canonicalJson(baseReceipt), "utf8")
}

/**
 * Signs a Verifiable Compliance Receipt (VCR) with a Post-Quantum
 * Triple-Witness signature envelope (Ed25519 || ML-DSA-87 || SLH-DSA-SHAKE-256f)
 * over the canonical receipt bytes (including `receiptDigest`).
 */
export function signVcrReceiptPq(
  receipt,
  keyBundle,
  { domain = VCR_PQ_SIGNATURE_DOMAIN, embedPublicKeys = true } = {},
) {
  if (!receipt || typeof receipt !== "object") {
    throw new TypeError("signVcrReceiptPq requires a VCR receipt object")
  }
  if (!keyBundle || typeof keyBundle !== "object") {
    throw new TypeError("signVcrReceiptPq requires a Triple-Witness keyBundle")
  }
  const { pq_witness: _ignored, ...baseReceipt } = receipt
  if (typeof baseReceipt.receiptDigest !== "string" || !/^[0-9a-f]{64}$/.test(baseReceipt.receiptDigest)) {
    throw new TypeError("signVcrReceiptPq requires a receipt with a valid 64-hex receiptDigest")
  }
  const { receiptDigest, ...withoutDigest } = baseReceipt
  if (computeReceiptDigest(withoutDigest) !== receiptDigest) {
    throw new Error("Cannot PQ-sign a VCR receipt whose receiptDigest does not match its contents")
  }
  const payload = vcrPqSigningPayload(baseReceipt)
  const witness = signTripleWitness(payload, keyBundle, { domain })
  const pqWitnessEnvelope = Object.freeze({
    schema: VCR_PQ_ENVELOPE_SCHEMA,
    ...witness,
    ...(embedPublicKeys ? { publicKeys: keyBundle.publicKeys } : {}),
  })
  return Object.freeze({
    ...baseReceipt,
    pq_witness: pqWitnessEnvelope,
  })
}

/**
 * Verifies a Post-Quantum Triple-Witness signed VCR receipt against pinned
 * Triple-Witness public keys (Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256f).
 * Fails closed on missing witness, missing pinned publicKeys, digest mismatch,
 * key fingerprint mismatch, or ANY single-family signature failure.
 */
export function verifyVcrReceiptPq(
  signedReceipt,
  publicKeys,
  { domain = VCR_PQ_SIGNATURE_DOMAIN, expectedKeyFingerprint } = {},
) {
  const emptyFamilies = { ed25519: false, mlDsa87: false, slhDsaShake256f: false }
  const reject = (reason) => ({
    valid: false,
    verified: false,
    reason,
    families: emptyFamilies,
    digest: null,
    keyFingerprint: null,
    errors: [reason],
  })

  if (!signedReceipt || typeof signedReceipt !== "object") {
    return reject("invalid_receipt: signedReceipt must be an object")
  }
  const pqWitness = signedReceipt.pq_witness
  if (!pqWitness || typeof pqWitness !== "object") {
    return reject("missing_pq_witness: receipt does not carry a pq_witness envelope")
  }
  if (pqWitness.schema !== VCR_PQ_ENVELOPE_SCHEMA) {
    return reject(`invalid_pq_envelope_schema: expected ${VCR_PQ_ENVELOPE_SCHEMA}, got ${String(pqWitness.schema)}`)
  }

  const resolvedPubKeys = publicKeys?.publicKeys ?? publicKeys
  if (!resolvedPubKeys || typeof resolvedPubKeys !== "object") {
    return reject("missing_pq_public_keys: trusted Triple-Witness publicKeys must be supplied explicitly")
  }

  let computedFingerprint
  try {
    computedFingerprint = computeTripleWitnessFingerprint(resolvedPubKeys)
  } catch (err) {
    return reject(`invalid_pq_public_keys: ${err.message}`)
  }

  if (expectedKeyFingerprint !== undefined && expectedKeyFingerprint !== null && computedFingerprint !== expectedKeyFingerprint) {
    return reject(
      `pq_key_fingerprint_mismatch: supplied publicKeys (${computedFingerprint}) !== expectedKeyFingerprint (${expectedKeyFingerprint})`,
    )
  }
  if (signedReceipt.pq_key_fingerprint !== undefined && signedReceipt.pq_key_fingerprint !== null && computedFingerprint !== signedReceipt.pq_key_fingerprint) {
    return reject(
      `receipt_pq_key_fingerprint_mismatch: supplied publicKeys (${computedFingerprint}) !== receipt.pq_key_fingerprint (${signedReceipt.pq_key_fingerprint})`,
    )
  }

  const { pq_witness: _ignored, ...baseReceipt } = signedReceipt
  if (typeof baseReceipt.receiptDigest !== "string" || !/^[0-9a-f]{64}$/.test(baseReceipt.receiptDigest)) {
    return reject("invalid_receipt_digest: missing or malformed receiptDigest")
  }
  const { receiptDigest, ...withoutDigest } = baseReceipt
  if (computeReceiptDigest(withoutDigest) !== receiptDigest) {
    return reject("receipt_digest_mismatch: receipt contents were tampered with")
  }

  const payload = vcrPqSigningPayload(baseReceipt)
  const result = verifyTripleWitness(payload, pqWitness, resolvedPubKeys, { domain })
  if (!result.verified) {
    return {
      valid: false,
      verified: false,
      reason: result.reason,
      families: result.families,
      digest: result.digest ?? null,
      keyFingerprint: result.keyFingerprint ?? computedFingerprint,
      errors: [`Triple-Witness PQ verification failed: ${result.reason}`],
    }
  }
  return {
    valid: true,
    verified: true,
    reason: "ok",
    families: result.families,
    digest: result.digest,
    keyFingerprint: result.keyFingerprint,
    errors: [],
  }
}

export function buildVcrReceipt({
  runId,
  project,
  mode,
  chainEntries = [],
  observerCommitments = [],
  voleStatements = [],
  analyticalEstimates = [],
  teeReceipts = [],
  raTlsQuotes = [],
  estimatorSummary = {},
  networkConfinement,
  genesis = GENESIS_HASH,
  policyHash,
  pqKeyBundle = null,
} = {}) {
  if (typeof runId !== "string" || runId.trim().length === 0) {
    throw new TypeError("buildVcrReceipt requires a non-empty runId")
  }
  if (typeof project !== "string" || project.trim().length === 0) {
    throw new TypeError("buildVcrReceipt requires a non-empty project")
  }
  if (!Array.isArray(chainEntries)) throw new TypeError("chainEntries must be an array")
  if (!Array.isArray(observerCommitments)) throw new TypeError("observerCommitments must be an array")
  if (!Array.isArray(voleStatements)) throw new TypeError("voleStatements must be an array")
  if (!Array.isArray(analyticalEstimates)) throw new TypeError("analyticalEstimates must be an array")
  if (!Array.isArray(teeReceipts)) throw new TypeError("teeReceipts must be an array")
  if (!Array.isArray(raTlsQuotes)) throw new TypeError("raTlsQuotes must be an array")

  const clonedChain = structuredClone(chainEntries)
  const clonedObservers = structuredClone(observerCommitments)
  const clonedAnalytical = structuredClone([...analyticalEstimates, ...voleStatements])
  const clonedTee = structuredClone(teeReceipts)
  const clonedRaTls = structuredClone(raTlsQuotes)
  const summary = estimatorSummary && typeof estimatorSummary === "object" ? estimatorSummary : {}

  assertNoForbiddenPlaintext(clonedChain, "chainEntries")
  assertNoForbiddenPlaintext(clonedObservers, "observerCommitments")
  assertNoForbiddenPlaintext(clonedAnalytical, "analyticalEstimates")
  assertNoForbiddenPlaintext(clonedTee, "teeReceipts")
  assertNoForbiddenPlaintext(clonedRaTls, "raTlsQuotes")
  assertNoForbiddenPlaintext(summary, "estimatorSummary")

  const resolvedPolicyHash =
    policyHash ??
    clonedChain[0]?.policyHash ??
    clonedAnalytical[0]?.policyHash ??
    clonedTee[0]?.policyHash ??
    null

  const chainCheck = verifyCommitmentChain(clonedChain, {
    genesis,
    expectedPolicyHash: resolvedPolicyHash ?? undefined,
  })

  const cegisBitCap = Number.isFinite(summary.cegisBitCap ?? summary.bitCap)
    ? Number(summary.cegisBitCap ?? summary.bitCap)
    : 9
  const cegisObservedBits = Number.isFinite(summary.cegisObservedBits ?? summary.observedBits)
    ? Number(summary.cegisObservedBits ?? summary.observedBits)
    : 0
  const prngSeedIndependent = summary.prngSeedIndependent !== false
  const timingChannelQuantized = summary.timingChannelQuantized === true

  const tier1CheckedRequests = Number.isInteger(
    summary.tier1CheckedRequests ?? summary.checkedRequests,
  )
    ? (summary.tier1CheckedRequests ?? summary.checkedRequests)
    : clonedChain.length
  const tier1Violations = Number.isInteger(summary.tier1Violations ?? summary.violations)
    ? (summary.tier1Violations ?? summary.violations)
    : 0

  const slmScoreRaw =
    summary.tier2SlmLowerBoundScore ??
    summary.slmLowerBoundScore ??
    summary.tier2Score ??
    null
  const alphaUpliftRaw = summary.alphaUplift ?? summary.alpha_uplift ?? null
  const tier2SlmLowerBoundScore =
    typeof slmScoreRaw === "number" && Number.isFinite(slmScoreRaw) ? slmScoreRaw : null
  const alphaUplift =
    typeof alphaUpliftRaw === "number" && Number.isFinite(alphaUpliftRaw) ? alphaUpliftRaw : null
  const upliftedLowerBound =
    tier2SlmLowerBoundScore !== null && alphaUplift !== null
      ? Number(Math.min(1, Math.max(0, tier2SlmLowerBoundScore * alphaUplift)).toFixed(6))
      : null
  const masseyBitsDebited = Number.isFinite(summary.masseyBitsDebited ?? summary.totalBits)
    ? Number(summary.masseyBitsDebited ?? summary.totalBits)
    : 0

  const resolvedMode =
    typeof mode === "string" && mode.trim().length > 0
      ? mode.trim()
      : typeof summary.mode === "string" && summary.mode.trim().length > 0
        ? summary.mode.trim()
        : null

  const unsignedReceipt = {
    schema: VCR_SCHEMA_VERSION,
    receiptId: crypto.randomUUID(),
    generatedAt: new Date().toISOString(),
    runId: runId.trim(),
    project: project.trim(),
    ...(resolvedMode ? { mode: resolvedMode } : {}),
    policyHash: resolvedPolicyHash,
    ...(pqKeyBundle?.publicKeys?.fingerprint
      ? { pq_key_fingerprint: pqKeyBundle.publicKeys.fingerprint }
      : {}),

    // Tier 1: Cryptographically Proven claims ONLY
    // (Analytical VOLE-IZK circuit cost estimates are strictly excluded from Tier 1.)
    cryptographically_proven: {
      assurance: "cryptographic",
      hash_chain: {
        genesis,
        head: chainCheck.head,
        length: clonedChain.length,
        entries: clonedChain,
      },
      tier1_wire_predicate: {
        deterministic: true,
        checked_requests: tier1CheckedRequests,
        violations: tier1Violations,
        observer_commitments: clonedObservers,
      },
      cegis_bounds: {
        bit_cap: cegisBitCap,
        observed_bits: cegisObservedBits,
        within_cap: cegisObservedBits <= cegisBitCap,
        prng_seed_independent: prngSeedIndependent,
        timing_channel_quantized: timingChannelQuantized,
      },
    },

    // Tier 2: Hardware-Attested TEE / RA-TLS claims ONLY
    hardware_attested: {
      assurance: "hardware_tee",
      vpc_tee_receipts: clonedTee,
      horizon2_ra_tls_quotes: clonedRaTls,
    },

    // Tier 3: Empirically Estimated bounds & non-cryptographic analytical cost models ONLY
    empirically_estimated: {
      assurance: "empirical_lower_bound",
      is_cryptographic_proof: false,
      tier2_slm_lower_bound_score: tier2SlmLowerBoundScore,
      alpha_uplift: alphaUplift,
      uplifted_lower_bound: upliftedLowerBound,
      massey_bits_debited: masseyBitsDebited,
      model_id: typeof summary.modelId === "string" ? summary.modelId : null,
      sample_count: Number.isInteger(summary.sampleCount) ? summary.sampleCount : 0,
      analytical_circuit_estimates: clonedAnalytical,
      note: "Tier-2 local SLM scores are strictly empirical lower bounds scaled by the conformal Frontier Uplift Factor (alpha_uplift), and analytical_circuit_estimates are non-cryptographic circuit cost models — never cryptographic proofs.",
    },

    // Mandatory scope & non-bypass disclosure
    non_bypass_boundary: {
      mandatory: true,
      gateway_scope_only: true,
      attested_by_receipt: false,
      confinement: normalizeConfinement(networkConfinement),
      disclosure: MANDATORY_NON_BYPASS_DISCLOSURE,
    },
  }

  const receiptDigest = computeReceiptDigest(unsignedReceipt)
  const finalized = Object.freeze({
    ...unsignedReceipt,
    receiptDigest,
  })
  if (pqKeyBundle) {
    return signVcrReceiptPq(finalized, pqKeyBundle)
  }
  return finalized
}

export function verifyVcrReceipt(
  receipt,
  {
    observerPublicKey,
    observerMlDsaPublicKey,
    requireObserverMlDsa = false,
    teePublicKey,
    teeHardwareQuotePolicy,
    raTlsPolicy,
    allowMockAttestation,
    requireTimingQuantization = false,
    strictTiming = false,
    pqPublicKeys,
    expectedPqKeyFingerprint,
    requirePqWitness = false,
    genesis,
    expectedPolicyHash,
    expectedEnclaveMeasurement,
  } = {},
) {
  const errors = []
  const checks = {
    schema: false,
    digest: false,
    tierPartition: false,
    zeroPlaintext: false,
    hashChain: false,
    cegisBounds: false,
    timingChannel: false,
    observerSignatures: false,
    analyticalEstimates: false,
    teeReceipts: false,
    raTlsQuotes: false,
    nonBypassBoundary: false,
  }

  if (!receipt || typeof receipt !== "object") {
    return { valid: false, errors: ["receipt must be an object"], checks }
  }

  // 1. Schema invariants
  const schemaErrors = []
  if (!SUPPORTED_VCR_SCHEMA_VERSIONS.includes(receipt.schema)) {
    schemaErrors.push(`Unexpected VCR schema "${receipt.schema}" (expected "${VCR_SCHEMA_VERSION}")`)
  }
  if (typeof receipt.runId !== "string" || receipt.runId.length === 0) {
    schemaErrors.push("Missing runId")
  }
  if (typeof receipt.project !== "string" || receipt.project.length === 0) {
    schemaErrors.push("Missing project")
  }
  if (
    expectedPolicyHash !== undefined &&
    receipt.policyHash !== expectedPolicyHash
  ) {
    schemaErrors.push(`policyHash mismatch (${receipt.policyHash} !== ${expectedPolicyHash})`)
  }
  if (!receipt.cryptographically_proven || typeof receipt.cryptographically_proven !== "object") {
    schemaErrors.push("Missing cryptographically_proven tier")
  }
  if (!receipt.hardware_attested || typeof receipt.hardware_attested !== "object") {
    schemaErrors.push("Missing hardware_attested tier")
  }
  if (!receipt.empirically_estimated || typeof receipt.empirically_estimated !== "object") {
    schemaErrors.push("Missing empirically_estimated tier")
  }
  if (!receipt.non_bypass_boundary || typeof receipt.non_bypass_boundary !== "object") {
    schemaErrors.push("Missing non_bypass_boundary disclosure")
  }
  checks.schema = schemaErrors.length === 0
  errors.push(...schemaErrors)

  // 2. Receipt integrity digest (ignoring optional outer pq_witness envelope)
  if (typeof receipt.receiptDigest !== "string" || !/^[0-9a-f]{64}$/.test(receipt.receiptDigest)) {
    errors.push("Missing or malformed receiptDigest")
  } else {
    const { receiptDigest, pq_witness: _ignoredPq, ...rest } = receipt
    const recomputed = computeReceiptDigest(rest)
    if (recomputed === receiptDigest) {
      checks.digest = true
    } else {
      errors.push(`receiptDigest mismatch (recomputed ${recomputed} !== stored ${receiptDigest})`)
    }
  }

  // 3. Zero-plaintext key scan
  const forbidden = findForbiddenKeys(receipt)
  if (forbidden.length === 0) {
    checks.zeroPlaintext = true
  } else {
    errors.push(`Forbidden plaintext/secret field(s) found in receipt: ${forbidden.join(", ")}`)
  }

  // 4. 3-tier partition invariants (strictly reject empirical or VOLE-IZK analytical smuggling into Tier 1)
  const partitionErrors = []
  const cryptoTier = receipt.cryptographically_proven
  const hwTier = receipt.hardware_attested
  const empTier = receipt.empirically_estimated
  if (cryptoTier) {
    if (cryptoTier.assurance !== "cryptographic") {
      partitionErrors.push('cryptographically_proven.assurance must be "cryptographic"')
    }
    const smuggled = findDisallowedKeysInCrypto(cryptoTier, "cryptographically_proven")
    if (smuggled.length > 0) {
      partitionErrors.push(
        `Non-cryptographic empirical or analytical fields cannot appear in cryptographically_proven: ${smuggled.join(", ")}`,
      )
    }
  }
  if (hwTier) {
    if (hwTier.assurance !== "hardware_tee") {
      partitionErrors.push('hardware_attested.assurance must be "hardware_tee"')
    }
    if (!Array.isArray(hwTier.vpc_tee_receipts)) {
      partitionErrors.push("hardware_attested.vpc_tee_receipts must be an array")
    }
    if (!Array.isArray(hwTier.horizon2_ra_tls_quotes)) {
      partitionErrors.push("hardware_attested.horizon2_ra_tls_quotes must be an array")
    }
  }
  if (empTier) {
    if (empTier.assurance !== "empirical_lower_bound") {
      partitionErrors.push('empirically_estimated.assurance must be "empirical_lower_bound"')
    }
    if (empTier.is_cryptographic_proof !== false) {
      partitionErrors.push("empirically_estimated.is_cryptographic_proof must be strictly false")
    }
  }
  checks.tierPartition = partitionErrors.length === 0
  errors.push(...partitionErrors)

  // 5. Hash-chain verification
  const chainBlock = cryptoTier?.hash_chain
  if (!chainBlock || !Array.isArray(chainBlock.entries)) {
    errors.push("Missing cryptographically_proven.hash_chain.entries")
  } else {
    const chainGenesis = genesis ?? chainBlock.genesis ?? GENESIS_HASH
    const chainResult = verifyCommitmentChain(chainBlock.entries, {
      genesis: chainGenesis,
      expectedPolicyHash: expectedPolicyHash ?? receipt.policyHash ?? undefined,
    })
    const chainErrors = [...chainResult.errors]
    if (chainBlock.length !== chainBlock.entries.length) {
      chainErrors.push(`hash_chain.length (${chainBlock.length}) !== entries.length (${chainBlock.entries.length})`)
    }
    if (chainBlock.head !== chainResult.head) {
      chainErrors.push(`hash_chain.head (${chainBlock.head}) !== verified head (${chainResult.head})`)
    }
    checks.hashChain = chainErrors.length === 0
    errors.push(...chainErrors)
  }

  // 6. CEGIS bit-cap, PRNG seed independence, and timing-channel quantization verification
  const cegis = cryptoTier?.cegis_bounds
  if (!cegis || typeof cegis !== "object") {
    errors.push("Missing cryptographically_proven.cegis_bounds")
  } else {
    const cegisErrors = []
    if (!Number.isFinite(cegis.bit_cap) || cegis.bit_cap < 0) {
      cegisErrors.push("Invalid cegis_bounds.bit_cap")
    }
    if (!Number.isFinite(cegis.observed_bits) || cegis.observed_bits < 0) {
      cegisErrors.push("Invalid cegis_bounds.observed_bits")
    }
    if (cegis.observed_bits > cegis.bit_cap) {
      cegisErrors.push(`CEGIS observed_bits (${cegis.observed_bits}) exceeds bit_cap (${cegis.bit_cap})`)
    }
    if (cegis.within_cap !== (cegis.observed_bits <= cegis.bit_cap)) {
      cegisErrors.push("cegis_bounds.within_cap disagrees with observed_bits <= bit_cap")
    }
    if (typeof cegis.prng_seed_independent !== "boolean") {
      cegisErrors.push("cegis_bounds.prng_seed_independent must be boolean")
    }
    checks.cegisBounds = cegisErrors.length === 0
    errors.push(...cegisErrors)

    const timingErrors = []
    const timingRequired =
      requireTimingQuantization === true ||
      (strictTiming === true && (receipt.mode === "H1_CEGIS" || cegis.mode === "H1_CEGIS"))
    if (typeof cegis.timing_channel_quantized !== "boolean") {
      timingErrors.push("cegis_bounds.timing_channel_quantized must be boolean")
    } else if (timingRequired && cegis.timing_channel_quantized !== true) {
      timingErrors.push(
        "Timing channel quantization is required (cegis_bounds.timing_channel_quantized must be true)",
      )
    }
    checks.timingChannel = timingErrors.length === 0
    errors.push(...timingErrors)
  }

  // 7. Observer Proxy Ed25519 (+ optional ML-DSA-87) signature verification
  const observerList = cryptoTier?.tier1_wire_predicate?.observer_commitments
  if (!Array.isArray(observerList)) {
    errors.push("Missing cryptographically_proven.tier1_wire_predicate.observer_commitments")
  } else {
    const obsErrors = []
    if (observerList.length > 0 && !observerPublicKey) {
      obsErrors.push("observerPublicKey is required to verify observer_commitments")
    } else {
      for (let i = 0; i < observerList.length; i++) {
        if (
          !verifyObserverSignature(observerList[i], observerPublicKey, {
            mlDsaPublicKeyPem: observerMlDsaPublicKey,
            requireMlDsa: requireObserverMlDsa,
          })
        ) {
          obsErrors.push(`observer_commitments[${i}]: observer signature verification failed`)
        }
      }
    }
    checks.observerSignatures = obsErrors.length === 0
    errors.push(...obsErrors)
  }

  // 8. Analytical circuit cost estimates verification (Tier 3 / analytical_estimates ONLY)
  const analyticalErrors = []
  const empAnalytical = empTier?.analytical_circuit_estimates
  const topAnalytical = receipt.analytical_estimates
  if (empAnalytical !== undefined && !Array.isArray(empAnalytical)) {
    analyticalErrors.push("empirically_estimated.analytical_circuit_estimates must be an array when present")
  }
  if (topAnalytical !== undefined && !Array.isArray(topAnalytical)) {
    analyticalErrors.push("analytical_estimates must be an array when present")
  }
  const allAnalytical = [
    ...(Array.isArray(empAnalytical) ? empAnalytical : []),
    ...(Array.isArray(topAnalytical) ? topAnalytical : []),
  ]
  for (let i = 0; i < allAnalytical.length; i++) {
    const res = verifyVoleIzkStatement(allAnalytical[i])
    if (!res.valid) {
      analyticalErrors.push(`analytical_circuit_estimates[${i}]: ${res.errors.join("; ")}`)
    }
  }
  checks.analyticalEstimates = analyticalErrors.length === 0
  errors.push(...analyticalErrors)

  // 9. VPC TEE receipt verification (mock stamps rejected unless allowMockAttestation === true)
  const teeList = hwTier?.vpc_tee_receipts
  if (!Array.isArray(teeList)) {
    errors.push("Missing hardware_attested.vpc_tee_receipts")
  } else {
    const teeErrors = []
    if (teeList.length > 0 && !teePublicKey) {
      teeErrors.push("teePublicKey is required to verify hardware_attested.vpc_tee_receipts")
    } else {
      for (let i = 0; i < teeList.length; i++) {
        const res = verifyVpcTeeReceipt(teeList[i], teePublicKey, {
          expectedMeasurement: expectedEnclaveMeasurement,
          expectedPolicyHash: expectedPolicyHash ?? undefined,
          allowMockAttestation: allowMockAttestation === true,
          hardwareQuotePolicy: teeHardwareQuotePolicy,
        })
        if (!res.valid) {
          teeErrors.push(`vpc_tee_receipts[${i}]: ${res.errors.join("; ")}`)
        }
      }
    }
    checks.teeReceipts = teeErrors.length === 0
    errors.push(...teeErrors)
  }

  // 10. Horizon 2 RA-TLS hardware quote verification (FAIL CLOSED on every element!)
  const raTlsList = hwTier?.horizon2_ra_tls_quotes
  if (!Array.isArray(raTlsList)) {
    errors.push("Missing hardware_attested.horizon2_ra_tls_quotes")
  } else if (raTlsList.length === 0) {
    checks.raTlsQuotes = true
  } else {
    const raTlsErrors = []
    const perReceiptNonceCache = new NonceCache()
    for (let i = 0; i < raTlsList.length; i++) {
      const quote = raTlsList[i]
      const resolvedPolicy =
        typeof raTlsPolicy === "function"
          ? raTlsPolicy(quote, i)
          : Array.isArray(raTlsPolicy)
            ? raTlsPolicy[i]
            : raTlsPolicy

      if (!resolvedPolicy || typeof resolvedPolicy !== "object") {
        const probe = verifyRaTlsQuote(quote, {
          allowMockAttestation: allowMockAttestation === true,
        })
        raTlsErrors.push(
          `horizon2_ra_tls_quotes[${i}]: raTlsPolicy is required to verify Horizon 2 RA-TLS quote (${probe.reason})`,
        )
        continue
      }

      const effectiveAllowMock =
        allowMockAttestation === false
          ? false
          : allowMockAttestation === true || resolvedPolicy.allowMockAttestation === true

      const effectivePolicy = {
        ...resolvedPolicy,
        allowMockAttestation: effectiveAllowMock,
        nonceCache: resolvedPolicy.nonceCache ?? perReceiptNonceCache,
      }
      const res = verifyRaTlsQuote(quote, effectivePolicy)
      if (!res.ok) {
        raTlsErrors.push(`horizon2_ra_tls_quotes[${i}]: ${res.reason}`)
      }
    }
    checks.raTlsQuotes = raTlsErrors.length === 0
    errors.push(...raTlsErrors)
  }

  // 11. Mandatory non_bypass_boundary disclosure check
  const boundary = receipt.non_bypass_boundary
  if (!boundary || typeof boundary !== "object") {
    errors.push("Missing mandatory non_bypass_boundary disclosure")
  } else {
    const boundaryErrors = []
    if (boundary.mandatory !== true) {
      boundaryErrors.push("non_bypass_boundary.mandatory must be true")
    }
    if (boundary.gateway_scope_only !== true) {
      boundaryErrors.push("non_bypass_boundary.gateway_scope_only must be true")
    }
    if (boundary.attested_by_receipt !== false) {
      boundaryErrors.push("non_bypass_boundary.attested_by_receipt must be false")
    }
    const text = typeof boundary.disclosure === "string" ? boundary.disclosure.toLowerCase() : ""
    if (!text.includes("bypass") || (!text.includes("firewall") && !text.includes("containment"))) {
      boundaryErrors.push(
        "non_bypass_boundary.disclosure must state that proving no parallel socket bypassed the gateway requires egress firewall or OS containment",
      )
    }
    checks.nonBypassBoundary = boundaryErrors.length === 0
    errors.push(...boundaryErrors)
  }

  // 12. Optional Post-Quantum Triple-Witness signature verification
  const pqActive =
    receipt.pq_witness !== undefined ||
    receipt.pq_key_fingerprint !== undefined ||
    requirePqWitness === true ||
    pqPublicKeys !== undefined
  if (pqActive) {
    const pqRes = verifyVcrReceiptPq(receipt, pqPublicKeys, {
      expectedKeyFingerprint: expectedPqKeyFingerprint ?? receipt.pq_key_fingerprint ?? undefined,
    })
    checks.pqWitness = pqRes.valid
    if (!pqRes.valid) {
      errors.push(...pqRes.errors)
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    checks,
  }
}
