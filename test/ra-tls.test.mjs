// Offline RA-TLS attestation and VCR integration tests.

import assert from "node:assert/strict"
import crypto from "node:crypto"
import net from "node:net"
import { describe, it } from "node:test"
import tls from "node:tls"
import {
  DEFAULT_TLS_EXPORTER_LABEL,
  HARDWARE_QUOTE_ENVELOPE_SCHEMA,
  NonceCache,
  RA_TLS_QUOTE_SCHEMA,
  RaTlsSessionError,
  SEV_SNP_REPORT_BYTES,
  SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384,
  SEV_SNP_SIGNED_BYTES,
  TDX_ATT_KEY_TYPES,
  TDX_DCAP_V4_VERSION,
  TDX_SIGNED_BYTES,
  TDX_TEE_TYPE,
  computeHardwareReportData,
  computeReportData,
  computeSpkiSha256,
  createMockHardwareQuote,
  createNonceCache,
  createRaTlsVerifier,
  deriveTlsBinding,
  generateHardwareAttestationKeyPair,
  parseSevSnpV2Report,
  parseTdxDcapV4Quote,
  verifyHardwareQuoteEnvelope,
  verifyRaTlsQuote,
} from "../src/ra-tls/attestation.mjs"
import {
  buildVcrReceipt,
  createCommitmentChain,
  createVpcTeeReceipt,
  generateTeeKeyPair,
  sha256Hex,
  verifyVcrReceipt,
  verifyVpcTeeReceipt,
} from "../src/vcr/index.mjs"

const SHA256_A = "a".repeat(64)
const SHA256_B = "b".repeat(64)
const SHA256_C = "c".repeat(64)
const SHA256_D = "d".repeat(64)
const SHA256_E = "e".repeat(64)
const SHA256_F = "f".repeat(64)

const TRUSTED_CPU_TDX = `tdx-mrtd-${SHA256_A}`
const TRUSTED_CPU_SNP = `sev-snp-${SHA256_B}`
const TRUSTED_GPU_H100 = `nvidia-h100-cc-${SHA256_C}`
const TRUSTED_GPU_B200 = `nvidia-b200-cc-${SHA256_D}`
const APPROVED_RUNTIME = `oci-digest-vllm-cc-${SHA256_E}`
const PINNED_WEIGHT_ROOT = `merkle-llama3-70b-${SHA256_F}`
const ZERO_LOG_HASH = `zero-log-policy-enabled-false-${"1".repeat(64)}`
const LOGGING_ENABLED_HASH = `logging-enabled-true-${"2".repeat(64)}`

function makeValidFixture(overrides = {}) {
  const hwKeys = overrides.hwKeys ?? generateHardwareAttestationKeyPair()
  const tlsExporterKey = overrides.tlsExporterKey ?? crypto.randomBytes(32)
  const nonce = overrides.nonce ?? crypto.randomBytes(16).toString("hex")
  const issuedAtMs = overrides.issuedAtMs ?? 1_800_000_000_000
  const expiresAtMs = overrides.expiresAtMs ?? issuedAtMs + 60_000
  const nowMs = overrides.nowMs ?? issuedAtMs + 10_000

  const quote = createMockHardwareQuote({
    cpuMeasurement: overrides.cpuMeasurement ?? TRUSTED_CPU_TDX,
    gpuMeasurement: overrides.gpuMeasurement ?? TRUSTED_GPU_H100,
    runtimeDigest: overrides.runtimeDigest ?? APPROVED_RUNTIME,
    weightMerkleRoot: overrides.weightMerkleRoot ?? PINNED_WEIGHT_ROOT,
    zeroLoggingConfigHash: overrides.zeroLoggingConfigHash ?? ZERO_LOG_HASH,
    tlsExporterKey,
    nonce,
    issuedAtMs,
    expiresAtMs,
    hardwareSigningKey: overrides.hardwareSigningKey ?? hwKeys.privateKey,
    cpuPlatform: overrides.cpuPlatform ?? "intel-tdx",
    gpuPlatform: overrides.gpuPlatform ?? "nvidia-h100-cc",
  })

  const policy = {
    hardwarePublicKey: hwKeys.publicKeyPem,
    tlsExporterKey,
    expectedNonce: nonce,
    allowedCpuMeasurements: [TRUSTED_CPU_TDX, TRUSTED_CPU_SNP],
    allowedGpuMeasurements: [TRUSTED_GPU_H100, TRUSTED_GPU_B200],
    allowedRuntimeDigests: [APPROVED_RUNTIME],
    pinnedWeightMerkleRoot: PINNED_WEIGHT_ROOT,
    expectedZeroLoggingConfigHash: ZERO_LOG_HASH,
    nowMs,
    nonceCache: overrides.nonceCache ?? new NonceCache(),
    allowMockAttestation: overrides.allowMockAttestation ?? true,
  }

  return { hwKeys, tlsExporterKey, nonce, issuedAtMs, expiresAtMs, nowMs, quote, policy }
}

// Minimal pure-Node DER ASN.1 self-signed Ed25519 X.509 v3 certificate generator
// so real loopback TLS 1.3 exportKeyingMaterial tests run offline with zero openssl CLI.
function derLen(length) {
  if (length < 0x80) return Buffer.from([length])
  const bytes = []
  let n = length
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content])
}
function derSeq(...items) {
  return derTag(0x30, Buffer.concat(items))
}
function derSet(...items) {
  return derTag(0x31, Buffer.concat(items))
}
function derBitString(bytes) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), bytes]))
}
function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, "0")
  const str =
    pad(date.getUTCFullYear() % 100) +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    "Z"
  return derTag(0x17, Buffer.from(str, "ascii"))
}
function generateSelfSignedEd25519CertPem() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519")
  const spkiDer = publicKey.export({ type: "spki", format: "der" })
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()

  // OID 1.3.101.112 (id-Ed25519)
  const ed25519Alg = derSeq(Buffer.from([0x06, 0x03, 0x2b, 0x65, 0x70]))
  // CN=localhost (OID 2.5.4.3)
  const cnAttr = derSeq(Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from("localhost", "utf8")))
  const name = derSeq(derSet(cnAttr))
  const version = derTag(0xa0, derTag(0x02, Buffer.from([0x02]))) // v3
  const serial = derTag(0x02, Buffer.from([0x01, 0x02, 0x03, 0x04]))
  const now = new Date(Date.now() - 60_000)
  const later = new Date(Date.now() + 24 * 60 * 60 * 1000)
  const validity = derSeq(derUtcTime(now), derUtcTime(later))

  const tbs = derSeq(version, serial, ed25519Alg, name, validity, name, spkiDer)
  const sig = crypto.sign(null, tbs, privateKey)
  const certDer = derSeq(tbs, ed25519Alg, derBitString(sig))
  const certB64 = certDer.toString("base64").match(/.{1,64}/g).join("\n")
  const certPem = `-----BEGIN CERTIFICATE-----\n${certB64}\n-----END CERTIFICATE-----\n`
  return { keyPem, certPem }
}

describe("W4_RA_TLS_KV: Tier H2-A RA-TLS Attestation Verifier", () => {
  it("verifies a valid TDX + H100 CC RA-TLS quote and returns frozen verifiedClaims", () => {
    const { quote, policy, nonce, issuedAtMs, expiresAtMs, nowMs } = makeValidFixture()

    assert.equal(quote.schema, RA_TLS_QUOTE_SCHEMA)
    assert.equal(quote.signatureAlgorithm, "Ed25519")
    assert.equal("tlsExporterKey" in quote, false, "raw tlsExporterKey must never be serialized in quote")

    const result = verifyRaTlsQuote(quote, policy)
    assert.equal(result.ok, true)
    assert.equal(result.reason, "ok")
    assert.ok(result.verifiedClaims)
    assert.equal(result.verifiedClaims.cpuMeasurement, TRUSTED_CPU_TDX)
    assert.equal(result.verifiedClaims.gpuMeasurement, TRUSTED_GPU_H100)
    assert.equal(result.verifiedClaims.runtimeDigest, APPROVED_RUNTIME)
    assert.equal(result.verifiedClaims.weightMerkleRoot, PINNED_WEIGHT_ROOT)
    assert.equal(result.verifiedClaims.zeroLoggingConfigHash, ZERO_LOG_HASH)
    assert.equal(result.verifiedClaims.nonce, nonce)
    assert.equal(result.verifiedClaims.issuedAtMs, issuedAtMs)
    assert.equal(result.verifiedClaims.expiresAtMs, expiresAtMs)
    assert.equal(result.verifiedClaims.verifiedAtMs, nowMs)
    assert.equal(Object.isFrozen(result.verifiedClaims), true)
  })

  it("supports SEV-SNP + B200 CC measurements, root key rotation, and hex/Buffer tlsExporterKey interoperability", () => {
    const rawKey = crypto.randomBytes(32)
    const oldRoot = generateHardwareAttestationKeyPair()
    const { hwKeys, quote, policy } = makeValidFixture({
      cpuMeasurement: TRUSTED_CPU_SNP,
      gpuMeasurement: TRUSTED_GPU_B200,
      cpuPlatform: "amd-sev-snp",
      gpuPlatform: "nvidia-b200-cc",
      tlsExporterKey: rawKey,
    })

    // Pass tlsExporterKey as hex string and trustedHardwarePublicKeys array with rotation keys
    const rotatedPolicy = { ...policy, tlsExporterKey: rawKey.toString("hex"), trustedHardwarePublicKeys: [oldRoot.publicKey, hwKeys.publicKey] }
    delete rotatedPolicy.hardwarePublicKey
    const result = verifyRaTlsQuote(quote, rotatedPolicy)
    assert.equal(result.ok, true)
    assert.equal(result.verifiedClaims.cpuPlatform, "amd-sev-snp")
    assert.equal(result.verifiedClaims.gpuPlatform, "nvidia-b200-cc")
  })

  it("fails closed on tampered Ed25519 signature or untrusted hardware signing key", () => {
    const { quote, policy } = makeValidFixture()

    // Flip one byte in signature
    const sigBuf = Buffer.from(quote.signature, "base64")
    sigBuf[0] ^= 0xff
    const tamperedSigQuote = { ...quote, signature: sigBuf.toString("base64") }
    const res1 = verifyRaTlsQuote(tamperedSigQuote, policy)
    assert.equal(res1.ok, false)
    assert.match(res1.reason, /invalid_hardware_signature/)
    assert.equal(res1.verifiedClaims, null)

    // Tamper with a signed field without re-signing
    const tamperedFieldQuote = { ...quote, weightMerkleRoot: "tampered-root" }
    const res2 = verifyRaTlsQuote(tamperedFieldQuote, policy)
    assert.equal(res2.ok, false)
    assert.match(res2.reason, /invalid_hardware_signature/)

    // Signed by rogue keypair not in policy
    const rogueKeys = generateHardwareAttestationKeyPair()
    const rogueFixture = makeValidFixture({ hardwareSigningKey: rogueKeys.privateKey })
    const res3 = verifyRaTlsQuote(rogueFixture.quote, {
      ...rogueFixture.policy,
      hardwarePublicKey: policy.hardwarePublicKey,
    })
    assert.equal(res3.ok, false)
    assert.match(res3.reason, /invalid_hardware_signature/)

    // Nonce must NOT have been consumed by invalid-signature attempts
    assert.equal(policy.nonceCache.size, 0)
    const resValid = verifyRaTlsQuote(quote, policy)
    assert.equal(resValid.ok, true)
  })

  it("fails closed on expired quote, future-dated quote, or inverted window", () => {
    const { quote, policy, expiresAtMs, issuedAtMs } = makeValidFixture()

    const expired = verifyRaTlsQuote(quote, { ...policy, nowMs: expiresAtMs + 1 })
    assert.equal(expired.ok, false)
    assert.match(expired.reason, /quote_expired/)

    const future = verifyRaTlsQuote(quote, { ...policy, nowMs: issuedAtMs - 1 })
    assert.equal(future.ok, false)
    assert.match(future.reason, /quote_not_yet_valid/)

    // Inverted window (expiresAtMs <= issuedAtMs)
    const badWindow = makeValidFixture({ issuedAtMs: 2_000, expiresAtMs: 2_000, nowMs: 2_000 })
    const inverted = verifyRaTlsQuote(badWindow.quote, badWindow.policy)
    assert.equal(inverted.ok, false)
    assert.match(inverted.reason, /invalid_quote_window/)
  })

  it("fails closed on nonce replay (explicit NonceCache, default policy WeakMap cache, and stateful verifier) and nonce mismatch", () => {
    const sharedCache = createNonceCache()
    const { quote, policy } = makeValidFixture({ nonceCache: sharedCache })

    // Mismatched expectedNonce rejected before consuming nonce
    const mismatch = verifyRaTlsQuote(quote, { ...policy, expectedNonce: "different-challenge-nonce" })
    assert.equal(mismatch.ok, false)
    assert.match(mismatch.reason, /nonce_mismatch/)
    assert.equal(sharedCache.size, 0)

    // First valid verification succeeds and consumes nonce
    const first = verifyRaTlsQuote(quote, policy)
    assert.equal(first.ok, true)
    assert.equal(sharedCache.size, 1)

    // Replay of exact same quote fails closed
    const replay = verifyRaTlsQuote(quote, policy)
    assert.equal(replay.ok, false)
    assert.match(replay.reason, /nonce_replay/)
    assert.equal(replay.verifiedClaims, null)

    // Also verify default WeakMap replay protection when nonceCache is omitted
    const f2 = makeValidFixture()
    const policyWithoutExplicitCache = { ...f2.policy }
    delete policyWithoutExplicitCache.nonceCache
    assert.equal(verifyRaTlsQuote(f2.quote, policyWithoutExplicitCache).ok, true)
    const replay2 = verifyRaTlsQuote(f2.quote, policyWithoutExplicitCache)
    assert.equal(replay2.ok, false)
    assert.match(replay2.reason, /nonce_replay/)

    // Stateful createRaTlsVerifier also blocks replay across calls
    const f3 = makeValidFixture()
    const basePolicy = { ...f3.policy }
    delete basePolicy.nonceCache
    const verifier = createRaTlsVerifier(basePolicy)
    assert.equal(verifier.verify(f3.quote).ok, true)
    const replay3 = verifier.verify(f3.quote)
    assert.equal(replay3.ok, false)
    assert.match(replay3.reason, /nonce_replay/)
  })

  it("fails closed when NonceCache capacity is exhausted after pruning", () => {
    const cache = new NonceCache({ maxEntries: 2, defaultTtlMs: 60_000 })
    assert.equal(cache.consume("n1", { nowMs: 1_000 }).ok, true)
    assert.equal(cache.consume("n2", { nowMs: 1_000 }).ok, true)
    const full = cache.consume("n3", { nowMs: 1_000 })
    assert.equal(full.ok, false)
    assert.match(full.reason, /nonce_cache_full/)

    // After TTL passes, pruning frees space cleanly
    const afterExpiry = cache.consume("n3", { nowMs: 70_000 })
    assert.equal(afterExpiry.ok, true)
  })

  it("fails closed on wrong tlsExporterKey (strict TLS 1.3 session binding)", () => {
    const { quote, policy } = makeValidFixture()
    const wrongSessionKey = crypto.randomBytes(32)
    const res = verifyRaTlsQuote(quote, { ...policy, tlsExporterKey: wrongSessionKey })
    assert.equal(res.ok, false)
    assert.match(res.reason, /report_data_mismatch/)
    assert.equal(res.verifiedClaims, null)
  })

  it("fails closed on untrusted CPU, untrusted GPU, unapproved runtime, unpinned weightMerkleRoot, or logging-enabled config", () => {
    // Untrusted CPU
    const badCpu = makeValidFixture({ cpuMeasurement: "untrusted-cpu-measurement" })
    const rCpu = verifyRaTlsQuote(badCpu.quote, badCpu.policy)
    assert.equal(rCpu.ok, false)
    assert.match(rCpu.reason, /untrusted_cpu_measurement/)

    // Untrusted GPU
    const badGpu = makeValidFixture({ gpuMeasurement: "untrusted-gpu-measurement" })
    const rGpu = verifyRaTlsQuote(badGpu.quote, badGpu.policy)
    assert.equal(rGpu.ok, false)
    assert.match(rGpu.reason, /untrusted_gpu_measurement/)

    // Unapproved runtime digest
    const badRuntime = makeValidFixture({ runtimeDigest: "oci-digest-unapproved-debug-shell" })
    const rRuntime = verifyRaTlsQuote(badRuntime.quote, badRuntime.policy)
    assert.equal(rRuntime.ok, false)
    assert.match(rRuntime.reason, /unapproved_runtime_digest/)

    // Unpinned weightMerkleRoot
    const badWeights = makeValidFixture({ weightMerkleRoot: "merkle-backdoored-model-weights" })
    const rWeights = verifyRaTlsQuote(badWeights.quote, badWeights.policy)
    assert.equal(rWeights.ok, false)
    assert.match(rWeights.reason, /unpinned_weight_merkle_root/)

    // Logging-enabled config hash
    const badLogging = makeValidFixture({ zeroLoggingConfigHash: LOGGING_ENABLED_HASH })
    const rLog = verifyRaTlsQuote(badLogging.quote, badLogging.policy)
    assert.equal(rLog.ok, false)
    assert.match(rLog.reason, /non_zero_logging_config/)
  })

  it("fails closed when mandatory policy fields are omitted and prevents reportData boundary collisions", () => {
    const { quote, policy } = makeValidFixture()

    for (const omitted of [
      "hardwarePublicKey",
      "tlsExporterKey",
      "expectedNonce",
      "allowedCpuMeasurements",
      "allowedGpuMeasurements",
      "allowedRuntimeDigests",
      "pinnedWeightMerkleRoot",
      "expectedZeroLoggingConfigHash",
    ]) {
      const partial = { ...policy }
      delete partial[omitted]
      const res = verifyRaTlsQuote(quote, partial)
      assert.equal(res.ok, false, `omitting ${omitted} must fail closed`)
    }

    // Length-prefixed reportData prevents boundary-concatenation collisions (a || bc !== ab || c)
    const d1 = computeReportData({
      tlsExporterKey: "ab",
      nonce: "c",
      weightMerkleRoot: "r",
      runtimeDigest: "d",
      zeroLoggingConfigHash: "z",
    })
    const d2 = computeReportData({
      tlsExporterKey: "a",
      nonce: "bc",
      weightMerkleRoot: "r",
      runtimeDigest: "d",
      zeroLoggingConfigHash: "z",
    })
    assert.notEqual(d1, d2)
  })

  it("deriveTlsBinding fails closed when TLS session is absent, plain TCP, destroyed, or downgraded below TLS 1.3", () => {
    assert.throws(() => deriveTlsBinding(null), RaTlsSessionError)
    assert.throws(() => deriveTlsBinding(undefined), RaTlsSessionError)
    assert.throws(() => deriveTlsBinding(new net.Socket()), RaTlsSessionError)
    assert.throws(
      () => deriveTlsBinding({ encrypted: false, exportKeyingMaterial: () => crypto.randomBytes(32) }),
      RaTlsSessionError,
    )
    assert.throws(
      () => deriveTlsBinding({ destroyed: true, encrypted: true, exportKeyingMaterial: () => crypto.randomBytes(32) }),
      RaTlsSessionError,
    )
    assert.throws(
      () =>
        deriveTlsBinding({
          encrypted: true,
          getProtocol: () => "TLSv1.2",
          exportKeyingMaterial: () => crypto.randomBytes(32),
        }),
      (err) => err instanceof RaTlsSessionError && err.code === "ERR_RA_TLS_PROTOCOL_VERSION",
    )
    assert.throws(
      () =>
        deriveTlsBinding({
          encrypted: true,
          getProtocol: () => "TLSv1.3",
          exportKeyingMaterial: () => Buffer.alloc(32, 0),
        }),
      RaTlsSessionError,
    )
  })

  it("deriveTlsBinding binds matching exporter keys across a real loopback TLS 1.3 connection and verifies RA-TLS end-to-end", async () => {
    const { keyPem, certPem } = generateSelfSignedEd25519CertPem()
    let serverExporterKey = null

    const server = tls.createServer({ key: keyPem, cert: certPem, minVersion: "TLSv1.3" }, (serverSocket) => {
      serverExporterKey = deriveTlsBinding(serverSocket, DEFAULT_TLS_EXPORTER_LABEL)
      serverSocket.write("ready")
    })

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
    const { port } = server.address()

    try {
      const clientSocket = await new Promise((resolve, reject) => {
        const sock = tls.connect(
          { host: "127.0.0.1", port, ca: certPem, servername: "localhost", minVersion: "TLSv1.3" },
          () => resolve(sock),
        )
        sock.once("error", reject)
      })

      await new Promise((resolve) => clientSocket.once("data", resolve))
      const clientExporterKey = deriveTlsBinding(clientSocket, DEFAULT_TLS_EXPORTER_LABEL)

      assert.equal(clientSocket.getProtocol(), "TLSv1.3")
      assert.equal(clientExporterKey.length, 32)
      assert.ok(serverExporterKey)
      assert.equal(Buffer.compare(clientExporterKey, serverExporterKey), 0)

      // Enclave signs quote with its server-derived TLS exporter key; client verifies with client-derived key
      const hwKeys = generateHardwareAttestationKeyPair()
      const nonce = crypto.randomBytes(16).toString("hex")
      const nowMs = Date.now()
      const enclaveQuote = createMockHardwareQuote({
        cpuMeasurement: TRUSTED_CPU_TDX,
        gpuMeasurement: TRUSTED_GPU_H100,
        runtimeDigest: APPROVED_RUNTIME,
        weightMerkleRoot: PINNED_WEIGHT_ROOT,
        zeroLoggingConfigHash: ZERO_LOG_HASH,
        tlsExporterKey: serverExporterKey,
        nonce,
        issuedAtMs: nowMs - 1_000,
        expiresAtMs: nowMs + 60_000,
        hardwareSigningKey: hwKeys.privateKey,
      })

      const verified = verifyRaTlsQuote(enclaveQuote, {
        hardwarePublicKey: hwKeys.publicKeyPem,
        tlsExporterKey: clientExporterKey,
        expectedNonce: nonce,
        allowedCpuMeasurements: [TRUSTED_CPU_TDX],
        allowedGpuMeasurements: [TRUSTED_GPU_H100],
        allowedRuntimeDigests: [APPROVED_RUNTIME],
        pinnedWeightMerkleRoot: PINNED_WEIGHT_ROOT,
        expectedZeroLoggingConfigHash: ZERO_LOG_HASH,
        nowMs,
        allowMockAttestation: true,
      })
      assert.equal(verified.ok, true)
      assert.equal(verified.verifiedClaims.mock, true)

      // Production default (allowMockAttestation omitted/false) MUST reject mock quote!
      const prodRejected = verifyRaTlsQuote(enclaveQuote, {
        hardwarePublicKey: hwKeys.publicKeyPem,
        tlsExporterKey: clientExporterKey,
        expectedNonce: nonce,
        allowedCpuMeasurements: [TRUSTED_CPU_TDX],
        allowedGpuMeasurements: [TRUSTED_GPU_H100],
        allowedRuntimeDigests: [APPROVED_RUNTIME],
        pinnedWeightMerkleRoot: PINNED_WEIGHT_ROOT,
        expectedZeroLoggingConfigHash: ZERO_LOG_HASH,
        nowMs,
      })
      assert.equal(prodRejected.ok, false)
      assert.match(prodRejected.reason, /mock_attestation_rejected_in_production/)

      clientSocket.destroy()
    } finally {
      await new Promise((resolve) => server.close(resolve))
    }
  })

  it("QUARANTINE: rejects mock Ed25519 RA-TLS quotes by default when allowMockAttestation is omitted or false", () => {
    const { quote, policy } = makeValidFixture()
    assert.equal(quote.mock, true)

    // Omitting allowMockAttestation -> FAIL CLOSED
    const policyOmitted = { ...policy }
    delete policyOmitted.allowMockAttestation
    const resOmitted = verifyRaTlsQuote(quote, policyOmitted)
    assert.equal(resOmitted.ok, false)
    assert.match(resOmitted.reason, /mock_attestation_rejected_in_production/)
    assert.equal(resOmitted.verifiedClaims, null)

    // Explicit allowMockAttestation: false -> FAIL CLOSED
    const resFalse = verifyRaTlsQuote(quote, { ...policy, allowMockAttestation: false })
    assert.equal(resFalse.ok, false)
    assert.match(resFalse.reason, /mock_attestation_rejected_in_production/)

    // Stripping `mock: true` from mock JSON schema STILL fails closed by schema quarantine!
    const strippedMock = { ...quote }
    delete strippedMock.mock
    const resStripped = verifyRaTlsQuote(strippedMock, policyOmitted)
    assert.equal(resStripped.ok, false)
    assert.match(resStripped.reason, /mock_attestation_rejected_in_production/)

    // Arbitrary mock: true object fails closed
    const resMockFlag = verifyRaTlsQuote({ schema: HARDWARE_QUOTE_ENVELOPE_SCHEMA, mock: true }, policyOmitted)
    assert.equal(resMockFlag.ok, false)
    assert.match(resMockFlag.reason, /mock_attestation_rejected_in_production/)
  })
})

// Pure-Node X.509 v3 ECDSA CA + Leaf certificate generator & binary TDX DCAP v4 / SEV-SNP v2
// synthetic quote builders for strict cryptographic hardware attestation tests.
function derOid(bytes) {
  return derTag(0x06, Buffer.from(bytes))
}
function derOctetString(bytes) {
  return derTag(0x04, bytes)
}
function generateEcX509CertPem({
  curve = "prime256v1",
  subjectCn,
  issuerCn = subjectCn,
  subjectPublicKey,
  issuerPrivateKey,
  isCa = false,
  serialNumber = [0x01, 0x02, 0x03, 0x04],
  validFrom = new Date(Date.now() - 60_000),
  validTo = new Date(Date.now() + 24 * 60 * 60 * 1000),
}) {
  const spkiDer = subjectPublicKey.export({ type: "spki", format: "der" })
  const hashAlg = curve === "secp384r1" ? "sha384" : "sha256"
  // ecdsa-with-SHA256 (1.2.840.10045.4.3.2) or ecdsa-with-SHA384 (1.2.840.10045.4.3.3)
  const sigAlgOid =
    curve === "secp384r1"
      ? [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
      : [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
  const sigAlg = derSeq(derOid(sigAlgOid))

  const buildName = (cn) =>
    derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from(cn, "utf8")))))

  const version = derTag(0xa0, derTag(0x02, Buffer.from([0x02]))) // v3
  const serial = derTag(0x02, Buffer.from(serialNumber))
  const validity = derSeq(derUtcTime(validFrom), derUtcTime(validTo))

  // Basic Constraints extension (OID 2.5.29.19, critical)
  const bcValue = isCa ? derSeq(derTag(0x01, Buffer.from([0xff]))) : derSeq()
  const bcExt = derSeq(
    derOid([0x55, 0x1d, 0x13]),
    derTag(0x01, Buffer.from([0xff])),
    derOctetString(bcValue),
  )
  const extensions = derTag(0xa3, derSeq(bcExt))

  const tbs = derSeq(version, serial, sigAlg, buildName(issuerCn), validity, buildName(subjectCn), spkiDer, extensions)
  const sig = crypto.sign(hashAlg, tbs, issuerPrivateKey)
  const certDer = derSeq(tbs, sigAlg, derBitString(sig))
  const certB64 = certDer.toString("base64").match(/.{1,64}/g).join("\n")
  return `-----BEGIN CERTIFICATE-----\n${certB64}\n-----END CERTIFICATE-----\n`
}

function generateVendorCertChain(curve = "prime256v1", { leafValidTo } = {}) {
  const rootKeys = crypto.generateKeyPairSync("ec", { namedCurve: curve })
  const intermediateKeys = crypto.generateKeyPairSync("ec", { namedCurve: curve })
  const leafKeys = crypto.generateKeyPairSync("ec", { namedCurve: curve })

  const rootCertPem = generateEcX509CertPem({
    curve,
    subjectCn: "Synthetic Hardware Vendor Root CA",
    subjectPublicKey: rootKeys.publicKey,
    issuerPrivateKey: rootKeys.privateKey,
    isCa: true,
    serialNumber: [0x01],
  })
  const intermediateCertPem = generateEcX509CertPem({
    curve,
    subjectCn: "Synthetic Hardware PCK/ASK CA",
    issuerCn: "Synthetic Hardware Vendor Root CA",
    subjectPublicKey: intermediateKeys.publicKey,
    issuerPrivateKey: rootKeys.privateKey,
    isCa: true,
    serialNumber: [0x02],
  })
  const leafCertPem = generateEcX509CertPem({
    curve,
    subjectCn: "Synthetic Enclave Signing Cert",
    issuerCn: "Synthetic Hardware PCK/ASK CA",
    subjectPublicKey: leafKeys.publicKey,
    issuerPrivateKey: intermediateKeys.privateKey,
    isCa: false,
    serialNumber: [0x03],
    ...(leafValidTo ? { validTo: leafValidTo } : {}),
  })

  return {
    rootKeys,
    intermediateKeys,
    leafKeys,
    rootCertPem,
    intermediateCertPem,
    leafCertPem,
    certChainPem: [leafCertPem, intermediateCertPem, rootCertPem],
    rootSpkiSha256: computeSpkiSha256(rootCertPem),
  }
}

function buildSyntheticTdxDcapV4Quote({
  attKeyType = TDX_ATT_KEY_TYPES.ECDSA_P256,
  mrtd,
  rtmrs = [Buffer.alloc(48, 0x11), Buffer.alloc(48, 0x22), Buffer.alloc(48, 0x33), Buffer.alloc(48, 0x44)],
  reportData,
  signingPrivateKey,
  debugEnabled = false,
  version = TDX_DCAP_V4_VERSION,
  teeType = TDX_TEE_TYPE,
}) {
  const header = Buffer.alloc(48, 0)
  header.writeUInt16LE(version, 0)
  header.writeUInt16LE(attKeyType, 2)
  header.writeUInt32LE(teeType, 4)
  // Intel QE Vendor ID UUID
  Buffer.from("939a7233f79c4ca9940a0db3957f0607", "hex").copy(header, 12)

  const body = Buffer.alloc(584, 0)
  Buffer.alloc(48, 0xaa).copy(body, 16) // mrseam
  if (debugEnabled) body[120] = 0x01 // tdattributes DEBUG bit
  const mrtdBuf = Buffer.isBuffer(mrtd) ? mrtd : Buffer.from(mrtd, "hex")
  mrtdBuf.copy(body, 136)
  for (let i = 0; i < 4; i++) {
    const rBuf = Buffer.isBuffer(rtmrs[i]) ? rtmrs[i] : Buffer.from(rtmrs[i], "hex")
    rBuf.copy(body, 328 + i * 48)
  }
  reportData.copy(body, 520)

  const signedRegion = Buffer.concat([header, body])
  assert.equal(signedRegion.length, TDX_SIGNED_BYTES)

  const hashAlg = attKeyType === TDX_ATT_KEY_TYPES.ECDSA_P384 ? "sha384" : "sha256"
  const rawSig = crypto.sign(hashAlg, signedRegion, {
    key: signingPrivateKey,
    dsaEncoding: "ieee-p1363",
  })

  const sigLenBuf = Buffer.alloc(4)
  sigLenBuf.writeUInt32LE(rawSig.length, 0)
  return Buffer.concat([signedRegion, sigLenBuf, rawSig])
}

function buildSyntheticSevSnpV2Report({
  version = 2,
  vmpl = 0,
  measurement,
  reportData,
  signingPrivateKey,
  debugEnabled = false,
}) {
  const buf = Buffer.alloc(SEV_SNP_REPORT_BYTES, 0)
  buf.writeUInt32LE(version, 0x000)
  buf.writeUInt32LE(1, 0x004) // guest_svn
  const policyBits = (1n << 17n) | (debugEnabled ? 1n << 19n : 0n)
  buf.writeBigUInt64LE(policyBits, 0x008)
  buf.writeUInt32LE(vmpl, 0x030)
  buf.writeUInt32LE(SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384, 0x034)
  reportData.copy(buf, 0x050)
  const measBuf = Buffer.isBuffer(measurement) ? measurement : Buffer.from(measurement, "hex")
  measBuf.copy(buf, 0x090)
  Buffer.alloc(64, 0x77).copy(buf, 0x1a0) // chip_id

  const signedRegion = buf.subarray(0, SEV_SNP_SIGNED_BYTES)
  const p1363Sig = crypto.sign("sha384", signedRegion, {
    key: signingPrivateKey,
    dsaEncoding: "ieee-p1363",
  })
  assert.equal(p1363Sig.length, 96)

  // Convert big-endian 48B r, s into AMD SEV-SNP ABI little-endian 72B fields.
  const rBE = p1363Sig.subarray(0, 48)
  const sBE = p1363Sig.subarray(48, 96)
  for (let i = 0; i < 48; i++) {
    buf[0x2a0 + i] = rBE[47 - i]
    buf[0x2e8 + i] = sBE[47 - i]
  }
  return buf
}

describe("W4_RA_TLS_KV: Real Binary Hardware Quote Verifiers (Intel TDX DCAP v4 & AMD SEV-SNP v2)", () => {
  it("parses and verifies binary Intel TDX DCAP v4 quote with X.509 vendor CA pinning and rejects tampered MRTD, report_data, missing root pin, or replay", () => {
    const chain = generateVendorCertChain("prime256v1")
    const mrtd = Buffer.alloc(48, 0x42).toString("hex")
    const rtmr0 = Buffer.alloc(48, 0x11).toString("hex")
    const tlsExporterKey = crypto.randomBytes(32)
    const enclavePqPubKeyHash = crypto.createHash("sha3-256").update("enclave-xwing-pk").digest("hex")
    const nonce = crypto.randomBytes(16).toString("hex")
    const reportData = computeHardwareReportData({ tlsExporterKey, enclavePqPubKeyHash, nonce })
    assert.equal(reportData.length, 64)

    const quoteBytes = buildSyntheticTdxDcapV4Quote({
      attKeyType: TDX_ATT_KEY_TYPES.ECDSA_P256,
      mrtd,
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
    })

    // 1. Parser checks exact binary header, MRTD, RTMRs, and report_data.
    const parsed = parseTdxDcapV4Quote(quoteBytes)
    assert.equal(parsed.ok, true)
    assert.equal(parsed.version, 0x0004)
    assert.equal(parsed.attKeyType, 2)
    assert.equal(parsed.teeType, 0x00000081)
    assert.equal(parsed.mrtd, mrtd)
    assert.equal(parsed.rtmrs[0], rtmr0)
    assert.equal(parsed.reportDataHex, reportData.toString("hex"))
    assert.equal(parsed.debugEnabled, false)

    // Parser rejects bad version, SGX tee_type, and truncated bytes.
    const badVer = Buffer.from(quoteBytes)
    badVer.writeUInt16LE(0x0003, 0)
    assert.equal(parseTdxDcapV4Quote(badVer).ok, false)

    const sgxTee = Buffer.from(quoteBytes)
    sgxTee.writeUInt32LE(0x00000000, 4)
    assert.equal(parseTdxDcapV4Quote(sgxTee).ok, false)

    assert.equal(parseTdxDcapV4Quote(quoteBytes.subarray(0, 600)).ok, false)

    // 2. End-to-end verification via verifyRaTlsQuote WITH allowMockAttestation OMITTED (production mode!)
    const envelope = {
      schema: HARDWARE_QUOTE_ENVELOPE_SCHEMA,
      format: "intel-tdx-dcap-v4",
      quoteBytes: quoteBytes.toString("base64"),
      certChainPem: chain.certChainPem,
      enclavePqPubKeyHash,
      nonce,
    }
    const basePolicy = {
      trustedVendorRootSpkis: [chain.rootSpkiSha256],
      allowedMrtds: [mrtd],
      expectedRtmrs: [rtmr0],
      tlsExporterKey,
      expectedEnclavePqPubKeyHash: enclavePqPubKeyHash,
      expectedNonce: nonce,
      nonceCache: new NonceCache(),
    }
    const okRes = verifyRaTlsQuote(envelope, basePolicy)
    assert.equal(okRes.ok, true, okRes.reason)
    assert.equal(okRes.verifiedClaims.mock, false)
    assert.equal(okRes.verifiedClaims.mrtd, mrtd)
    assert.equal(okRes.verifiedClaims.rootSpkiSha256, chain.rootSpkiSha256)

    // Replay of same hardware quote nonce MUST fail closed!
    const replayRes = verifyRaTlsQuote(envelope, basePolicy)
    assert.equal(replayRes.ok, false)
    assert.match(replayRes.reason, /nonce_replay/)

    // 3. Strict negative checks (fresh NonceCache per case):
    // Missing trustedVendorRootSpkis pin -> fail closed
    const noRootPin = { ...basePolicy, nonceCache: new NonceCache() }
    delete noRootPin.trustedVendorRootSpkis
    const resNoRoot = verifyHardwareQuoteEnvelope(envelope, noRootPin)
    assert.equal(resNoRoot.ok, false)
    assert.match(resNoRoot.reason, /missing_vendor_root_pin/)

    // Missing measurement pin -> fail closed
    const noMeasPin = { ...basePolicy, nonceCache: new NonceCache() }
    delete noMeasPin.allowedMrtds
    const resNoMeas = verifyHardwareQuoteEnvelope(envelope, noMeasPin)
    assert.equal(resNoMeas.ok, false)
    assert.match(resNoMeas.reason, /missing_measurement_pin/)

    // Untrusted rogue root CA SPKI -> fail closed
    const rogueChain = generateVendorCertChain("prime256v1")
    const resRogueRoot = verifyHardwareQuoteEnvelope(envelope, {
      ...basePolicy,
      trustedVendorRootSpkis: [rogueChain.rootSpkiSha256],
      nonceCache: new NonceCache(),
    })
    assert.equal(resRogueRoot.ok, false)
    assert.match(resRogueRoot.reason, /untrusted_vendor_root_spki/)

    // Tampered MRTD in signed quote -> untrusted_hardware_measurement
    const wrongMrtd = Buffer.alloc(48, 0x99).toString("hex")
    const wrongMrtdBytes = buildSyntheticTdxDcapV4Quote({
      mrtd: wrongMrtd,
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
    })
    const resBadMrtd = verifyHardwareQuoteEnvelope(
      { ...envelope, quoteBytes: wrongMrtdBytes.toString("base64") },
      { ...basePolicy, nonceCache: new NonceCache() },
    )
    assert.equal(resBadMrtd.ok, false)
    assert.match(resBadMrtd.reason, /untrusted_hardware_measurement/)

    // Tampered 1 bit in binary MRTD without re-signing -> invalid_hardware_quote_signature
    const bitFlipQuote = Buffer.from(quoteBytes)
    bitFlipQuote[184] ^= 0x01
    const resBitFlip = verifyHardwareQuoteEnvelope(
      { ...envelope, quoteBytes: bitFlipQuote.toString("base64") },
      { ...basePolicy, nonceCache: new NonceCache() },
    )
    assert.equal(resBitFlip.ok, false)
    assert.match(resBitFlip.reason, /invalid_hardware_quote_signature/)

    // Wrong tlsExporterKey -> report_data_mismatch
    const resWrongExporter = verifyHardwareQuoteEnvelope(envelope, {
      ...basePolicy,
      tlsExporterKey: crypto.randomBytes(32),
      nonceCache: new NonceCache(),
    })
    assert.equal(resWrongExporter.ok, false)
    assert.match(resWrongExporter.reason, /report_data_mismatch/)

    // Wrong enclavePqPubKeyHash -> enclave_pq_pubkey_hash_mismatch / report_data_mismatch
    const resWrongPq = verifyHardwareQuoteEnvelope(
      { ...envelope, enclavePqPubKeyHash: "0".repeat(64) },
      { ...basePolicy, expectedEnclavePqPubKeyHash: undefined, nonceCache: new NonceCache() },
    )
    assert.equal(resWrongPq.ok, false)
    assert.match(resWrongPq.reason, /report_data_mismatch/)

    // Debug enclave bit set -> debug_enclave_rejected
    const debugBytes = buildSyntheticTdxDcapV4Quote({
      mrtd,
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
      debugEnabled: true,
    })
    const resDebug = verifyHardwareQuoteEnvelope(
      { ...envelope, quoteBytes: debugBytes.toString("base64") },
      { ...basePolicy, nonceCache: new NonceCache() },
    )
    assert.equal(resDebug.ok, false)
    assert.match(resDebug.reason, /debug_enclave_rejected/)

    // End-to-end inside VCR receipt AND VPC TEE receipt with allowMockAttestation: false!
    const policyHash = sha256Hex("mosler-h2-hw-policy")
    const cChain = createCommitmentChain({ policyHash })
    cChain.append({ preMaskInput: "x", wireBytes: "y", meta: { turn: 1 } })
    const teeKeys = generateTeeKeyPair()
    const teeReceipt = createVpcTeeReceipt({
      enclaveMeasurement: mrtd,
      wireSha256: sha256Hex("y"),
      encoding: "zstd",
      policyHash,
      signingKeyPair: teeKeys,
      platform: "tdx",
      hardwareQuoteEnvelope: envelope,
    })
    const teeRes = verifyVpcTeeReceipt(teeReceipt, teeKeys.publicKeyPem, {
      expectedMeasurement: mrtd,
      expectedPolicyHash: policyHash,
      allowMockAttestation: false,
      hardwareQuotePolicy: { ...basePolicy, nonceCache: new NonceCache() },
    })
    assert.equal(teeRes.valid, true, teeRes.errors.join("; "))
    assert.equal(teeRes.mock, false)

    const vcr = buildVcrReceipt({
      runId: "run-h2-real-tdx",
      project: "mosler-hw",
      chainEntries: cChain.entries(),
      teeReceipts: [teeReceipt],
      raTlsQuotes: [envelope],
      estimatorSummary: { timingChannelQuantized: true },
    })
    const vcrRes = verifyVcrReceipt(vcr, {
      teePublicKey: teeKeys.publicKeyPem,
      expectedEnclaveMeasurement: mrtd,
      teeHardwareQuotePolicy: { ...basePolicy, nonceCache: new NonceCache() },
      raTlsPolicy: { ...basePolicy, nonceCache: new NonceCache() },
      allowMockAttestation: false,
      requireTimingQuantization: true,
    })
    assert.equal(vcrRes.valid, true, vcrRes.errors.join("; "))
    assert.equal(vcrRes.checks.raTlsQuotes, true)
    assert.equal(vcrRes.checks.teeReceipts, true)
  })

  it("parses and verifies binary AMD SEV-SNP v2 report with ECDSA P-384 chain and rejects v1, tampered measurement, tampered report_data, or VMPL violation", () => {
    const chain = generateVendorCertChain("secp384r1")
    const measurement = Buffer.alloc(48, 0x5a).toString("hex")
    const tlsExporterKey = crypto.randomBytes(32)
    const enclavePqPubKeyHash = crypto.createHash("sha3-256").update("sev-snp-enclave-pq-pk").digest("hex")
    const nonce = crypto.randomBytes(16).toString("hex")
    const reportData = computeHardwareReportData({ tlsExporterKey, enclavePqPubKeyHash, nonce })

    const reportBytes = buildSyntheticSevSnpV2Report({
      version: 2,
      vmpl: 0,
      measurement,
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
    })

    // 1. Parser checks exact 1184B report, version >= 2, 48B measurement, 64B report_data.
    const parsed = parseSevSnpV2Report(reportBytes)
    assert.equal(parsed.ok, true)
    assert.equal(parsed.version, 2)
    assert.equal(parsed.vmpl, 0)
    assert.equal(parsed.measurement, measurement)
    assert.equal(parsed.reportDataHex, reportData.toString("hex"))

    // Reject v1 report, wrong length, and non-zero signature padding.
    const v1Report = Buffer.from(reportBytes)
    v1Report.writeUInt32LE(1, 0)
    assert.equal(parseSevSnpV2Report(v1Report).ok, false)
    assert.equal(parseSevSnpV2Report(reportBytes.subarray(0, 1000)).ok, false)

    const badPad = Buffer.from(reportBytes)
    badPad[0x2a0 + 60] = 0xff
    assert.equal(parseSevSnpV2Report(badPad).ok, false)

    // 2. Full verifyRaTlsQuote verification (production default: allowMockAttestation omitted!)
    const envelope = {
      schema: HARDWARE_QUOTE_ENVELOPE_SCHEMA,
      format: "amd-sev-snp-v2",
      quoteBytes: reportBytes.toString("base64"),
      certChainPem: chain.certChainPem,
      enclavePqPubKeyHash,
      nonce,
    }
    const policy = {
      trustedVendorRootSpkis: [chain.rootSpkiSha256],
      allowedMeasurements: [measurement],
      maxVmpl: 0,
      tlsExporterKey,
      expectedEnclavePqPubKeyHash: enclavePqPubKeyHash,
      expectedNonce: nonce,
      nonceCache: new NonceCache(),
    }
    const okRes = verifyRaTlsQuote(envelope, policy)
    assert.equal(okRes.ok, true, okRes.reason)
    assert.equal(okRes.verifiedClaims.cpuPlatform, "amd-sev-snp")
    assert.equal(okRes.verifiedClaims.measurement, measurement)
    assert.equal(okRes.verifiedClaims.mock, false)

    // 3. Negative checks: tampered measurement, wrong report_data, missing root pin, VMPL > maxVmpl.
    const badMeasBytes = buildSyntheticSevSnpV2Report({
      measurement: Buffer.alloc(48, 0xee).toString("hex"),
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
    })
    assert.match(
      verifyHardwareQuoteEnvelope(
        { ...envelope, quoteBytes: badMeasBytes.toString("base64") },
        { ...policy, nonceCache: new NonceCache() },
      ).reason,
      /untrusted_hardware_measurement/,
    )

    const badReportDataBytes = buildSyntheticSevSnpV2Report({
      measurement,
      reportData: crypto.randomBytes(64),
      signingPrivateKey: chain.leafKeys.privateKey,
    })
    assert.match(
      verifyHardwareQuoteEnvelope(
        { ...envelope, quoteBytes: badReportDataBytes.toString("base64") },
        { ...policy, nonceCache: new NonceCache() },
      ).reason,
      /report_data_mismatch/,
    )

    const vmpl2Bytes = buildSyntheticSevSnpV2Report({
      vmpl: 2,
      measurement,
      reportData,
      signingPrivateKey: chain.leafKeys.privateKey,
    })
    assert.match(
      verifyHardwareQuoteEnvelope(
        { ...envelope, quoteBytes: vmpl2Bytes.toString("base64") },
        { ...policy, nonceCache: new NonceCache() },
      ).reason,
      /untrusted_sev_snp_vmpl/,
    )

    const missingRoot = { ...policy, nonceCache: new NonceCache() }
    delete missingRoot.trustedVendorRootSpkis
    assert.match(
      verifyHardwareQuoteEnvelope(envelope, missingRoot).reason,
      /missing_vendor_root_pin/,
    )
  })
})
