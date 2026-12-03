// @ts-check
// Native Post-Quantum Hybrid Cryptography for Dayton & Mosler:
//   - FIPS 203 ML-KEM-768 + X25519 X-Wing Hybrid KEM (draft-connolly-cfrg-xwing-kem, KEM ID 0x647a)
//   - FIPS 204 ML-DSA-87 (Module-LWE lattice signatures)
//   - FIPS 205 SLH-DSA-SHAKE-256f (Stateless hash-based signatures)
//   - Triple-Witness Hybrid Signatures: Ed25519 || ML-DSA-87 || SLH-DSA-SHAKE-256f
//   - Dual-Cipher AEAD Cascade: AES-256-GCM inside ChaCha20-Poly1305 with independent HKDF-SHA3-256 keys
//   - Dual-Hash Commitment Digest: SHA-256 || SHA3-256
//
// Zero external dependencies (Node 24+ OpenSSL 3.5+ native PQC).
// Safe to import on Node 22: dynamic capability detection fails closed with
// `ERR_PQC_RUNTIME_UNSUPPORTED` only if PQC operations are invoked on older runtimes.

import crypto, {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto"

export const ML_KEM_768_PK_BYTES = 1184
export const ML_KEM_768_CT_BYTES = 1088
export const X25519_PK_BYTES = 32
export const XWING_SEED_BYTES = 32
export const XWING_PK_BYTES = ML_KEM_768_PK_BYTES + X25519_PK_BYTES // 1216
export const XWING_ENC_BYTES = ML_KEM_768_CT_BYTES + X25519_PK_BYTES // 1120
export const XWING_SS_BYTES = 32
export const KEM_ID_XWING_MLKEM768_X25519 = 0x647a

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex")
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex")
const ML_KEM_768_SPKI_PREFIX = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex")
// RFC 9881 64-byte ML-KEM-768 seed-only PKCS#8 OneAsymmetricKey prefix (OID 2.16.840.1.101.3.4.4.2, [0] IMPLICIT OCTET STRING(64))
const ML_KEM_768_SEED_PKCS8_PREFIX = Buffer.from("3054020100300b060960864801650304040204428040", "hex")
// draft-connolly-cfrg-xwing-kem-11 §5.3 exact 6-byte domain separator: "\.//^\" (0x5c2e2f2f5e5c)
const XWING_LABEL = Buffer.from("\\.//^\\", "ascii")

export const TRIPLE_WITNESS_DOMAIN = "aculeus.dayton.triple_witness.v1"
// v2: removes plaintext tag1 from outer header; authenticates version || salt || aad in outer AAD
export const DUAL_AEAD_VERSION = 0x02

/** @type {Readonly<{ supported: boolean, algorithms: readonly string[], nodeVersion: string }> | null} */
let cachedCapabilities = null

/**
 * Dynamic runtime check for Node 24+ OpenSSL 3.5+ native FIPS 203/204/205 support.
 * Safe to invoke on Node 22 without throwing.
 * @returns {Readonly<{ supported: boolean, algorithms: readonly string[], nodeVersion: string }>}
 */
export function getNativePqcCapabilities() {
  if (cachedCapabilities !== null) return cachedCapabilities
  /** @type {string[]} */
  const supportedAlgs = []
  const cryptoAny = /** @type {any} */ (crypto)
  const hasKemApi = typeof cryptoAny.encapsulate === "function" && typeof cryptoAny.decapsulate === "function"
  if (hasKemApi) {
    try {
      const kp = generateKeyPairSync(/** @type {any} */ ("ml-kem-768"))
      const { ciphertext, sharedKey } = cryptoAny.encapsulate(kp.publicKey)
      const dec = cryptoAny.decapsulate(kp.privateKey, ciphertext)
      if (Buffer.isBuffer(sharedKey) && sharedKey.equals(dec)) supportedAlgs.push("ml-kem-768")
    } catch {}
  }
  for (const sigAlg of ["ml-dsa-87", "slh-dsa-shake-256f", "slh-dsa-shake-256s"]) {
    try {
      const kp = generateKeyPairSync(/** @type {any} */ (sigAlg))
      const probe = Buffer.from("pqc-capability-probe", "utf8")
      const sig = sign(null, probe, kp.privateKey)
      if (verify(null, probe, kp.publicKey, sig)) supportedAlgs.push(sigAlg)
    } catch {}
  }
  const caps = Object.freeze({
    supported:
      supportedAlgs.includes("ml-kem-768") &&
      supportedAlgs.includes("ml-dsa-87") &&
      supportedAlgs.includes("slh-dsa-shake-256f"),
    algorithms: Object.freeze(supportedAlgs),
    nodeVersion: process.version,
  })
  cachedCapabilities = caps
  return caps
}

export function supportsNativePqc() {
  return getNativePqcCapabilities().supported
}

/** @param {string} feature */
function assertNativePqc(feature) {
  const caps = getNativePqcCapabilities()
  if (!caps.supported) {
    /** @type {Error & { code?: string }} */
    const err = new Error(
      `Native Post-Quantum Cryptography (${feature}) requires Node 24+ with OpenSSL 3.5+ FIPS 203/204/205 support (detected ${caps.nodeVersion}).`,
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

/**
 * Dual-family cryptographic hash digest: SHA-256 || SHA3-256.
 * Hedged against cryptanalytic collapse of either Merkle-Damgard or Sponge hash families.
 * @param {Buffer | Uint8Array | string} data
 */
export function dualHash(data) {
  const buf = toBuf(data, "data")
  const sha256 = createHash("sha256").update(buf).digest("hex")
  const sha3_256 = createHash("sha3-256").update(buf).digest("hex")
  return {
    sha256,
    sha3_256,
    combined: `${sha256}:${sha3_256}`,
  }
}

// ---------------------------------------------------------------------------
// 1. Raw SPKI Helpers for X25519 + ML-KEM-768
// ---------------------------------------------------------------------------

/** @param {import("node:crypto").KeyObject} publicKey */
export function exportRawX25519Key(publicKey) {
  const der = publicKey.export({ format: "der", type: "spki" })
  if (der.length !== X25519_SPKI_PREFIX.length + X25519_PK_BYTES || !der.subarray(0, X25519_SPKI_PREFIX.length).equals(X25519_SPKI_PREFIX)) {
    throw new TypeError("Expected an X25519 public key")
  }
  return Buffer.from(der.subarray(X25519_SPKI_PREFIX.length))
}

/** @param {Buffer | Uint8Array} rawBytes */
export function importRawX25519Key(rawBytes) {
  const raw = toBuf(rawBytes, "x25519PublicKeyRaw")
  if (raw.length !== X25519_PK_BYTES) {
    throw new RangeError(`X25519 raw public key must be ${X25519_PK_BYTES} bytes, got ${raw.length}`)
  }
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  })
}

/** @param {import("node:crypto").KeyObject} publicKey */
export function exportRawMlKem768Key(publicKey) {
  const der = publicKey.export({ format: "der", type: "spki" })
  if (
    der.length !== ML_KEM_768_SPKI_PREFIX.length + ML_KEM_768_PK_BYTES ||
    !der.subarray(0, ML_KEM_768_SPKI_PREFIX.length).equals(ML_KEM_768_SPKI_PREFIX)
  ) {
    throw new TypeError("Expected an ML-KEM-768 public key")
  }
  return Buffer.from(der.subarray(ML_KEM_768_SPKI_PREFIX.length))
}

/** @param {Buffer | Uint8Array} rawBytes */
export function importRawMlKem768Key(rawBytes) {
  assertNativePqc("ML-KEM-768")
  const raw = toBuf(rawBytes, "mlKem768PublicKeyRaw")
  if (raw.length !== ML_KEM_768_PK_BYTES) {
    throw new RangeError(`ML-KEM-768 raw public key must be ${ML_KEM_768_PK_BYTES} bytes, got ${raw.length}`)
  }
  return createPublicKey({
    key: Buffer.concat([ML_KEM_768_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  })
}

// ---------------------------------------------------------------------------
// 2. X-Wing Hybrid Post-Quantum KEM (draft-connolly-cfrg-xwing-kem-11, 0x647a)
// ---------------------------------------------------------------------------

/**
 * Expands a 32-byte X-Wing decapsulation key seed per `draft-connolly-cfrg-xwing-kem-11` §5.2:
 *   `expanded = SHAKE256(seed32, 96)`
 *   - `expanded[0..64]`  -> RFC 9881 64-byte ML-KEM-768 seed-only PKCS#8 private key
 *   - `expanded[64..96]` -> X25519 32-byte PKCS#8 private key
 *   - `publicKeyRaw = pk_M (1184B) || pk_X (32B) = 1216 bytes`
 * @param {Buffer | Uint8Array} seedBytes
 */
export function expandXWingDecapsulationKey(seedBytes) {
  assertNativePqc("X-Wing (ML-KEM-768 + X25519)")
  const seedRaw = toBuf(seedBytes, "seedBytes")
  if (seedRaw.length !== XWING_SEED_BYTES) {
    throw new RangeError(`X-Wing decapsulation seed must be ${XWING_SEED_BYTES} bytes, got ${seedRaw.length}`)
  }
  const seed = Buffer.from(seedRaw)
  const expanded = createHash("shake256", { outputLength: 96 }).update(seed).digest()
  const mlKemPkcs8 = Buffer.concat([ML_KEM_768_SEED_PKCS8_PREFIX, expanded.subarray(0, 64)])
  const x25519Pkcs8 = Buffer.concat([X25519_PKCS8_PREFIX, expanded.subarray(64, 96)])

  /** @type {import("node:crypto").KeyObject} */
  let mlKemPrivateKey
  /** @type {import("node:crypto").KeyObject} */
  let x25519PrivateKey
  try {
    mlKemPrivateKey = createPrivateKey({ key: mlKemPkcs8, format: "der", type: "pkcs8" })
    x25519PrivateKey = createPrivateKey({ key: x25519Pkcs8, format: "der", type: "pkcs8" })
  } finally {
    expanded.fill(0)
    mlKemPkcs8.fill(0)
    x25519Pkcs8.fill(0)
  }

  const mlKemPublicKey = createPublicKey(mlKemPrivateKey)
  const x25519PublicKey = createPublicKey(x25519PrivateKey)
  const mlKemPublicKeyRaw = exportRawMlKem768Key(mlKemPublicKey)
  const x25519PublicKeyRaw = exportRawX25519Key(x25519PublicKey)
  const publicKeyRaw = Buffer.concat([mlKemPublicKeyRaw, x25519PublicKeyRaw])

  return {
    kemId: KEM_ID_XWING_MLKEM768_X25519,
    seed,
    publicKeyRaw,
    mlKemPublicKey,
    mlKemPrivateKey,
    x25519PublicKey,
    x25519PrivateKey,
    publicKey: {
      kemId: KEM_ID_XWING_MLKEM768_X25519,
      publicKeyRaw,
      mlKemPublicKey,
      x25519PublicKey,
    },
    privateKey: {
      kemId: KEM_ID_XWING_MLKEM768_X25519,
      seed,
      publicKeyRaw,
      mlKemPrivateKey,
      x25519PrivateKey,
    },
  }
}

/**
 * Generates an X-Wing (ML-KEM-768 + X25519) key pair per `draft-connolly-cfrg-xwing-kem-11` §5.2.
 * Samples a 32-byte CSPRNG `seed` and expands via `expandXWingDecapsulationKey(seed)`.
 * Raw public key encoding is `pk_M (1184B) || pk_X (32B) = 1216 bytes`.
 */
export function generateXWingKeyPair() {
  assertNativePqc("X-Wing (ML-KEM-768 + X25519)")
  const seed = randomBytes(XWING_SEED_BYTES)
  return expandXWingDecapsulationKey(seed)
}

/** @param {Buffer | Uint8Array} rawBytes */
export function importXWingPublicKey(rawBytes) {
  assertNativePqc("X-Wing")
  const raw = toBuf(rawBytes, "xwingPublicKeyRaw")
  if (raw.length !== XWING_PK_BYTES) {
    throw new RangeError(`X-Wing raw public key must be ${XWING_PK_BYTES} bytes, got ${raw.length}`)
  }
  const mlKemRaw = raw.subarray(0, ML_KEM_768_PK_BYTES)
  const x25519Raw = raw.subarray(ML_KEM_768_PK_BYTES)
  return {
    kemId: KEM_ID_XWING_MLKEM768_X25519,
    publicKeyRaw: Buffer.from(raw),
    mlKemPublicKey: importRawMlKem768Key(mlKemRaw),
    x25519PublicKey: importRawX25519Key(x25519Raw),
  }
}

/** @param {Buffer} ssM @param {Buffer} ssX @param {Buffer} ctX @param {Buffer} pkX */
function xwingCombine(ssM, ssX, ctX, pkX) {
  // Exact draft-connolly-cfrg-xwing-kem-11 §5.3 combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
  return createHash("sha3-256")
    .update(ssM)
    .update(ssX)
    .update(ctX)
    .update(pkX)
    .update(XWING_LABEL)
    .digest()
}

/** @param {Buffer} dh */
function assertNonZeroDh(dh) {
  let acc = 0
  for (let i = 0; i < dh.length; i++) acc |= dh[i]
  if (acc === 0) throw new Error("X-Wing X25519 Diffie-Hellman produced an all-zero shared secret")
}

/**
 * X-Wing Encapsulate: produces 1120-byte `enc = ct_M (1088B) || ct_X (32B)` and 32-byte `sharedSecret`.
 * Rejects low-order recipient X25519 public keys cleanly.
 * @param {Buffer | Uint8Array | { publicKeyRaw?: Buffer, mlKemPublicKey?: import("node:crypto").KeyObject, x25519PublicKey?: import("node:crypto").KeyObject }} recipientPublic
 */
export function xwingEncapsulate(recipientPublic) {
  assertNativePqc("X-Wing encapsulate")
  const pub =
    Buffer.isBuffer(recipientPublic) || recipientPublic instanceof Uint8Array
      ? importXWingPublicKey(recipientPublic)
      : recipientPublic.mlKemPublicKey && recipientPublic.x25519PublicKey && recipientPublic.publicKeyRaw
        ? recipientPublic
        : importXWingPublicKey(/** @type {Buffer} */ (recipientPublic.publicKeyRaw))

  const cryptoAny = /** @type {any} */ (crypto)
  const { ciphertext: ctM, sharedKey: ssM } = cryptoAny.encapsulate(pub.mlKemPublicKey)
  const ephX = generateKeyPairSync("x25519")
  /** @type {Buffer | null} */
  let ssX = null
  try {
    ssX = diffieHellman({ privateKey: ephX.privateKey, publicKey: /** @type {any} */ (pub.x25519PublicKey) })
    assertNonZeroDh(ssX)
    const ctX = exportRawX25519Key(ephX.publicKey)
    const pkX = Buffer.from(/** @type {Buffer} */ (pub.publicKeyRaw).subarray(ML_KEM_768_PK_BYTES))

    const enc = Buffer.concat([ctM, ctX])
    const sharedSecret = xwingCombine(ssM, ssX, ctX, pkX)
    return { enc, sharedSecret }
  } finally {
    if (Buffer.isBuffer(ssM)) ssM.fill(0)
    if (ssX) ssX.fill(0)
  }
}

/**
 * X-Wing Decapsulate per `draft-connolly-cfrg-xwing-kem-11` §5.5 (with implicit rejection):
 * recovers the 32-byte shared secret from a 1120-byte `enc`.
 * Accepts either an expanded key object (`{ mlKemPrivateKey, x25519PrivateKey, publicKeyRaw? }`)
 * or a raw 32-byte X-Wing decapsulation seed (`Buffer | Uint8Array`).
 * On low-order Curve25519 `ct_X` points where OpenSSL throws `ERR_OSSL_FAILED_DURING_DERIVATION`,
 * substitutes `ss_X = 0x00^32` and feeds it into `xwingCombine` without throwing (CFRG §5.5).
 * @param {Buffer | Uint8Array} encBytes
 * @param {Buffer | Uint8Array | { mlKemPrivateKey: import("node:crypto").KeyObject, x25519PrivateKey: import("node:crypto").KeyObject, publicKeyRaw?: Buffer }} recipientPrivate
 */
export function xwingDecapsulate(encBytes, recipientPrivate) {
  assertNativePqc("X-Wing decapsulate")
  const enc = toBuf(encBytes, "enc")
  if (enc.length !== XWING_ENC_BYTES) {
    throw new RangeError(`X-Wing enc must be ${XWING_ENC_BYTES} bytes, got ${enc.length}`)
  }
  const priv =
    Buffer.isBuffer(recipientPrivate) || recipientPrivate instanceof Uint8Array
      ? expandXWingDecapsulationKey(recipientPrivate)
      : recipientPrivate

  const ctM = enc.subarray(0, ML_KEM_768_CT_BYTES)
  const ctX = enc.subarray(ML_KEM_768_CT_BYTES)
  const cryptoAny = /** @type {any} */ (crypto)
  const ssM = cryptoAny.decapsulate(priv.mlKemPrivateKey, ctM)
  const ephPubX = importRawX25519Key(ctX)
  /** @type {Buffer} */
  let ssX
  try {
    ssX = diffieHellman({ privateKey: priv.x25519PrivateKey, publicKey: ephPubX })
  } catch (err) {
    const code = /** @type {{ code?: string }} */ (err)?.code
    if (code === "ERR_OSSL_FAILED_DURING_DERIVATION" || code === "ERR_CRYPTO_OPERATION_FAILED") {
      // RFC 7748 X25519 yields 0x00^32 on all low-order points; OpenSSL 3.5+ signals this via error.
      // Per CFRG X-Wing §5.5, feed ss_X = 0x00^32 into SHA3-256 combiner for implicit rejection.
      ssX = Buffer.alloc(32, 0)
    } else {
      if (Buffer.isBuffer(ssM)) ssM.fill(0)
      throw err
    }
  }
  const pkX = priv.publicKeyRaw
    ? Buffer.from(priv.publicKeyRaw.subarray(ML_KEM_768_PK_BYTES))
    : exportRawX25519Key(createPublicKey(priv.x25519PrivateKey))
  try {
    return xwingCombine(ssM, ssX, Buffer.from(ctX), pkX)
  } finally {
    if (Buffer.isBuffer(ssM)) ssM.fill(0)
    ssX.fill(0)
  }
}

// ---------------------------------------------------------------------------
// 3. FIPS 204 (ML-DSA-87), FIPS 205 (SLH-DSA-SHAKE-256f) & Triple-Witness Signatures
// ---------------------------------------------------------------------------

/** @param {"ml-dsa-65" | "ml-dsa-87"} [variant] */
export function generateMlDsaKeyPair(variant = "ml-dsa-87") {
  assertNativePqc(variant)
  const { publicKey, privateKey } = generateKeyPairSync(/** @type {any} */ (variant))
  return {
    alg: variant,
    publicKey,
    privateKey,
    publicKeyPem: String(publicKey.export({ format: "pem", type: "spki" })),
    privateKeyPem: String(privateKey.export({ format: "pem", type: "pkcs8" })),
  }
}

/** @param {"slh-dsa-shake-256f" | "slh-dsa-shake-256s" | "slh-dsa-sha2-128f"} [variant] */
export function generateSlhDsaKeyPair(variant = "slh-dsa-shake-256f") {
  assertNativePqc(variant)
  const { publicKey, privateKey } = generateKeyPairSync(/** @type {any} */ (variant))
  return {
    alg: variant,
    publicKey,
    privateKey,
    publicKeyPem: String(publicKey.export({ format: "pem", type: "spki" })),
    privateKeyPem: String(privateKey.export({ format: "pem", type: "pkcs8" })),
  }
}

/**
 * Generates an independent 3-family key bundle:
 *   1. Classical ECC: Ed25519
 *   2. Lattice PQ (FIPS 204): ML-DSA-87
 *   3. Stateless Hash-Based PQ (FIPS 205): SLH-DSA-SHAKE-256f
 */
export function generateTripleWitnessKeyPair() {
  assertNativePqc("Triple-Witness (Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256f)")
  const ed = generateKeyPairSync("ed25519")
  const mldsa = generateMlDsaKeyPair("ml-dsa-87")
  const slhdsa = generateSlhDsaKeyPair("slh-dsa-shake-256f")

  const publicKeys = Object.freeze({
    scheme: "triple-witness-v1",
    ed25519PublicPem: String(ed.publicKey.export({ format: "pem", type: "spki" })),
    mlDsa87PublicPem: mldsa.publicKeyPem,
    slhDsaShake256fPublicPem: slhdsa.publicKeyPem,
    fingerprint: dualHash(
      Buffer.concat([
        ed.publicKey.export({ format: "der", type: "spki" }),
        mldsa.publicKey.export({ format: "der", type: "spki" }),
        slhdsa.publicKey.export({ format: "der", type: "spki" }),
      ]),
    ).combined,
  })

  return {
    scheme: "triple-witness-v1",
    ed25519: ed,
    mlDsa87: mldsa,
    slhDsaShake256f: slhdsa,
    publicKeys,
  }
}

/** @param {number} n */
function u32be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`u32be length out of range: ${n}`)
  }
  const buf = Buffer.allocUnsafe(4)
  buf.writeUInt32BE(n, 0)
  return buf
}

/**
 * Unambiguous length-prefixed domain-separated signing input for Triple-Witness signatures:
 *   `u32be(domainBuf.length) || domainBuf || u32be(payloadHashBuf.length) || payloadHashBuf`
 * Prevents cross-domain concatenation ambiguity (e.g. `("ab","cd")` !== `("a","bcd")`).
 * @param {string | Buffer | Uint8Array} domain
 * @param {Buffer | Uint8Array | string} payloadHash
 * @returns {Buffer}
 */
export function tripleWitnessSigningInput(domain, payloadHash) {
  const domainBuf = toBuf(domain, "domain")
  const payloadHashBuf = toBuf(payloadHash, "payloadHash")
  return Buffer.concat([
    u32be(domainBuf.length),
    domainBuf,
    u32be(payloadHashBuf.length),
    payloadHashBuf,
  ])
}

/**
 * Computes raw 64-byte dual-hash (`SHA-256 || SHA3-256`) alongside hex digest representation.
 * @param {Buffer | Uint8Array | string} payload
 */
function dualHashWithRaw(payload) {
  const raw = toBuf(payload, "payload")
  const sha256Raw = createHash("sha256").update(raw).digest()
  const sha3Raw = createHash("sha3-256").update(raw).digest()
  const sha256 = sha256Raw.toString("hex")
  const sha3_256 = sha3Raw.toString("hex")
  return {
    digest: {
      sha256,
      sha3_256,
      combined: `${sha256}:${sha3_256}`,
    },
    raw64: Buffer.concat([sha256Raw, sha3Raw]),
  }
}

/**
 * Signs `payload` under all three mathematically independent signature families.
 * @param {Buffer | Uint8Array | string} payload
 * @param {ReturnType<typeof generateTripleWitnessKeyPair>} keyBundle
 * @param {{ domain?: string }} [options]
 */
export function signTripleWitness(payload, keyBundle, { domain = TRIPLE_WITNESS_DOMAIN } = {}) {
  assertNativePqc("Triple-Witness sign")
  if (typeof domain !== "string" || domain.length === 0) {
    throw new TypeError("Triple-Witness domain must be a non-empty string")
  }
  if (keyBundle?.ed25519?.privateKey?.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Triple-Witness signing requires an ed25519 private key in slot 1")
  }
  if (keyBundle?.mlDsa87?.privateKey?.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Triple-Witness signing requires an ml-dsa-87 private key in slot 2")
  }
  if (keyBundle?.slhDsaShake256f?.privateKey?.asymmetricKeyType !== "slh-dsa-shake-256f") {
    throw new TypeError("Triple-Witness signing requires an slh-dsa-shake-256f private key in slot 3")
  }
  const { digest, raw64 } = dualHashWithRaw(payload)
  const msg = tripleWitnessSigningInput(domain, raw64)
  const edSig = sign(null, msg, keyBundle.ed25519.privateKey)
  const mlSig = sign(null, msg, keyBundle.mlDsa87.privateKey)
  const slhSig = sign(null, msg, keyBundle.slhDsaShake256f.privateKey)

  return {
    scheme: "triple-witness-v1",
    domain,
    digest,
    keyFingerprint: keyBundle.publicKeys.fingerprint,
    signatures: {
      ed25519: edSig.toString("base64url"),
      ml_dsa_87: mlSig.toString("base64url"),
      slh_dsa_shake_256f: slhSig.toString("base64url"),
    },
    sizes: {
      ed25519Bytes: edSig.length,
      mlDsa87Bytes: mlSig.length,
      slhDsaShake256fBytes: slhSig.length,
    },
  }
}

/**
 * Recomputes the canonical dual-hash (`sha256:sha3_256`) fingerprint directly from the DER SPKI
 * bytes of a Triple-Witness public key bundle, enforcing exact asymmetric key algorithms in all
 * three slots (Ed25519, ML-DSA-87, SLH-DSA-SHAKE-256f). Never trusts a caller-supplied fingerprint.
 * @param {{ ed25519PublicPem: string, mlDsa87PublicPem: string, slhDsaShake256fPublicPem: string }} publicKeys
 */
export function computeTripleWitnessFingerprint(publicKeys) {
  assertNativePqc("Triple-Witness fingerprint")
  if (!publicKeys || typeof publicKeys !== "object") {
    throw new TypeError("Triple-Witness publicKeys must be an object")
  }
  const edKey = createPublicKey(publicKeys.ed25519PublicPem)
  if (edKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Triple-Witness slot 1 public key must be ed25519")
  }
  const mlKey = createPublicKey(publicKeys.mlDsa87PublicPem)
  if (mlKey.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("Triple-Witness slot 2 public key must be ml-dsa-87")
  }
  const slhKey = createPublicKey(publicKeys.slhDsaShake256fPublicPem)
  if (slhKey.asymmetricKeyType !== "slh-dsa-shake-256f") {
    throw new TypeError("Triple-Witness slot 3 public key must be slh-dsa-shake-256f")
  }
  return dualHash(
    Buffer.concat([
      edKey.export({ format: "der", type: "spki" }),
      mlKey.export({ format: "der", type: "spki" }),
      slhKey.export({ format: "der", type: "spki" }),
    ]),
  ).combined
}

/**
 * Verifies a Triple-Witness Hybrid Signature. Fails closed if ANY of the 3 witnesses
 * (Ed25519, ML-DSA-87, SLH-DSA-SHAKE-256f) fails verification, if the dual-hash digest mismatches,
 * or if any declared key fingerprint disagrees with the recomputed DER SPKI key fingerprint.
 * @param {Buffer | Uint8Array | string} payload
 * @param {any} witness
 * @param {{ ed25519PublicPem: string, mlDsa87PublicPem: string, slhDsaShake256fPublicPem: string, fingerprint?: string }} publicKeys
 * @param {{ domain?: string }} [options]
 */
export function verifyTripleWitness(payload, witness, publicKeys, { domain = TRIPLE_WITNESS_DOMAIN } = {}) {
  assertNativePqc("Triple-Witness verify")
  if (!witness || typeof witness !== "object" || witness.scheme !== "triple-witness-v1" || !witness.signatures) {
    return { verified: false, reason: "invalid_witness_structure", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  if (typeof domain !== "string" || domain.length === 0 || witness.domain !== domain) {
    return { verified: false, reason: "domain_mismatch", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  const { digest: expectedDigest, raw64 } = dualHashWithRaw(payload)
  if (witness.digest?.sha256 !== expectedDigest.sha256 || witness.digest?.sha3_256 !== expectedDigest.sha3_256) {
    return { verified: false, reason: "dual_hash_mismatch", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  let computedFingerprint
  try {
    computedFingerprint = computeTripleWitnessFingerprint(publicKeys)
  } catch {
    return { verified: false, reason: "invalid_public_keys", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  if (publicKeys.fingerprint !== undefined && publicKeys.fingerprint !== computedFingerprint) {
    return { verified: false, reason: "public_key_fingerprint_mismatch", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  if (witness.keyFingerprint !== undefined && witness.keyFingerprint !== computedFingerprint) {
    return { verified: false, reason: "witness_key_fingerprint_mismatch", families: { ed25519: false, mlDsa87: false, slhDsaShake256f: false } }
  }
  const msg = tripleWitnessSigningInput(domain, raw64)
  let edOk = false
  let mlOk = false
  let slhOk = false
  try {
    const edKey = createPublicKey(publicKeys.ed25519PublicPem)
    const edSigB64 = witness.signatures.ed25519
    if (typeof edSigB64 === "string" && edSigB64.length > 0) {
      const edSig = Buffer.from(edSigB64, "base64url")
      edOk = edSig.toString("base64url") === edSigB64 && edKey.asymmetricKeyType === "ed25519" && verify(null, msg, edKey, edSig)
    }
  } catch {}
  try {
    const mlKey = createPublicKey(publicKeys.mlDsa87PublicPem)
    const mlSigB64 = witness.signatures.ml_dsa_87
    if (typeof mlSigB64 === "string" && mlSigB64.length > 0) {
      const mlSig = Buffer.from(mlSigB64, "base64url")
      mlOk = mlSig.toString("base64url") === mlSigB64 && mlKey.asymmetricKeyType === "ml-dsa-87" && verify(null, msg, mlKey, mlSig)
    }
  } catch {}
  try {
    const slhKey = createPublicKey(publicKeys.slhDsaShake256fPublicPem)
    const slhSigB64 = witness.signatures.slh_dsa_shake_256f
    if (typeof slhSigB64 === "string" && slhSigB64.length > 0) {
      const slhSig = Buffer.from(slhSigB64, "base64url")
      slhOk = slhSig.toString("base64url") === slhSigB64 && slhKey.asymmetricKeyType === "slh-dsa-shake-256f" && verify(null, msg, slhKey, slhSig)
    }
  } catch {}

  const verified = edOk && mlOk && slhOk
  return {
    verified,
    reason: verified ? "ok" : (!edOk ? "ed25519_invalid" : !mlOk ? "ml_dsa_87_invalid" : "slh_dsa_shake_256f_invalid"),
    families: { ed25519: edOk, mlDsa87: mlOk, slhDsaShake256f: slhOk },
    digest: expectedDigest,
    keyFingerprint: computedFingerprint,
  }
}

// ---------------------------------------------------------------------------
// 4. Dual-Cipher AEAD Cascade (AES-256-GCM inside ChaCha20-Poly1305)
// ---------------------------------------------------------------------------

/**
 * Derives independent AES-256-GCM and ChaCha20-Poly1305 keys + nonces from a 32-byte master secret
 * and a 32-byte per-message salt via HKDF-SHA3-256.
 * @param {Buffer} masterKey
 * @param {Buffer} salt
 */
function deriveCascadeKeys(masterKey, salt) {
  const material = Buffer.from(
    hkdfSync("sha3-256", masterKey, salt, Buffer.from("aculeus-dual-aead-cascade-v2", "ascii"), 32 + 12 + 32 + 12),
  )
  return {
    material,
    aesKey: material.subarray(0, 32),
    aesNonce: material.subarray(32, 44),
    chachaKey: material.subarray(44, 76),
    chachaNonce: material.subarray(76, 88),
  }
}

/**
 * Encrypts plaintext through a Dual-Cipher AEAD Cascade:
 *   outerAad = version(1B) || salt(32B) || aad
 *   Inner: AES-256-GCM(k_aes, n_aes, outerAad, pt) -> ct1 || tag1 (16B)
 *   Outer: ChaCha20-Poly1305(k_chacha, n_chacha, outerAad, ct1 || tag1) -> ct2 || tag2 (16B)
 * Wire format: version(1B) || salt(32B) || ct2 || tag2(16B)
 * Zero plaintext inner tag (`tag1`) is exposed in the outer wire header, and all derived key/nonce
 * material is zeroized in a `finally` block.
 * @param {Buffer | Uint8Array} masterKey
 * @param {Buffer | Uint8Array | string} plaintext
 * @param {{ aad?: Buffer | Uint8Array | string }} [options]
 */
export function sealDualAead(masterKey, plaintext, { aad = Buffer.alloc(0) } = {}) {
  const keyBuf = toBuf(masterKey, "masterKey")
  if (keyBuf.length < 32) throw new RangeError("masterKey must be at least 32 bytes")
  const ptBuf = toBuf(plaintext, "plaintext")
  const aadBuf = toBuf(aad, "aad")
  const salt = randomBytes(32)
  const versionBuf = Buffer.from([DUAL_AEAD_VERSION])
  const outerAad = Buffer.concat([versionBuf, salt, aadBuf])
  const keys = deriveCascadeKeys(keyBuf, salt)
  /** @type {Buffer | null} */
  let tag1 = null
  /** @type {Buffer | null} */
  let innerFrame = null

  try {
    // Inner AES-256-GCM
    const inner = createCipheriv("aes-256-gcm", keys.aesKey, keys.aesNonce)
    inner.setAAD(outerAad)
    const ct1 = Buffer.concat([inner.update(ptBuf), inner.final()])
    tag1 = inner.getAuthTag()
    innerFrame = Buffer.concat([ct1, tag1])

    // Outer ChaCha20-Poly1305 (encrypts ct1 || tag1; authenticates version || salt || aad)
    const outer = createCipheriv("chacha20-poly1305", keys.chachaKey, keys.chachaNonce, { authTagLength: 16 })
    outer.setAAD(outerAad, { plaintextLength: innerFrame.length })
    const ct2 = Buffer.concat([outer.update(innerFrame), outer.final()])
    const tag2 = outer.getAuthTag()

    return Buffer.concat([versionBuf, salt, ct2, tag2])
  } finally {
    keys.aesKey.fill(0)
    keys.aesNonce.fill(0)
    keys.chachaKey.fill(0)
    keys.chachaNonce.fill(0)
    keys.material.fill(0)
    if (tag1) tag1.fill(0)
    if (innerFrame) innerFrame.fill(0)
  }
}

/**
 * Decrypts and verifies both AEAD layers of a Dual-Cipher AEAD Cascade envelope.
 * All derived key/nonce buffers and intermediate inner frames are zeroized in a `finally` block.
 * @param {Buffer | Uint8Array} masterKey
 * @param {Buffer | Uint8Array} envelope
 * @param {{ aad?: Buffer | Uint8Array | string }} [options]
 */
export function openDualAead(masterKey, envelope, { aad = Buffer.alloc(0) } = {}) {
  const keyBuf = toBuf(masterKey, "masterKey")
  if (keyBuf.length < 32) throw new RangeError("masterKey must be at least 32 bytes")
  const raw = toBuf(envelope, "envelope")
  const aadBuf = toBuf(aad, "aad")
  const minBytes = 1 + 32 + 16 + 16 // ver(1) + salt(32) + encrypted innerTag1(16) + outerTag2(16)
  if (raw.length < minBytes || raw[0] !== DUAL_AEAD_VERSION) {
    throw new Error("Invalid Dual-AEAD cascade envelope")
  }
  const versionBuf = raw.subarray(0, 1)
  const salt = raw.subarray(1, 33)
  const ct2 = raw.subarray(33, raw.length - 16)
  const tag2 = raw.subarray(raw.length - 16)
  const outerAad = Buffer.concat([versionBuf, salt, aadBuf])

  const keys = deriveCascadeKeys(keyBuf, salt)
  /** @type {Buffer | null} */
  let innerFrame = null

  try {
    // Outer ChaCha20-Poly1305
    const outer = createDecipheriv("chacha20-poly1305", keys.chachaKey, keys.chachaNonce, { authTagLength: 16 })
    outer.setAAD(outerAad, { plaintextLength: ct2.length })
    outer.setAuthTag(tag2)
    innerFrame = Buffer.concat([outer.update(ct2), outer.final()])
    if (innerFrame.length < 16) throw new Error("Dual-AEAD inner frame truncated")

    const ct1 = innerFrame.subarray(0, innerFrame.length - 16)
    const tag1 = innerFrame.subarray(innerFrame.length - 16)

    // Inner AES-256-GCM
    const inner = createDecipheriv("aes-256-gcm", keys.aesKey, keys.aesNonce)
    inner.setAAD(outerAad)
    inner.setAuthTag(tag1)
    return Buffer.concat([inner.update(ct1), inner.final()])
  } finally {
    keys.aesKey.fill(0)
    keys.aesNonce.fill(0)
    keys.chachaKey.fill(0)
    keys.chachaNonce.fill(0)
    keys.material.fill(0)
    if (innerFrame) innerFrame.fill(0)
  }
}
