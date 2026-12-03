// @ts-check
// Browser-safe compliance evidence pack verifier.
// Zero Node builtins, zero external imports, zero database, zero network.

export const PASSKEY_CHALLENGE_DOMAIN = "aculeus.dayton.passkey.v2\n"
export const LEGACY_V1_EVENT_DOMAIN = "aculeus.dayton.event.v1\n"

export const COMPLIANCE_PACK_SCHEMA = "dayton.compliance-evidence-pack.v1"
export const COMPLIANCE_PACK_SIGN_DOMAIN = "aculeus.dayton.compliance_pack.v2"
export const COMPLIANCE_PACK_PQ_DOMAIN = `${COMPLIANCE_PACK_SIGN_DOMAIN}:pq_witness`
export const COMPLIANCE_GENESIS_HASH = "0".repeat(64)
export const PQ_REQUIRES_NATIVE_CLI_NOTICE =
  "Classical Ed25519 & digest binding verified in browser; run `mosler-verify bundle <bundle.json> --org-key <org-key.json>` on Node 24 / OpenSSL 3.5+ to cryptographically verify FIPS 204/205 PQ signatures — browser WebCrypto cannot verify ML-DSA-87/SLH-DSA"

export const COMPLIANCE_ENTRY_KINDS = Object.freeze([
  "privacy_egress",
  "routing_decision",
  "passkey_approval",
  "cyber_closure",
  "ontology_provenance",
  "governance_audit",
  "policy_comparison",
  "tenant_sop",
  "bec_readiness_check",
  "roe_scope_signed",
  "tabletop_drill",
  "connector_delivery",
  "research_brief",
  "questionnaire_pack",
])

/**
 * Compliance receipt kinds strictly restricted to Cyber-entitled seats/tenants.
 * Non-Cyber packs fail closed and strip every entry whose kind is in this set
 * (as well as any entry scoped to a Cyber domain).
 */
export const CYBER_ONLY_COMPLIANCE_KINDS = new Set([
  "cyber_closure",
  "passive_exposure_brief",
  "bec_readiness_check",
  "roe_scope_signed",
  "tabletop_drill",
])

/**
 * Return true iff a compliance entry kind is strictly Cyber-only.
 * @param {unknown} kind
 */
export function isCyberOnlyComplianceKind(kind) {
  return CYBER_ONLY_COMPLIANCE_KINDS.has(String(kind ?? ""))
}

export const COMPLIANCE_INVARIANT_IDS = Object.freeze([
  "COMP_1_PACK_INTEGRITY",
  "COMP_2_SIGNER_KEY_BINDINGS",
  "COMP_3_HASH_CHAIN_CONTINUITY",
  "COMP_4_ZERO_RAW_SECRETS",
  "COMP_5_CRYPTOGRAPHIC_ATTESTATIONS",
])

const COMPLIANCE_KIND_SET = new Set(COMPLIANCE_ENTRY_KINDS)
const HEX_64 = /^[0-9a-f]{64}$/u
const UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu
const B64URL_RE = /^[A-Za-z0-9_-]+$/u
const SIG_64_RE = /^[A-Za-z0-9_-]{86}$/u
const DOMAIN_V2_RE = /^aculeus\.dayton\.[a-z][a-z0-9._-]{0,63}\.v2$/u
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"])
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })

const FORBIDDEN_SECRET_KEYS = new Set([
  "api_key",
  "apikey",
  "secret",
  "client_secret",
  "private_key",
  "private_key_pem",
  "password",
  "passwd",
  "access_token",
  "refresh_token",
  "bearer_token",
  "raw_secret",
  "raw_pii",
  "unmasked_prompt",
  "unmasked_text",
  "ssn",
  "social_security_number",
  "bank_account_number",
  "card_number",
  "cvv",
])

// Token and credential patterns for the offline disclosure check.
const RAW_SECRET_PATTERNS = [
  /(?<![A-Za-z0-9_-])(?:ak_|pai-|sk-inference-)[A-Za-z0-9_-]{24,}/u,
  /sk-ant-[A-Za-z0-9_-]{20,}/u,
  /sk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{32,}/u,
  /(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/u,
  /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/u,
  /AKIA[0-9A-Z]{16}/u,
  /AIza[0-9A-Za-z_-]{35}/u,
  /ya29\.[0-9A-Za-z_-]{20,}/u,
  /gh[pousr]_[A-Za-z0-9]{30,}/u,
  /github_pat_\w{20,}/u,
  /glpat-[A-Za-z0-9_-]{20,}/u,
  /xox[abposr]-[A-Za-z0-9-]{10,}/u,
  /npm_[A-Za-z0-9]{36}/u,
  /hf_[A-Za-z0-9]{30,}/u,
  /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/u,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/u,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/@:]*:(?!\[redacted(?:\s+secret)?\]@)[^\s/@]+@/iu,
  /\bAUTHORIZATION:\s*(?:basic|bearer)\s+(?!\[redacted(?:\s+secret)?\])\S+/iu,
]

/**
 * Canonical JSON serialization for signed records.
 * @param {any} value
 * @returns {string}
 */
export function canonical(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError("canonical JSON has no NaN or Infinity")
    if (typeof value === "bigint") throw new TypeError("canonical JSON has no bigint")
    return JSON.stringify(value)
  }
  if (typeof value.toJSON === "function") return canonical(value.toJSON())
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined || typeof item === "function" ? "null" : canonical(item))).join(",")}]`
  }
  const parts = []
  for (const key of Object.keys(value).sort()) {
    const item = value[key]
    if (item === undefined || typeof item === "function" || typeof item === "symbol") continue
    parts.push(`${JSON.stringify(key)}:${canonical(item)}`)
  }
  return `{${parts.join(",")}}`
}

/** @param {Uint8Array | string} data */
export async function sha256Bytes(data) {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data
  const digest = await globalThis.crypto.subtle.digest("SHA-256", /** @type {BufferSource} */ (bytes))
  return new Uint8Array(digest)
}

/** @param {Uint8Array | string} data */
export async function sha256HexAsync(data) {
  const bytes = await sha256Bytes(data)
  let hex = ""
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0")
  }
  return hex
}

// Pure-JS FIPS 202 SHA3-256 (Keccak-f[1600], rate = 136 bytes, domain suffix = 0x06)
// Enables exact SHA3-256 digest & DER SPKI dual-hash fingerprint verification in strict-CSP browsers.
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
]
const KECCAK_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
const KECCAK_PI = [0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15, 21]
const KECCAK_MASK64 = 0xffffffffffffffffn

/** @param {bigint} v @param {number} s */
function rotl64(v, s) {
  return s === 0 ? v : (((v << BigInt(s)) | (v >> BigInt(64 - s))) & KECCAK_MASK64)
}

/** @param {BigUint64Array} st */
function keccakF1600(st) {
  const c = new BigUint64Array(5)
  const b = new BigUint64Array(25)
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1)
      for (let y = 0; y < 25; y += 5) st[x + y] ^= d
    }
    for (let i = 0; i < 25; i++) b[i] = rotl64(st[KECCAK_PI[i]], KECCAK_RHO[KECCAK_PI[i]])
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        st[x + y] = b[x + y] ^ ((~b[((x + 1) % 5) + y] & KECCAK_MASK64) & b[((x + 2) % 5) + y])
      }
    }
    st[0] ^= KECCAK_RC[r]
  }
}

/**
 * Pure-JS FIPS 202 SHA3-256 hex digest (zero Node builtins, browser-safe).
 * @param {Uint8Array | string} data
 * @returns {string}
 */
export function sha3_256Hex(data) {
  const bytes = typeof data === "string"
    ? textEncoder.encode(data)
    : new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  const rate = 136
  const st = new BigUint64Array(25)
  const block = new Uint8Array(rate)
  /** @param {Uint8Array} buf @param {number} off */
  const absorb = (buf, off) => {
    for (let i = 0; i < 17; i++) {
      const j = off + i * 8
      let lane = 0n
      for (let k = 7; k >= 0; k--) lane = (lane << 8n) | BigInt(buf[j + k])
      st[i] ^= lane
    }
    keccakF1600(st)
  }
  let pos = 0
  while (pos + rate <= bytes.length) {
    absorb(bytes, pos)
    pos += rate
  }
  block.fill(0)
  const rem = bytes.length - pos
  if (rem > 0) block.set(bytes.subarray(pos), 0)
  block[rem] ^= 0x06
  block[rate - 1] ^= 0x80
  absorb(block, 0)
  let hex = ""
  for (let i = 0; i < 4; i++) {
    let lane = st[i]
    for (let k = 0; k < 8; k++) {
      hex += Number(lane & 0xffn).toString(16).padStart(2, "0")
      lane >>= 8n
    }
  }
  return hex
}

/**
 * Dual-family digest (`SHA-256 || SHA3-256`) matching the native hybrid PQC module byte-for-byte.
 * @param {Uint8Array | string} data
 */
export async function dualHashAsync(data) {
  const sha256 = await sha256HexAsync(data)
  const sha3_256 = sha3_256Hex(data)
  return {
    sha256,
    sha3_256,
    combined: `${sha256}:${sha3_256}`,
  }
}

/** @param {string} hex */
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

const ED25519_SPKI_PREFIX = hexToBytes("302a300506032b6570032100")
const ML_DSA_87_SPKI_PREFIX = hexToBytes("30820a32300b060960864801650304031303820a2100")
const SLH_DSA_SHAKE_256F_SPKI_PREFIX = hexToBytes("3050300b060960864801650304031f034100")
const SLH_DSA_SHAKE_256S_SPKI_PREFIX = hexToBytes("3050300b060960864801650304031e034100")

export const PQ_WITNESS_SIG_SPECS = Object.freeze({
  ed25519: Object.freeze({ b64Len: 86, rawBytes: 64 }),
  ml_dsa_87: Object.freeze({ b64Len: 6170, rawBytes: 4627 }),
  slh_dsa_shake_256f: Object.freeze({ b64Len: 66475, rawBytes: 49856 }),
  slh_dsa_shake_256s: Object.freeze({ b64Len: 39723, rawBytes: 29792 }),
})
const ALL_SAME_CHAR_RE = /^(.)\1+$/u

/** @param {Uint8Array} der @param {Uint8Array} prefix @param {number} expectedLen */
function matchesSpkiSpec(der, prefix, expectedLen) {
  if (der.length !== expectedLen) return false
  for (let i = 0; i < prefix.length; i++) {
    if (der[i] !== prefix[i]) return false
  }
  return true
}

/**
 * Pure WebCrypto structural validation for a base64url PQ signature blob:
 * checks FIPS-exact base64url length, canonical decoding, exact raw byte length,
 * and rejects zeroed / all-same-byte / all-`A` (`/^A+$/`) / low-diversity blobs.
 * @param {unknown} sig
 * @param {"ed25519" | "ml_dsa_87" | "slh_dsa_shake_256f" | "slh_dsa_shake_256s"} alg
 */
export function validatePqSignatureBlobWebCrypto(sig, alg) {
  const spec = PQ_WITNESS_SIG_SPECS[alg]
  if (!spec || typeof sig !== "string" || sig.length !== spec.b64Len || !B64URL_RE.test(sig)) {
    return false
  }
  if (ALL_SAME_CHAR_RE.test(sig)) return false
  try {
    const raw = fromBase64Url(sig)
    if (raw.length !== spec.rawBytes) return false
    const sampleLen = Math.min(raw.length, 512)
    /** @type {Set<number>} */
    const distinct = new Set()
    for (let i = 0; i < sampleLen; i++) {
      distinct.add(raw[i])
      if (distinct.size >= 16) return true
    }
    return false
  } catch {
    return false
  }
}

/**
 * Pure WebCrypto verification of PQ Triple-Witness public key SPKI DER structures, ASN.1 OIDs,
 * and recomputed dual-hash (`SHA-256:SHA3-256`) key fingerprint (never trusting untrusted JSON metadata).
 * @param {Record<string, any> | null | undefined} pqPublicKeys
 */
export async function verifyPqPublicKeysWebCrypto(pqPublicKeys) {
  if (!pqPublicKeys || typeof pqPublicKeys !== "object" || Array.isArray(pqPublicKeys)) {
    return { ok: false, code: "PQ_KEYS_INVALID", message: "PQ public key bundle must be an object." }
  }
  const edPem =
    typeof pqPublicKeys.ed25519PublicPem === "string"
      ? pqPublicKeys.ed25519PublicPem
      : (typeof pqPublicKeys.ed25519?.public_key_spki === "string" ? pqPublicKeys.ed25519.public_key_spki : null)
  const mlPem =
    typeof pqPublicKeys.mlDsa87PublicPem === "string"
      ? pqPublicKeys.mlDsa87PublicPem
      : (typeof pqPublicKeys.ml_dsa_87?.public_key_spki === "string" ? pqPublicKeys.ml_dsa_87.public_key_spki : null)
  const slh256fPem =
    typeof pqPublicKeys.slhDsaShake256fPublicPem === "string"
      ? pqPublicKeys.slhDsaShake256fPublicPem
      : (typeof pqPublicKeys.slh_dsa_shake_256f?.public_key_spki === "string" ? pqPublicKeys.slh_dsa_shake_256f.public_key_spki : null)
  const slh256sPem =
    typeof pqPublicKeys.slhDsaShake256sPublicPem === "string"
      ? pqPublicKeys.slhDsaShake256sPublicPem
      : (typeof pqPublicKeys.slh_dsa_shake_256s?.public_key_spki === "string" ? pqPublicKeys.slh_dsa_shake_256s.public_key_spki : null)

  if (!edPem || !mlPem || (!slh256fPem && !slh256sPem)) {
    return {
      ok: false,
      code: "PQ_KEYS_INVALID",
      message: "PQ public keys must bind Ed25519, ML-DSA-87, and SLH-DSA-SHAKE-256f and/or SLH-DSA-SHAKE-256s.",
    }
  }

  try {
    const edDer = pemToSpkiDer(edPem)
    if (!matchesSpkiSpec(edDer, ED25519_SPKI_PREFIX, 44)) {
      return { ok: false, code: "PQ_KEYS_INVALID", message: "Slot 1 PQ public key is not a valid Ed25519 SPKI DER." }
    }
    await globalThis.crypto.subtle.importKey("spki", edDer, { name: "Ed25519" }, false, ["verify"])

    const mlDer = pemToSpkiDer(mlPem)
    if (!matchesSpkiSpec(mlDer, ML_DSA_87_SPKI_PREFIX, 2614)) {
      return { ok: false, code: "PQ_KEYS_INVALID", message: "Slot 2 PQ public key is not a valid FIPS 204 ML-DSA-87 SPKI DER." }
    }

    /** @type {Uint8Array<ArrayBuffer> | null} */
    let slh256fDer = null
    if (slh256fPem) {
      slh256fDer = pemToSpkiDer(slh256fPem)
      if (!matchesSpkiSpec(slh256fDer, SLH_DSA_SHAKE_256F_SPKI_PREFIX, 82)) {
        return { ok: false, code: "PQ_KEYS_INVALID", message: "Slot 3 PQ public key is not a valid FIPS 205 SLH-DSA-SHAKE-256f SPKI DER." }
      }
    }

    /** @type {Uint8Array<ArrayBuffer> | null} */
    let slh256sDer = null
    if (slh256sPem) {
      slh256sDer = pemToSpkiDer(slh256sPem)
      if (!matchesSpkiSpec(slh256sDer, SLH_DSA_SHAKE_256S_SPKI_PREFIX, 82)) {
        return { ok: false, code: "PQ_KEYS_INVALID", message: "Slot 3 PQ public key is not a valid FIPS 205 SLH-DSA-SHAKE-256s SPKI DER." }
      }
    }

    const parts = [edDer, mlDer]
    if (slh256fDer) parts.push(slh256fDer)
    if (slh256sDer) parts.push(slh256sDer)
    const fingerprint = (await dualHashAsync(concatBytes(...parts))).combined
    if (pqPublicKeys.fingerprint !== undefined && pqPublicKeys.fingerprint !== fingerprint) {
      return {
        ok: false,
        code: "PQ_FINGERPRINT_MISMATCH",
        message: "Declared pq_public_keys.fingerprint does not match recomputed DER SPKI dual-hash fingerprint.",
      }
    }

    return {
      ok: true,
      fingerprint,
      hasSlh256f: Boolean(slh256fDer),
      hasSlh256s: Boolean(slh256sDer),
      edSha256: await sha256HexAsync(edDer),
      mlSha256: await sha256HexAsync(mlDer),
      slh256fSha256: slh256fDer ? await sha256HexAsync(slh256fDer) : null,
      slh256sSha256: slh256sDer ? await sha256HexAsync(slh256sDer) : null,
      publicKeys: {
        scheme: slh256fDer ? "triple-witness-v1" : "triple-witness-256s-v1",
        ed25519PublicPem: edPem,
        mlDsa87PublicPem: mlPem,
        ...(slh256fPem ? { slhDsaShake256fPublicPem: slh256fPem } : {}),
        ...(slh256sPem ? { slhDsaShake256sPublicPem: slh256sPem } : {}),
        fingerprint,
      },
    }
  } catch (err) {
    return {
      ok: false,
      code: "PQ_KEYS_INVALID",
      message: err instanceof Error ? err.message : "Invalid PQ public key SPKI PEM.",
    }
  }
}

/**
 * Pure WebCrypto parser & validator for `dayton-org-key/2` (Ed25519 + ML-DSA-87 + SLH-DSA)
 * and legacy `dayton-org-key/1` (classical Ed25519-only, explicitly flagged!).
 * @param {Record<string, any> | string} orgKeyInput
 */
export async function parseOrgKeyRecordWebCrypto(orgKeyInput) {
  /** @type {Record<string, any> | null} */
  let rec = null
  if (typeof orgKeyInput === "string") {
    try {
      const parsed = JSON.parse(orgKeyInput)
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) rec = parsed
    } catch {
      rec = null
    }
  } else if (orgKeyInput && typeof orgKeyInput === "object" && !Array.isArray(orgKeyInput)) {
    rec = orgKeyInput
  }

  if (!rec || (rec.schema !== "dayton-org-key/1" && rec.schema !== "dayton-org-key/2")) {
    return {
      ok: false,
      code: "ZK_ORG_KEY_INVALID",
      message: 'Expected org key schema "dayton-org-key/2" or legacy "dayton-org-key/1".',
    }
  }

  let edDer
  let edSha256
  const edPem = typeof rec.public_key_spki === "string" ? rec.public_key_spki : rec.keys?.ed25519?.public_key_spki
  try {
    edDer = pemToSpkiDer(edPem)
    if (!matchesSpkiSpec(edDer, ED25519_SPKI_PREFIX, 44)) {
      throw new TypeError("Org key public_key_spki is not Ed25519")
    }
    await globalThis.crypto.subtle.importKey("spki", edDer, { name: "Ed25519" }, false, ["verify"])
    edSha256 = await sha256HexAsync(edDer)
  } catch (err) {
    return {
      ok: false,
      code: "ZK_ORG_KEY_INVALID",
      message: err instanceof Error ? err.message : "Invalid Ed25519 org key.",
    }
  }

  if (rec.public_key_sha256 !== undefined && rec.public_key_sha256 !== edSha256) {
    return {
      ok: false,
      code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH",
      message: "Org key public_key_sha256 does not match Ed25519 SPKI DER digest.",
    }
  }

  if (rec.schema === "dayton-org-key/1") {
    return {
      ok: true,
      schema: "dayton-org-key/1",
      version: 1,
      legacy_classical_only: true,
      pq_required: false,
      publicKeySpki: edPem,
      publicKeySha256: edSha256,
      pqFingerprint: null,
      pqPublicKeys: null,
      warnings: [
        "LEGACY_CLASSICAL_ONLY_ORG_KEY: dayton-org-key/1 binds only classical Ed25519 without post-quantum keys; upgrade to dayton-org-key/2.",
      ],
    }
  }

  const pqCheck = await verifyPqPublicKeysWebCrypto(rec.pq_public_keys ?? rec.keys)
  if (!pqCheck.ok) {
    return {
      ok: false,
      code: pqCheck.code === "PQ_FINGERPRINT_MISMATCH" ? "ZK_ORG_KEY_FINGERPRINT_MISMATCH" : "ZK_ORG_KEY_INVALID",
      message: pqCheck.message ?? "Invalid PQ public keys in dayton-org-key/2.",
    }
  }
  if (typeof rec.pq_fingerprint !== "string" || rec.pq_fingerprint !== pqCheck.fingerprint) {
    return {
      ok: false,
      code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH",
      message: "dayton-org-key/2 pq_fingerprint is missing or disagrees with recomputed DER SPKI dual-hash fingerprint.",
    }
  }
  if (rec.keys && typeof rec.keys === "object") {
    if (rec.keys.ed25519?.public_key_sha256 && rec.keys.ed25519.public_key_sha256 !== edSha256) {
      return { ok: false, code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH", message: "Org key keys.ed25519 SHA-256 mismatch." }
    }
    if (rec.keys.ml_dsa_87?.public_key_sha256 && rec.keys.ml_dsa_87.public_key_sha256 !== pqCheck.mlSha256) {
      return { ok: false, code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH", message: "Org key keys.ml_dsa_87 SHA-256 mismatch." }
    }
    if (rec.keys.slh_dsa_shake_256f?.public_key_sha256 && rec.keys.slh_dsa_shake_256f.public_key_sha256 !== pqCheck.slh256fSha256) {
      return { ok: false, code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH", message: "Org key keys.slh_dsa_shake_256f SHA-256 mismatch." }
    }
    if (rec.keys.slh_dsa_shake_256s?.public_key_sha256 && rec.keys.slh_dsa_shake_256s.public_key_sha256 !== pqCheck.slh256sSha256) {
      return { ok: false, code: "ZK_ORG_KEY_FINGERPRINT_MISMATCH", message: "Org key keys.slh_dsa_shake_256s SHA-256 mismatch." }
    }
  }

  return {
    ok: true,
    schema: "dayton-org-key/2",
    version: 2,
    legacy_classical_only: false,
    pq_required: true,
    publicKeySpki: edPem,
    publicKeySha256: edSha256,
    pqFingerprint: pqCheck.fingerprint,
    pqPublicKeys: pqCheck.publicKeys,
    warnings: [],
  }
}

/**
 * Canonical signing preimage bytes for a Compliance Evidence Pack PQ Triple-Witness co-signature.
 * Binds pack_sha256 (which already hashes `pq_required`, `pq_fingerprint`, and `pq_public_keys`),
 * pack_id, tenant_id, chain_head_hash, entry_count, and pq_fingerprint.
 * @param {Record<string, any>} pack
 */
export function buildCompliancePackPqSigningBytes(pack) {
  const pqManifest = {
    schema: pack.schema,
    pack_id: pack.pack_id,
    tenant_id: pack.tenant_id,
    pack_sha256: pack.pack_sha256,
    chain_head_hash: pack.chain_head_hash,
    entry_count: Array.isArray(pack.entries) ? pack.entries.length : 0,
    pq_required: true,
    pq_fingerprint: pack.pq_fingerprint,
  }
  return textEncoder.encode(`${COMPLIANCE_PACK_PQ_DOMAIN}\n${canonical(pqManifest)}`)
}

/** @param {Uint8Array} bytes */
export function toBase64Url(bytes) {
  let binary = ""
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "")
}

/** @param {string} str */
export function fromBase64Url(str) {
  if (typeof str !== "string" || str.length === 0 || !B64URL_RE.test(str)) {
    throw new TypeError("Invalid base64url encoding")
  }
  const padded = str.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((str.length + 3) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  if (toBase64Url(out) !== str) throw new TypeError("Non-canonical base64url encoding")
  return out
}

/** @param {string} pem */
export function pemToSpkiDer(pem) {
  if (typeof pem !== "string" || !pem.includes("-----BEGIN PUBLIC KEY-----") || !pem.includes("-----END PUBLIC KEY-----")) {
    throw new TypeError("Invalid SPKI PEM public key")
  }
  const b64 = pem
    .replace(/-----BEGIN PUBLIC KEY-----/gu, "")
    .replace(/-----END PUBLIC KEY-----/gu, "")
    .replace(/\s+/gu, "")
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  if (out.length < 32) throw new TypeError("Truncated SPKI DER public key")
  return out
}

/** @param {Uint8Array[]} parts */
export function concatBytes(...parts) {
  let len = 0
  for (const p of parts) len += p.length
  const out = new Uint8Array(len)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

/** @param {Uint8Array} a @param {Uint8Array} b */
export function bytesEqual(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

/** @param {string} origin */
export function parseOrigin(origin) {
  if (typeof origin !== "string" || origin.length === 0 || origin.length > 512) {
    throw new TypeError("Invalid WebAuthn origin")
  }
  const url = new URL(origin)
  if (url.origin !== origin || !(url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname)))) {
    throw new TypeError("Disallowed WebAuthn origin")
  }
  return { origin: url.origin, rpId: url.hostname }
}

/**
 * Import an enrolled public key via standard WebCrypto (`SubtleCrypto`) and verify its SPKI DER SHA-256 fingerprint.
 * @param {Record<string, any>} cred
 */
export async function importAndVerifyCredential(cred) {
  if (!cred || typeof cred !== "object") {
    return { ok: false, code: "PROOF_CREDENTIAL_INVALID", message: "Credential entry must be an object" }
  }
  if (typeof cred.signer_id !== "string" || !cred.signer_id) {
    return { ok: false, code: "PROOF_CREDENTIAL_INVALID", message: "Credential missing signer_id" }
  }
  if (!["ed25519", "webauthn-es256", "webcrypto-es256"].includes(cred.alg)) {
    return { ok: false, code: "PROOF_CREDENTIAL_INVALID", message: `Unsupported credential alg "${String(cred.alg)}"` }
  }
  if (typeof cred.public_key_sha256 !== "string" || !HEX_64.test(cred.public_key_sha256)) {
    return { ok: false, code: "PROOF_CREDENTIAL_INVALID", message: `Invalid public_key_sha256 for "${cred.signer_id}"` }
  }

  let der
  try {
    der = pemToSpkiDer(cred.public_key_pem)
  } catch (error) {
    return { ok: false, code: "PROOF_CREDENTIAL_INVALID", message: error instanceof Error ? error.message : String(error) }
  }

  const computedSha = await sha256HexAsync(der)
  if (computedSha !== cred.public_key_sha256) {
    return {
      ok: false,
      code: "PROOF_CREDENTIAL_DIGEST_MISMATCH",
      message: `Credential "${cred.signer_id}" SPKI SHA-256 mismatch (declared ${cred.public_key_sha256.slice(0, 12)}, actual ${computedSha.slice(0, 12)})`,
    }
  }

  try {
    const algo = cred.alg === "ed25519"
      ? { name: "Ed25519" }
      : { name: "ECDSA", namedCurve: "P-256" }
    const cryptoKey = await globalThis.crypto.subtle.importKey("spki", der, algo, false, ["verify"])
    return { ok: true, cryptoKey, der, computedSha }
  } catch (error) {
    return {
      ok: false,
      code: "PROOF_CREDENTIAL_INVALID",
      message: `WebCrypto key import failed for "${cred.signer_id}": ${error instanceof Error ? error.message : String(error)}`,
    }
  }
}

/**
 * Pure WebCrypto verification of a `SignedStatementV2` (`ed25519`, `webauthn-es256`, `webcrypto-es256`).
 *
 * @param {Record<string, any>} statement
 * @param {{ cred: Record<string, any>, cryptoKey: CryptoKey }} resolved
 * @param {{ expectedTenantId?: string, expectedDomain?: string }} [options]
 */
export async function verifySignedStatementWebCrypto(statement, resolved, options = {}) {
  if (!statement || typeof statement !== "object" || statement.v !== 2) {
    return { ok: false, code: "PROOF_STATEMENT_INVALID", message: "Expected SignedStatementV2 (v === 2)" }
  }
  if (typeof statement.domain !== "string" || !DOMAIN_V2_RE.test(statement.domain)) {
    return { ok: false, code: "PROOF_STATEMENT_INVALID", message: "Invalid SignedStatementV2 domain" }
  }
  if (options.expectedDomain && statement.domain !== options.expectedDomain) {
    return { ok: false, code: "PROOF_STATEMENT_DOMAIN_MISMATCH", message: `Expected domain "${options.expectedDomain}", got "${statement.domain}"` }
  }
  if (options.expectedTenantId && statement.tenant_id !== options.expectedTenantId) {
    return { ok: false, code: "PROOF_STATEMENT_TENANT_MISMATCH", message: "Statement tenant_id does not match bundle tenant_id" }
  }
  if (!UUID_RE.test(String(statement.statement_id)) || typeof statement.signer_id !== "string" || !statement.signer_id) {
    return { ok: false, code: "PROOF_STATEMENT_INVALID", message: "Invalid statement_id or signer_id" }
  }
  if (statement.alg !== resolved.cred.alg) {
    return { ok: false, code: "PROOF_STATEMENT_ALG_MISMATCH", message: `Statement alg "${statement.alg}" != credential alg "${resolved.cred.alg}"` }
  }
  if (typeof statement.signature !== "string" || !SIG_64_RE.test(statement.signature)) {
    return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Invalid 64-byte base64url signature encoding" }
  }

  let sigBytes
  try {
    sigBytes = fromBase64Url(statement.signature)
    if (sigBytes.length !== 64) throw new TypeError("Signature must be 64 bytes")
  } catch {
    return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Malformed base64url signature" }
  }

  const signable = {
    v: 2,
    domain: statement.domain,
    tenant_id: statement.tenant_id,
    statement_id: statement.statement_id,
    signer_id: statement.signer_id,
    alg: statement.alg,
    body: statement.body,
  }
  const signingBytes = textEncoder.encode(`${signable.domain}\n${canonical(signable)}`)

  if (statement.alg === "ed25519") {
    const valid = await globalThis.crypto.subtle.verify("Ed25519", resolved.cryptoKey, sigBytes, signingBytes)
    if (!valid) {
      return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: `Ed25519 signature invalid on statement ${statement.statement_id}` }
    }
    return { ok: true, alg: "ed25519", signCount: null }
  }

  if (statement.alg === "webcrypto-es256") {
    const valid = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      resolved.cryptoKey,
      sigBytes,
      signingBytes,
    )
    if (!valid) {
      return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: `WebCrypto ES256 signature invalid on statement ${statement.statement_id}` }
    }
    return { ok: true, alg: "webcrypto-es256", signCount: null }
  }

  if (statement.alg === "webauthn-es256") {
    const proof = statement.auth_proof
    if (!proof || typeof proof !== "object" || proof.scheme !== "webauthn-es256") {
      return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Missing or invalid webauthn-es256 auth_proof" }
    }
    try {
      const enrolledOrigin = resolved.cred.webauthn_origin ?? resolved.cred.webauthnOrigin
      const enrolledCredId = resolved.cred.webauthn_credential_id ?? resolved.cred.webauthnCredentialId
      const { origin, rpId } = parseOrigin(enrolledOrigin)
      if (proof.origin !== origin || proof.credential_id !== enrolledCredId) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "WebAuthn origin or credential_id mismatch" }
      }
      const nonceBytes = fromBase64Url(proof.nonce)
      if (nonceBytes.length < 1 || nonceBytes.length > 64) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Invalid WebAuthn nonce" }
      }
      const challengeInput = concatBytes(
        textEncoder.encode(PASSKEY_CHALLENGE_DOMAIN),
        new Uint8Array([nonceBytes.length]),
        nonceBytes,
        signingBytes,
      )
      const expectedChallenge = toBase64Url(await sha256Bytes(challengeInput))

      const authData = fromBase64Url(proof.authenticator_data)
      if (authData.length !== 37) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Invalid WebAuthn authenticatorData length" }
      }
      const flags = authData[32]
      // UP (0x01) + UV (0x04) mandatory; AT/ED forbidden; BS (0x10) requires BE (0x08)
      if ((flags & 0x05) !== 0x05 || (flags & ~0x1d) !== 0 || ((flags & 0x10) !== 0 && (flags & 0x08) === 0)) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "WebAuthn UP/UV authenticator flags invalid" }
      }
      const expectedRpHash = await sha256Bytes(rpId)
      if (!bytesEqual(authData.subarray(0, 32), expectedRpHash)) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "WebAuthn RP ID hash mismatch" }
      }
      const signCount = (
        ((authData[33] << 24) >>> 0) +
        (authData[34] << 16) +
        (authData[35] << 8) +
        authData[36]
      ) >>> 0

      const clientBytes = fromBase64Url(proof.client_data_json)
      const clientData = JSON.parse(textDecoder.decode(clientBytes))
      if (
        !clientData || typeof clientData !== "object" ||
        clientData.type !== "webauthn.get" ||
        clientData.origin !== origin ||
        clientData.challenge !== expectedChallenge ||
        (Object.hasOwn(clientData, "crossOrigin") && clientData.crossOrigin !== false) ||
        Object.hasOwn(clientData, "topOrigin")
      ) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "WebAuthn clientDataJSON mismatch" }
      }

      const clientHash = await sha256Bytes(clientBytes)
      const assertionBytes = concatBytes(authData, clientHash)
      const valid = await globalThis.crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        resolved.cryptoKey,
        sigBytes,
        assertionBytes,
      )
      if (!valid) {
        return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: `WebAuthn ES256 signature invalid on statement ${statement.statement_id}` }
      }
      return { ok: true, alg: "webauthn-es256", signCount }
    } catch (error) {
      return {
        ok: false,
        code: "PROOF_STATEMENT_SIGNATURE_INVALID",
        message: error instanceof Error ? error.message : String(error),
      }
    }
  }

  return { ok: false, code: "PROOF_STATEMENT_INVALID", message: `Unsupported algorithm "${String(statement.alg)}"` }
}

/**
 * Pure WebCrypto verification of a legacy V1 Ed25519 SignedEvent.
 * @param {Record<string, any>} envelope
 * @param {{ cred: Record<string, any>, cryptoKey: CryptoKey }} resolved
 */
export async function verifyLegacyV1EventWebCrypto(envelope, resolved) {
  if (resolved.cred.alg !== "ed25519" || typeof envelope.signature !== "string" || !SIG_64_RE.test(envelope.signature)) {
    return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Invalid legacy V1 event signature format" }
  }
  const { signature, ...rest } = envelope
  const bytes = textEncoder.encode(`${LEGACY_V1_EVENT_DOMAIN}${canonical(rest)}`)
  const sigBytes = fromBase64Url(signature)
  const valid = await globalThis.crypto.subtle.verify("Ed25519", resolved.cryptoKey, sigBytes, bytes)
  if (!valid) {
    return { ok: false, code: "PROOF_STATEMENT_SIGNATURE_INVALID", message: "Legacy V1 Ed25519 signature invalid" }
  }
  return { ok: true, alg: "ed25519", signCount: null }
}

/**
 * Strip `pack_sha256`, `pack_signature`, and `pq_witness` from a compliance pack to compute
 * canonical payload digest. Notice `pq_required`, `pq_fingerprint`, and `pq_public_keys` STAY
 * INSIDE the canonical manifest so PQ binding is cryptographically sealed by `pack_sha256` and
 * `pack_signature`, preventing silent downgrade back to Ed25519-only!
 * @param {Record<string, any>} pack
 */
export function stripCompliancePackEnvelope(pack) {
  const { pack_sha256: _digest, pack_signature: _sig, pq_witness: _pqWitness, ...rest } = pack
  return rest
}

/**
 * Compute canonical `pack_sha256` over a compliance evidence pack (excluding `pack_sha256` and `pack_signature`).
 * @param {Record<string, any>} pack
 */
export async function computeCompliancePackSha256(pack) {
  return sha256HexAsync(canonical(stripCompliancePackEnvelope(pack)))
}

/**
 * Compute canonical `entry_hash = sha256(canonical(entry + prev_hash))` for a compliance chain entry.
 * Excludes only `entry_hash` itself so every entry field + `prev_hash` is cryptographically bound.
 * @param {Record<string, any>} entry
 */
export async function computeComplianceEntryHash(entry) {
  const { entry_hash: _entryHash, ...signableEntry } = entry
  return sha256HexAsync(canonical(signableEntry))
}

/**
 * Recursively scan a compliance entry value for leaked raw secrets or forbidden secret keys.
 * Skips cryptographic signature/auth_proof fields inside verified signed statement envelopes
 * so legitimate WebAuthn/Ed25519 blobs do not false-positive.
 *
 * @param {unknown} value
 * @param {string} pathLabel
 * @param {Array<{ path: string, reason: string }>} findings
 * @param {number} [depth]
 */
export function scanForRawSecrets(value, pathLabel, findings, depth = 0) {
  if (depth > 24 || findings.length >= 25) return
  if (typeof value === "string") {
    for (const pattern of RAW_SECRET_PATTERNS) {
      if (pattern.test(value)) {
        findings.push({ path: pathLabel, reason: "Detected raw credential or secret token value" })
        return
      }
    }
    return
  }
  if (!value || typeof value !== "object") return
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanForRawSecrets(value[i], `${pathLabel}[${i}]`, findings, depth + 1)
    }
    return
  }
  const obj = /** @type {Record<string, unknown>} */ (value)
  const isSignedStmt = obj.v === 2 && typeof obj.domain === "string" && typeof obj.signature === "string"
  for (const [key, item] of Object.entries(obj)) {
    const lowerKey = key.toLowerCase()
    if (FORBIDDEN_SECRET_KEYS.has(lowerKey)) {
      findings.push({ path: `${pathLabel}.${key}`, reason: `Forbidden raw secret field "${key}"` })
      continue
    }
    if (isSignedStmt && (key === "signature" || key === "auth_proof")) {
      continue
    }
    scanForRawSecrets(item, `${pathLabel}.${key}`, findings, depth + 1)
  }
}

/**
 * Verify ALL 5 (or 6 when PQ Triple-Witness co-signing is active) cryptographic & compliance
 * invariants of a `dayton.compliance-evidence-pack.v1` bundle with ZERO database access and
 * ZERO network access (100% pure WebCrypto in browser; full native FIPS 204/205 cryptographic
 * verification through the native callback supplied by mosler-verify).
 *
 * @param {Record<string, any> | string} packInput
 * @param {{
 *   requireSignature?: boolean,
 *   requirePqWitness?: boolean,
 *   expectedPqFingerprint?: string | null,
 *   expectedPqPublicKeys?: Record<string, any> | null,
 *   _nodeVerifyPqWitness?: ((signingBytes: Uint8Array, witness: Record<string, any>, pqPublicKeys: Record<string, any>, domain: string) => { verified: boolean, reason?: string }) | null,
 * }} [options]
 */
export async function verifyComplianceEvidencePack(packInput, options = {}) {
  const requireSignature = options.requireSignature !== false

  /** @type {Record<string, any> | null} */
  let pack = null
  if (typeof packInput === "string") {
    try {
      pack = JSON.parse(packInput)
    } catch {
      pack = null
    }
  } else if (packInput && typeof packInput === "object" && !Array.isArray(packInput)) {
    pack = packInput
  }

  /** @type {Array<{ id: string, name: string, ok: boolean, checked: number, status?: string, failures: Array<{ code: string, target: string, message: string }> }>} */
  const invariants = []
  /** @type {Array<{ invariant: string, code: string, target: string, message: string }>} */
  const allFailures = []

  /**
   * @param {string} id
   * @param {string} name
   */
  function startInvariant(id, name) {
    /** @type {{ id: string, name: string, ok: boolean, checked: number, status?: string, failures: Array<{ code: string, target: string, message: string }> }} */
    const rec = { id, name, ok: true, checked: 0, failures: [] }
    invariants.push(rec)
    return {
      rec,
      pass() {
        rec.checked += 1
      },
      fail(code, target, message) {
        rec.checked += 1
        rec.ok = false
        rec.failures.push({ code, target, message })
        allFailures.push({ invariant: id, code, target, message })
      },
    }
  }

  // COMP_1: Pack Schema, Canonical SHA-256 Digest & Ed25519 Exporter Signature
  const comp1 = startInvariant("COMP_1_PACK_INTEGRITY", "Compliance Pack Schema, Canonical SHA-256 & Ed25519 Signature")
  if (!pack || pack.schema !== COMPLIANCE_PACK_SCHEMA || !UUID_RE.test(String(pack.tenant_id)) || !UUID_RE.test(String(pack.pack_id))) {
    comp1.fail("COMPLIANCE_PACK_SCHEMA_INVALID", "pack", `Expected valid "${COMPLIANCE_PACK_SCHEMA}" pack with pack_id and tenant_id`)
    return {
      schema: COMPLIANCE_PACK_SCHEMA,
      ok: false,
      pack_id: pack?.pack_id ?? null,
      tenant_id: pack?.tenant_id ?? null,
      chain_head_hash: pack?.chain_head_hash ?? null,
      entry_count: 0,
      pq_verified: false,
      pqStatus: "failed",
      pq_status: "failed",
      pq_fingerprint: null,
      invariants,
      failures: allFailures,
      summary: { passed: 0, failed: 1, total: COMPLIANCE_INVARIANT_IDS.length },
    }
  }

  if (typeof pack.pack_sha256 !== "string" || !HEX_64.test(pack.pack_sha256)) {
    comp1.fail("COMPLIANCE_PACK_DIGEST_MISMATCH", "pack_sha256", "Missing or invalid pack_sha256")
  } else {
    const computedPackSha = await computeCompliancePackSha256(pack)
    if (computedPackSha !== pack.pack_sha256) {
      comp1.fail(
        "COMPLIANCE_PACK_DIGEST_MISMATCH",
        "pack_sha256",
        `Compliance pack SHA-256 mismatch (declared ${pack.pack_sha256.slice(0, 12)}, actual ${computedPackSha.slice(0, 12)})`,
      )
    } else {
      comp1.pass()
    }
  }

  // COMP_2: Signer Credential SPKI Fingerprints & WebCrypto Key Import
  const comp2 = startInvariant("COMP_2_SIGNER_KEY_BINDINGS", "Signer Credential SPKI Fingerprints & Key Types")
  /** @type {Map<string, { cred: Record<string, any>, cryptoKey: CryptoKey }>} */
  const credentialsById = new Map()
  const rawCreds = Array.isArray(pack.signer_credentials) ? pack.signer_credentials : []
  if (rawCreds.length === 0 && (requireSignature || pack.pack_signature)) {
    comp2.fail("COMPLIANCE_CREDENTIAL_INVALID", "signer_credentials", "Compliance pack contains no enrolled signer credentials")
  }
  for (const cred of rawCreds) {
    const res = await importAndVerifyCredential(cred)
    if (!res.ok) {
      comp2.fail(res.code ?? "COMPLIANCE_CREDENTIAL_INVALID", String(cred?.signer_id ?? "unknown"), res.message ?? "Invalid credential")
    } else if (res.cryptoKey) {
      if (credentialsById.has(cred.signer_id)) {
        comp2.fail("COMPLIANCE_CREDENTIAL_INVALID", String(cred.signer_id), `Duplicate signer_id "${String(cred.signer_id)}" in signer_credentials`)
        continue
      }
      credentialsById.set(cred.signer_id, { cred, cryptoKey: res.cryptoKey })
      comp2.pass()
    }
  }
  if (rawCreds.length === 0 && !requireSignature && !pack.pack_signature) {
    comp2.pass()
  }

  // Verify Ed25519 pack signature (mandatory by default)
  if (!pack.pack_signature) {
    if (requireSignature) {
      comp1.fail("COMPLIANCE_PACK_SIGNATURE_MISSING", "pack_signature", "Compliance evidence pack is missing required Ed25519 pack_signature")
    }
  } else {
    const sigStmt = pack.pack_signature
    const resolved = credentialsById.get(sigStmt?.signer_id)
    if (!resolved) {
      comp1.fail("COMPLIANCE_PACK_SIGNATURE_INVALID", "pack_signature", `Pack signer "${String(sigStmt?.signer_id)}" not enrolled in signer_credentials`)
    } else if (resolved.cred.alg !== "ed25519" || sigStmt?.alg !== "ed25519") {
      comp1.fail("COMPLIANCE_PACK_SIGNATURE_INVALID", "pack_signature", "Compliance pack exporter signature must use Ed25519")
    } else {
      const check = await verifySignedStatementWebCrypto(sigStmt, resolved, {
        expectedTenantId: pack.tenant_id,
        expectedDomain: COMPLIANCE_PACK_SIGN_DOMAIN,
      })
      if (!check.ok) {
        comp1.fail("COMPLIANCE_PACK_SIGNATURE_INVALID", "pack_signature", check.message ?? "Invalid Ed25519 pack signature")
      } else if (
        sigStmt?.body?.schema !== COMPLIANCE_PACK_SCHEMA ||
        sigStmt?.body?.pack_id !== pack.pack_id ||
        sigStmt?.body?.pack_sha256 !== pack.pack_sha256 ||
        sigStmt?.body?.chain_head_hash !== pack.chain_head_hash ||
        sigStmt?.body?.entry_count !== (Array.isArray(pack.entries) ? pack.entries.length : -1) ||
        (
          (pack.pq_required === true || sigStmt?.body?.pq_required !== undefined || sigStmt?.body?.pq_fingerprint !== undefined) &&
          (sigStmt?.body?.pq_required !== true || sigStmt?.body?.pq_fingerprint !== pack.pq_fingerprint)
        )
      ) {
        comp1.fail("COMPLIANCE_PACK_SIGNATURE_INVALID", "pack_signature", "Pack signature body does not match pack_id, pack_sha256, chain_head_hash, entry_count, or PQ binding")
      } else {
        comp1.pass()
      }
    }
  }

  // COMP_3: Hash-Chain Continuity (`prev_hash` -> `entry_hash = sha256(canonical(entry + prev_hash))`)
  const comp3 = startInvariant("COMP_3_HASH_CHAIN_CONTINUITY", "Evidence Hash-Chain Continuity & Preimage Recomputation")
  const entries = Array.isArray(pack.entries) ? pack.entries : null
  if (!entries) {
    comp3.fail("COMPLIANCE_CHAIN_INVALID", "entries", "Compliance pack entries must be an array")
  } else {
    let expectedPrev = COMPLIANCE_GENESIS_HASH
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]
      const target = `entry:seq:${String(entry?.seq ?? i + 1)}`
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        comp3.fail("COMPLIANCE_CHAIN_INVALID", target, "Compliance entry must be an object")
        continue
      }
      const expectedSeq = i + 1
      if (entry.seq !== expectedSeq) {
        comp3.fail("COMPLIANCE_CHAIN_SEQ_GAP", target, `Expected seq ${expectedSeq}, got ${String(entry.seq)}`)
      }
      if (!COMPLIANCE_KIND_SET.has(entry.kind)) {
        comp3.fail("COMPLIANCE_ENTRY_KIND_INVALID", target, `Unsupported compliance entry kind "${String(entry.kind)}"`)
      }
      if (!HEX_64.test(String(entry.prev_hash)) || entry.prev_hash !== expectedPrev) {
        comp3.fail(
          "COMPLIANCE_CHAIN_BROKEN",
          target,
          `Broken prev_hash link at seq ${expectedSeq} (expected ${expectedPrev.slice(0, 12)}, got ${String(entry.prev_hash).slice(0, 12)})`,
        )
      }
      if (!HEX_64.test(String(entry.payload_sha256))) {
        comp3.fail("COMPLIANCE_PAYLOAD_DIGEST_MISMATCH", target, "Missing or invalid entry payload_sha256")
      } else {
        const computedPayloadSha = await sha256HexAsync(canonical(entry.payload ?? {}))
        if (computedPayloadSha !== entry.payload_sha256) {
          comp3.fail(
            "COMPLIANCE_PAYLOAD_DIGEST_MISMATCH",
            target,
            `Payload SHA-256 mismatch at seq ${expectedSeq} (declared ${entry.payload_sha256.slice(0, 12)}, actual ${computedPayloadSha.slice(0, 12)})`,
          )
        }
      }
      if (!HEX_64.test(String(entry.entry_hash))) {
        comp3.fail("COMPLIANCE_ENTRY_HASH_MISMATCH", target, "Missing or invalid entry_hash")
        expectedPrev = COMPLIANCE_GENESIS_HASH
      } else {
        const computedEntryHash = await computeComplianceEntryHash(entry)
        if (computedEntryHash !== entry.entry_hash) {
          comp3.fail(
            "COMPLIANCE_ENTRY_HASH_MISMATCH",
            target,
            `Entry hash mismatch at seq ${expectedSeq} (declared ${entry.entry_hash.slice(0, 12)}, actual ${computedEntryHash.slice(0, 12)})`,
          )
        } else if (entry.prev_hash === expectedPrev && entry.seq === expectedSeq) {
          comp3.pass()
        }
        expectedPrev = entry.entry_hash
      }
    }
    const expectedHead = entries.length > 0 ? entries[entries.length - 1]?.entry_hash : COMPLIANCE_GENESIS_HASH
    if (typeof pack.chain_head_hash !== "string" || !HEX_64.test(pack.chain_head_hash) || pack.chain_head_hash !== expectedHead) {
      comp3.fail(
        "COMPLIANCE_CHAIN_HEAD_MISMATCH",
        "chain_head_hash",
        `chain_head_hash does not match final entry_hash (declared ${String(pack.chain_head_hash).slice(0, 12)}, expected ${String(expectedHead).slice(0, 12)})`,
      )
    } else {
      comp3.pass()
    }
  }

  // COMP_4: Zero-Knowledge Privacy Shield — Zero Raw Secrets / Redacted Receipts
  const comp4 = startInvariant("COMP_4_ZERO_RAW_SECRETS", "Zero-Knowledge Privacy Shield (Zero Raw Secrets Across All Entries)")
  const entryList = entries ?? []
  for (let i = 0; i < entryList.length; i++) {
    const entry = entryList[i]
    const target = `entry:seq:${String(entry?.seq ?? i + 1)}`
    /** @type {Array<{ path: string, reason: string }>} */
    const secretFindings = []
    scanForRawSecrets(entry, target, secretFindings)
    if (secretFindings.length > 0) {
      for (const finding of secretFindings) {
        comp4.fail("COMPLIANCE_RAW_SECRET_LEAKED", finding.path, finding.reason)
      }
    } else if (entry?.kind === "privacy_egress") {
      const p = entry.payload ?? {}
      if (!Number.isInteger(p.masked_count) || p.masked_count < 0 || !Number.isInteger(p.blocked_secret_count) || p.blocked_secret_count < 0) {
        comp4.fail("COMPLIANCE_PRIVACY_RECEIPT_INVALID", target, "privacy_egress receipt requires non-negative integer masked_count and blocked_secret_count")
      } else {
        comp4.pass()
      }
    } else {
      comp4.pass()
    }
  }
  if (entryList.length === 0) {
    comp4.pass()
  }

  // COMP_5: Cryptographic Attestations (Passkeys, White-Hat Closures, Ontology Provenance, Governance Audit)
  const comp5 = startInvariant("COMP_5_CRYPTOGRAPHIC_ATTESTATIONS", "Passkey Signatures, White-Hat Closure Certificates & Ontology Provenance")
  /** @type {Map<string, number>} */
  const observedPasskeyCounts = new Map()
  let attestationCount = 0

  for (let i = 0; i < entryList.length; i++) {
    const entry = entryList[i]
    const target = `entry:seq:${String(entry?.seq ?? i + 1)}`
    const p = entry?.payload ?? {}

    if (entry?.kind === "passkey_approval") {
      attestationCount += 1
      const stmt = p.signed_statement
      const resolved = credentialsById.get(stmt?.signer_id)
      if (!stmt || !resolved) {
        comp5.fail("COMPLIANCE_PASSKEY_SIGNER_NOT_ENROLLED", target, `Passkey signer "${String(stmt?.signer_id)}" not enrolled in signer_credentials`)
        continue
      }
      if (stmt.alg !== "webauthn-es256" || resolved.cred.alg !== "webauthn-es256") {
        comp5.fail("COMPLIANCE_PASSKEY_ALG_INVALID", target, "passkey_approval entry must carry a webauthn-es256 signed_statement")
        continue
      }
      const res = await verifySignedStatementWebCrypto(stmt, resolved, { expectedTenantId: pack.tenant_id })
      if (!res.ok) {
        comp5.fail(res.code ?? "COMPLIANCE_PASSKEY_SIGNATURE_INVALID", target, res.message ?? "Invalid WebAuthn Passkey approval signature")
        continue
      }
      if (typeof res.signCount === "number") {
        const initCount = Number(resolved.cred.webauthn_initial_sign_count ?? 0)
        const prev = observedPasskeyCounts.get(stmt.signer_id)
        if (res.signCount < initCount) {
          comp5.fail("COMPLIANCE_PASSKEY_COUNTER_REGRESSION", target, `Passkey sign_count (${res.signCount}) below initial count (${initCount})`)
          continue
        }
        if (prev !== undefined && !((prev === 0 && res.signCount === 0) || res.signCount > prev)) {
          comp5.fail("COMPLIANCE_PASSKEY_COUNTER_REGRESSION", target, `Passkey sign_count regressed (${prev} -> ${res.signCount})`)
          continue
        }
        observedPasskeyCounts.set(stmt.signer_id, res.signCount)
      }
      comp5.pass()
    } else if (entry?.kind === "cyber_closure") {
      attestationCount += 1
      let ok = true
      if (p.signed_statement) {
        const resolved = credentialsById.get(p.signed_statement?.signer_id)
        if (!resolved) {
          comp5.fail("COMPLIANCE_CYBER_SIGNER_NOT_ENROLLED", target, `Cyber closure signer "${String(p.signed_statement?.signer_id)}" not enrolled`)
          ok = false
        } else {
          const res = await verifySignedStatementWebCrypto(p.signed_statement, resolved, { expectedTenantId: pack.tenant_id })
          if (!res.ok) {
            comp5.fail(res.code ?? "COMPLIANCE_CYBER_SIGNATURE_INVALID", target, res.message ?? "Invalid cyber closure signature")
            ok = false
          }
        }
      }
      if (p.certificate_sha256 !== undefined && !HEX_64.test(String(p.certificate_sha256))) {
        comp5.fail("COMPLIANCE_CYBER_DIGEST_INVALID", target, "Invalid cyber_closure certificate_sha256")
        ok = false
      }
      if (p.posture_sha256 !== undefined && !HEX_64.test(String(p.posture_sha256))) {
        comp5.fail("COMPLIANCE_CYBER_DIGEST_INVALID", target, "Invalid passive exposure posture_sha256")
        ok = false
      }
      if (ok) comp5.pass()
    } else if (entry?.kind === "ontology_provenance") {
      attestationCount += 1
      const hasValidSourceSha = HEX_64.test(String(p.source_sha256))
      const hasValidProvHash = p.provenance_hash === undefined || HEX_64.test(String(p.provenance_hash))
      const validSpan =
        (p.byte_start === undefined && p.byte_end === undefined) ||
        (Number.isInteger(p.byte_start) && Number.isInteger(p.byte_end) && p.byte_start >= 0 && p.byte_end >= p.byte_start)
      if (!hasValidSourceSha || !hasValidProvHash || !validSpan) {
        comp5.fail("COMPLIANCE_ONTOLOGY_PROVENANCE_INVALID", target, "Ontology provenance entry requires valid source_sha256, provenance_hash, and byte span")
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "governance_audit") {
      attestationCount += 1
      const seq = Number(p.audit_seq)
      if (
        !Number.isSafeInteger(seq) || seq < 1 ||
        typeof p.action !== "string" || !p.action ||
        typeof p.subject !== "string" || !p.subject ||
        !HEX_64.test(String(p.payload_sha256)) ||
        !HEX_64.test(String(p.audit_prev_hash)) ||
        !HEX_64.test(String(p.audit_entry_hash))
      ) {
        comp5.fail("COMPLIANCE_AUDIT_CHAIN_INVALID", target, "governance_audit entry requires valid audit_seq, action, subject, payload_sha256, audit_prev_hash, and audit_entry_hash")
      } else {
        const preimage = `${p.audit_prev_hash}\n${seq}\n${p.action}\n${p.subject}\n${p.payload_sha256}`
        const computedAuditHash = await sha256HexAsync(preimage)
        if (computedAuditHash !== p.audit_entry_hash) {
          comp5.fail(
            "COMPLIANCE_AUDIT_CHAIN_HASH_MISMATCH",
            target,
            `Embedded audit_chain entry_hash mismatch at seq ${seq} (declared ${p.audit_entry_hash.slice(0, 12)}, actual ${computedAuditHash.slice(0, 12)})`,
          )
        } else {
          comp5.pass()
        }
      }
    } else if (entry?.kind === "policy_comparison") {
      attestationCount += 1
      const conflictCount = Number(p.conflict_count)
      if (
        typeof p.comparison_id !== "string" || !p.comparison_id ||
        typeof p.doc_a_title !== "string" || !p.doc_a_title ||
        typeof p.doc_b_title !== "string" || !p.doc_b_title ||
        !Number.isInteger(conflictCount) || conflictCount < 0 ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_POLICY_COMPARISON_INVALID",
          target,
          "policy_comparison entry requires comparison_id, doc_a_title, doc_b_title, non-negative conflict_count, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "tenant_sop") {
      attestationCount += 1
      const validStatus = ["active", "draft", "archived"].includes(String(p.status ?? ""))
      if (
        typeof p.sop_id !== "string" || !p.sop_id ||
        typeof p.domain_id !== "string" || !p.domain_id ||
        !validStatus ||
        typeof p.requires_passkey !== "boolean" ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_TENANT_SOP_INVALID",
          target,
          "tenant_sop entry requires sop_id, domain_id, valid status, boolean requires_passkey, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "bec_readiness_check") {
      attestationCount += 1
      const riskScore = Number(p.score ?? p.risk_score)
      const validRisk = ["critical", "high", "elevated", "medium", "low", "clear"].includes(String(p.risk_level ?? ""))
      const domainClean =
        typeof p.suspected_domain === "string" &&
        p.suspected_domain.length > 0 &&
        !/[@\s]/u.test(p.suspected_domain)
      if (
        typeof p.check_id !== "string" || !p.check_id ||
        !domainClean ||
        !validRisk ||
        !Number.isInteger(riskScore) || riskScore < 0 || riskScore > 100 ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_BEC_READINESS_INVALID",
          target,
          "bec_readiness_check entry requires check_id, PII-free suspected_domain, valid risk_level, 0..100 score, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "roe_scope_signed") {
      attestationCount += 1
      let ok = true
      const domainCount = Number(p.approved_domain_count)
      if (
        typeof p.authorization_id !== "string" || !p.authorization_id ||
        !Number.isInteger(domainCount) || domainCount < 0 ||
        typeof p.signer_id !== "string" || !p.signer_id ||
        typeof p.valid_until !== "string" || !p.valid_until ||
        !HEX_64.test(String(p.statement_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_ROE_SCOPE_INVALID",
          target,
          "roe_scope_signed entry requires authorization_id, approved_domain_count, signer_id, valid_until, and valid statement_sha256",
        )
        ok = false
      }
      if (p.signed_statement) {
        const stmt = p.signed_statement
        const resolved = credentialsById.get(stmt?.signer_id)
        if (!resolved) {
          comp5.fail(
            "COMPLIANCE_ROE_SCOPE_SIGNER_NOT_ENROLLED",
            target,
            `ROE scope signer "${String(stmt?.signer_id)}" not enrolled in signer_credentials`,
          )
          ok = false
        } else {
          const res = await verifySignedStatementWebCrypto(stmt, resolved, { expectedTenantId: pack.tenant_id })
          if (!res.ok) {
            comp5.fail(
              res.code ?? "COMPLIANCE_ROE_SCOPE_SIGNATURE_INVALID",
              target,
              res.message ?? "Invalid ROE scope authorization signature",
            )
            ok = false
          } else if (res.alg === "webauthn-es256" && typeof res.signCount === "number") {
            const initCount = Number(resolved.cred.webauthn_initial_sign_count ?? 0)
            const prev = observedPasskeyCounts.get(stmt.signer_id)
            if (res.signCount < initCount) {
              comp5.fail("COMPLIANCE_PASSKEY_COUNTER_REGRESSION", target, `Passkey sign_count (${res.signCount}) below initial count (${initCount})`)
              ok = false
            } else if (prev !== undefined && !((prev === 0 && res.signCount === 0) || res.signCount > prev)) {
              comp5.fail("COMPLIANCE_PASSKEY_COUNTER_REGRESSION", target, `Passkey sign_count regressed (${prev} -> ${res.signCount})`)
              ok = false
            } else {
              observedPasskeyCounts.set(stmt.signer_id, res.signCount)
            }
          }
        }
      }
      if (ok) comp5.pass()
    } else if (entry?.kind === "tabletop_drill") {
      attestationCount += 1
      const score = Number(p.readiness_score)
      const passed = Number(p.controls_passed)
      const total = Number(p.controls_total)
      const gaps = Number(p.gap_count)
      const validGrade = ["A", "B", "C", "D", "F"].includes(String(p.grade ?? ""))
      if (
        typeof p.drill_id !== "string" || !p.drill_id ||
        typeof p.scenario_id !== "string" || !p.scenario_id ||
        !Number.isInteger(score) || score < 0 || score > 100 ||
        !validGrade ||
        !Number.isInteger(passed) || passed < 0 ||
        !Number.isInteger(total) || total < 0 || passed > total ||
        !Number.isInteger(gaps) || gaps < 0 ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_TABLETOP_DRILL_INVALID",
          target,
          "tabletop_drill entry requires drill_id, scenario_id, 0..100 readiness_score, A-F grade, valid controls_passed/total, non-negative gap_count, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "connector_delivery") {
      attestationCount += 1
      const masked = Number(p.masked_count)
      const blocked = Number(p.blocked_secret_count)
      const validSource = ["webhook", "manual_test"].includes(String(p.source_kind ?? ""))
      const validStatus = ["accepted", "rejected", "failed"].includes(String(p.status ?? ""))
      if (
        typeof p.delivery_id !== "string" || !p.delivery_id ||
        typeof p.slug !== "string" || !/^[a-z][a-z0-9-]{1,63}$/u.test(p.slug) ||
        !validSource ||
        typeof p.verified_signature !== "boolean" ||
        !validStatus ||
        !Number.isInteger(masked) || masked < 0 ||
        !Number.isInteger(blocked) || blocked < 0 ||
        !HEX_64.test(String(p.payload_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_CONNECTOR_DELIVERY_INVALID",
          target,
          "connector_delivery entry requires delivery_id, valid slug, source_kind, verified_signature boolean, status, non-negative privacy counts, and valid payload_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "research_brief") {
      attestationCount += 1
      const extCount = Number(p.external_source_count)
      const intCount = Number(p.internal_citation_count)
      const masked = Number(p.egress_masked_count ?? 0)
      const blocked = Number(p.egress_blocked_secret_count ?? 0)
      const validMode = ["exa_live", "vault_synthesis"].includes(String(p.provider_mode ?? ""))
      if (
        typeof p.brief_id !== "string" || !p.brief_id ||
        typeof p.domain_id !== "string" || !p.domain_id ||
        !validMode ||
        typeof p.query_scrubbed !== "string" || !p.query_scrubbed.trim() ||
        !Number.isInteger(extCount) || extCount < 0 ||
        !Number.isInteger(intCount) || intCount < 0 ||
        !Number.isInteger(masked) || masked < 0 ||
        !Number.isInteger(blocked) || blocked < 0 ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_RESEARCH_BRIEF_INVALID",
          target,
          "research_brief entry requires brief_id, domain_id, valid provider_mode, non-empty query_scrubbed, non-negative source/citation/privacy counts, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    } else if (entry?.kind === "questionnaire_pack") {
      attestationCount += 1
      const totalQ = Number(p.total_questions)
      const verifiedQ = Number(p.verified_count)
      const partialQ = Number(p.partial_count)
      const gapQ = Number(p.gap_count)
      const readinessPct = Number(p.readiness_pct)
      const validStatus = ["draft", "reviewed", "exported"].includes(String(p.status ?? ""))
      if (
        typeof p.questionnaire_id !== "string" || !p.questionnaire_id ||
        typeof p.domain_id !== "string" || !p.domain_id ||
        !validStatus ||
        !Number.isInteger(totalQ) || totalQ < 0 ||
        !Number.isInteger(verifiedQ) || verifiedQ < 0 ||
        !Number.isInteger(partialQ) || partialQ < 0 ||
        !Number.isInteger(gapQ) || gapQ < 0 ||
        !Number.isInteger(readinessPct) || readinessPct < 0 || readinessPct > 100 ||
        !HEX_64.test(String(p.content_sha256))
      ) {
        comp5.fail(
          "COMPLIANCE_QUESTIONNAIRE_PACK_INVALID",
          target,
          "questionnaire_pack entry requires questionnaire_id, domain_id, valid status, non-negative question counts, 0..100 readiness_pct, and valid content_sha256",
        )
      } else {
        comp5.pass()
      }
    }
  }
  if (attestationCount === 0) {
    comp5.pass()
  }

  // COMP_6 (Post-Quantum Triple-Witness Co-Signature):
  // Enforced fail-closed whenever the signed manifest binds `pq_public_keys`/`pq_fingerprint`/`pq_required`,
  // `pq_witness` is present, or caller pins `requirePqWitness` / `expectedPqFingerprint` / `expectedPqPublicKeys`.
  // In pure browser WebCrypto (when `_nodeVerifyPqWitness` is absent), NEVER reports `pq_verified = true` —
  // validates digest bindings, DER SPKI OIDs, dual-hash fingerprint, anti-strip presence, and rejects
  // malformed/all-A/zeroed PQ signature blobs, then honestly reports `pqStatus: "requires_native_cli_verifier"`.
  const sigBodyDeclaresPq = Boolean(
    pack.pack_signature?.body?.pq_required !== undefined ||
    pack.pack_signature?.body?.pq_fingerprint !== undefined,
  )
  const manifestDeclaresPq = Boolean(
    pack.pq_required !== undefined ||
    pack.pq_fingerprint !== undefined ||
    pack.pq_public_keys !== undefined ||
    sigBodyDeclaresPq,
  )
  const shouldVerifyPq = Boolean(
    manifestDeclaresPq ||
    pack.pq_witness !== undefined ||
    options.requirePqWitness === true ||
    options.expectedPqFingerprint ||
    options.expectedPqPublicKeys,
  )

  let pqVerified = false
  /** @type {"not_present" | "verified" | "requires_native_cli_verifier" | "failed"} */
  let pqStatus = "not_present"
  /** @type {string | null} */
  let pqNotice = null
  /** @type {string | null} */
  let pqFingerprint = null

  if (shouldVerifyPq) {
    const comp6 = startInvariant(
      "COMP_6_POST_QUANTUM_TRIPLE_WITNESS",
      "Post-Quantum Triple-Witness Co-Signature (Ed25519 || ML-DSA-87 || SLH-DSA)",
    )
    pqStatus = "failed"
    if (
      pack.pq_required !== true ||
      typeof pack.pq_fingerprint !== "string" ||
      !pack.pq_public_keys ||
      typeof pack.pq_public_keys !== "object" ||
      Array.isArray(pack.pq_public_keys)
    ) {
      comp6.fail(
        "COMPLIANCE_PQ_MANIFEST_UNBOUND",
        "pq_public_keys",
        "Compliance pack manifest must cryptographically bind pq_required: true, pq_fingerprint, and pq_public_keys.",
      )
    } else if (!pack.pq_witness || typeof pack.pq_witness !== "object" || Array.isArray(pack.pq_witness)) {
      comp6.fail(
        "COMPLIANCE_PQ_WITNESS_MISSING",
        "pq_witness",
        "Post-quantum Triple-Witness co-signature is required by the signed compliance manifest but was stripped or is missing.",
      )
    } else {
      const pqKeyCheck = await verifyPqPublicKeysWebCrypto(pack.pq_public_keys)
      if (!pqKeyCheck.ok || !pqKeyCheck.fingerprint) {
        comp6.fail(
          pqKeyCheck.code === "PQ_FINGERPRINT_MISMATCH" ? "COMPLIANCE_PQ_FINGERPRINT_MISMATCH" : "COMPLIANCE_PQ_KEYS_INVALID",
          "pq_public_keys",
          pqKeyCheck.message ?? "Invalid PQ public key bundle in compliance pack.",
        )
      } else {
        pqFingerprint = pqKeyCheck.fingerprint
        let pinnedKeysCheck = null
        if (options.expectedPqPublicKeys) {
          pinnedKeysCheck = await verifyPqPublicKeysWebCrypto(options.expectedPqPublicKeys)
          if (!pinnedKeysCheck.ok || !pinnedKeysCheck.fingerprint) {
            comp6.fail("COMPLIANCE_PQ_KEYS_INVALID", "expectedPqPublicKeys", pinnedKeysCheck.message ?? "Invalid pinned expectedPqPublicKeys.")
          }
        }
        if (comp6.rec.ok) {
          if (pack.pq_fingerprint !== pqFingerprint) {
            comp6.fail(
              "COMPLIANCE_PQ_FINGERPRINT_MISMATCH",
              "pq_fingerprint",
              "Declared manifest pq_fingerprint does not match recomputed DER SPKI dual-hash fingerprint.",
            )
          } else if (options.expectedPqFingerprint && pqFingerprint !== options.expectedPqFingerprint) {
            comp6.fail(
              "COMPLIANCE_PQ_FINGERPRINT_MISMATCH",
              "pq_public_keys",
              "Compliance pack PQ key fingerprint does not match expected pinned fingerprint.",
            )
          } else if (pinnedKeysCheck?.fingerprint && pqFingerprint !== pinnedKeysCheck.fingerprint) {
            comp6.fail(
              "COMPLIANCE_PQ_FINGERPRINT_MISMATCH",
              "pq_public_keys",
              "Compliance pack pq_public_keys do not match expected pinned PQ public keys.",
            )
          } else if (
            pack.pq_witness.scheme !== "triple-witness-v1" &&
            pack.pq_witness.scheme !== "triple-witness-256s-v1"
          ) {
            comp6.fail("COMPLIANCE_PQ_WITNESS_INVALID", "pq_witness.scheme", `Unsupported PQ witness scheme "${String(pack.pq_witness.scheme)}".`)
          } else if (pack.pq_witness.domain !== COMPLIANCE_PACK_PQ_DOMAIN) {
            comp6.fail("COMPLIANCE_PQ_WITNESS_INVALID", "pq_witness.domain", `Unexpected PQ witness domain "${String(pack.pq_witness.domain)}".`)
          } else if (pack.pq_witness.keyFingerprint !== undefined && pack.pq_witness.keyFingerprint !== pqFingerprint) {
            comp6.fail("COMPLIANCE_PQ_FINGERPRINT_MISMATCH", "pq_witness.keyFingerprint", "pq_witness.keyFingerprint disagrees with manifest pq_fingerprint.")
          } else {
            const signingBytes = buildCompliancePackPqSigningBytes(pack)
            const expectedDual = await dualHashAsync(signingBytes)
            const is256s = pack.pq_witness.scheme === "triple-witness-256s-v1"
            const slhSlot = is256s ? "slh_dsa_shake_256s" : "slh_dsa_shake_256f"
            const sigs = pack.pq_witness.signatures
            if (
              pack.pq_witness.digest?.sha256 !== expectedDual.sha256 ||
              pack.pq_witness.digest?.sha3_256 !== expectedDual.sha3_256
            ) {
              comp6.fail(
                "COMPLIANCE_PQ_DIGEST_MISMATCH",
                "pq_witness.digest",
                "pq_witness SHA-256 / SHA3-256 dual-hash digest does not match compliance manifest preimage.",
              )
            } else if (
              !sigs ||
              typeof sigs !== "object" ||
              Array.isArray(sigs) ||
              !validatePqSignatureBlobWebCrypto(sigs.ed25519, "ed25519") ||
              !validatePqSignatureBlobWebCrypto(sigs.ml_dsa_87, "ml_dsa_87") ||
              !validatePqSignatureBlobWebCrypto(sigs[slhSlot], slhSlot)
            ) {
              comp6.fail(
                "COMPLIANCE_PQ_SIGNATURE_MALFORMED",
                "pq_witness.signatures",
                "pq_witness contains malformed, wrong-length, zeroed, all-same-byte, or degenerate signature bytes.",
              )
            } else if (typeof options._nodeVerifyPqWitness === "function") {
              try {
                const verifyKeys = options.expectedPqPublicKeys ?? pack.pq_public_keys
                const pqRes = options._nodeVerifyPqWitness(
                  signingBytes,
                  pack.pq_witness,
                  verifyKeys,
                  COMPLIANCE_PACK_PQ_DOMAIN,
                )
                if (!pqRes?.verified) {
                  comp6.fail(
                    "COMPLIANCE_PQ_SIGNATURE_INVALID",
                    "pq_witness",
                    `Post-quantum Triple-Witness cryptographic verification failed (${String(pqRes?.reason ?? "invalid")}).`,
                  )
                } else {
                  pqVerified = true
                  pqStatus = "verified"
                  comp6.pass()
                }
              } catch (err) {
                comp6.fail(
                  "COMPLIANCE_PQ_SIGNATURE_INVALID",
                  "pq_witness",
                  err instanceof Error ? err.message : "Post-quantum Triple-Witness cryptographic verification error.",
                )
              }
            } else {
              // Pure browser WebCrypto: NEVER mark pq_verified = true!
              pqVerified = false
              pqStatus = "requires_native_cli_verifier"
              pqNotice = PQ_REQUIRES_NATIVE_CLI_NOTICE
              comp6.rec.status = "requires_native_cli_verifier"
              comp6.pass()
            }
          }
        }
      }
    }
  }

  const passedCount = invariants.filter((inv) => inv.ok).length
  const failedCount = invariants.length - passedCount
  return {
    schema: COMPLIANCE_PACK_SCHEMA,
    ok: failedCount === 0,
    pack_id: pack.pack_id,
    tenant_id: pack.tenant_id,
    chain_head_hash: pack.chain_head_hash ?? null,
    entry_count: entryList.length,
    pq_verified: pqVerified,
    pqStatus,
    pq_status: pqStatus,
    pq_fingerprint: pqFingerprint,
    ...(pqNotice ? { pqNotice } : {}),
    invariants,
    failures: allFailures,
    summary: {
      passed: passedCount,
      failed: failedCount,
      total: invariants.length,
    },
  }
}
