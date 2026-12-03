# Mosler Tight Core v1.0

This document describes the encodings and verification decisions implemented by the JavaScript modules. In the formulas, `||` concatenates bytes, offsets start at zero, ranges exclude their upper bound, and strings are UTF-8 unless specified. In domain strings, `\0` is one NUL byte and `\n` one LF byte.

- `LP(x)` is the four-byte unsigned big-endian **byte length** of `x` followed by `x`.
- `D(x)` is the 64 raw bytes `SHA-256(x) || SHA3-256(x)`. The text form is two 64-character lowercase hex strings separated by a literal colon. Hashing the 129-byte text and hashing the 64-byte binary representation give different results.
- For JSON data, canonicalization recursively sorts object keys using JavaScript's default string sort, preserves array order, uses JSON string escaping and emits no formatting whitespace. Use ordinary JSON values for interchange. Merkle canonicalization rejects nonfinite numbers and bigint and encodes nested byte arrays as unpadded base64url. VCR canonicalization maps nonfinite numbers to null and uses standard base64 for nested byte arrays. At the payload boundary, a byte array is passed through directly.

## Hybrid KEM and signatures

X-Wing implements `draft-connolly-cfrg-xwing-kem-11`, KEM ID `0x647a`. The raw encodings carry no algorithm ID, length fields or ASN.1 wrapper. The implementation imports the component keys into OpenSSL. [Hybrid implementation](src/hybrid-pqc.mjs) · [CFRG draft, §5 and Appendix C](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html)

| Value | Byte layout |
|---|---|
| Decapsulation key | 32 random seed bytes. SHAKE256(seed, 96 bytes) supplies the ML-KEM seed at [0,64) and X25519 private input at [64,96). |
| Public key | [0,1184) raw ML-KEM-768 public key, [1184,1216) raw recipient X25519 public key. |
| Encapsulation | [0,1088) ML-KEM ciphertext, [1088,1120) ephemeral X25519 public key. |
| Shared secret | SHA3-256 of `ss_M || ss_X || ct_X || pk_X || label`. Each of the first four inputs is 32 bytes. The six label bytes are hex `5c2e2f2f5e5c`. |

Encapsulation rejects a low-order recipient X25519 key. During decapsulation the §5.5 path substitutes 32 zero bytes for the X25519 contribution when OpenSSL signals the handled derivation errors. It still executes the combiner. Incorrect encapsulation length is an error. The function can use the raw seed or an expanded private key. Trust in the recipient public key and peer authentication belong to the enclosing protocol.

| Algorithm | OID | Public key bytes (raw / DER SPKI) |
|---|---|---:|
| X25519 | 1.3.101.110 | 32 / 44 |
| ML-KEM-768 | 2.16.840.1.101.3.4.4.2 | 1,184 / 1,206 |
| Ed25519 | 1.3.101.112 | 32 / 44 |
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | 2,592 / 2,614 |
| SLH-DSA-SHAKE-256f | 2.16.840.1.101.3.4.3.31 | 64 / 82 |
| SLH-DSA-SHAKE-256s | 2.16.840.1.101.3.4.3.30 | 64 / 82 |

The general `triple-witness-v1` signs `LP(domain) || LP(D(payload))` separately with Ed25519, ML-DSA-87 and SLH-DSA-SHAKE-256f. Default domain is `aculeus.dayton.triple_witness.v1`. Signatures are unpadded base64url in slots `ed25519`, `ml_dsa_87`, `slh_dsa_shake_256f`. The fingerprint is the text form of `D(edSPKI || mlSPKI || slhSPKI)` using DER bytes. Verification recomputes the digest and fingerprint, checks the expected domain and key types, and requires all three signatures.

## Dual-AEAD v2

A master key of at least 32 bytes and a fresh 32-byte random salt feed HKDF-SHA3-256 with ASCII info `aculeus-dual-aead-cascade-v2`. The 88 output bytes supply AES key [0,32), AES nonce [32,44), ChaCha key [44,76), ChaCha nonce [76,88). Neither nonce is serialized. Both layers use the exact AAD `0x02 || salt || callerAAD`. Caller AAD defaults to empty.

1. Encrypt the plaintext using AES-256-GCM. Append its 16-byte tag to its ciphertext.
2. Encrypt this entire inner frame using ChaCha20-Poly1305. For a plaintext of length N, serialize version [0,1), salt [1,33), outer ciphertext [33,49+N), and 16-byte outer tag [49+N,65+N).
3. On open, require version `0x02` and at least 65 bytes, derive both keys, authenticate and open the outer frame, then authenticate and open the inner frame. Only the final plaintext is returned. The caller must supply the same external AAD.

## Merkle-Tree Post-Quantum Receipts

The schema is `mosler-mtr/v1`. A turn payload is raw bytes, UTF-8 text or the UTF-8 canonical JSON of an object. Opening a commitment, checking membership and authenticating the root are independent operations. [Merkle implementation](src/merkle-receipt.mjs)

**Local openings.** With a secret vault seed of at least 32 bytes, derive a 32-byte salt by HMAC-SHA3-256 over `LP("mosler-mtr/v1:local-opening-salt") || LP(runId) || u64be(seq) || LP(taggedSlot)`. The nonempty string slot `x` encodes as `s:x`, a numeric slot as `n:` plus its decimal representation. Integers must be nonnegative JavaScript safe integers. The run ID must be nonempty. The commitment is `D(LP(salt) || LP(valueBytes))`. Equal values at the same coordinates under the same seed have equal commitments. Retain the seed and coordinates locally.

**Tree.** The leaf hash is `D(0x00 || leafBytes)`. A digest object contributes its canonical 129-byte text, a string its UTF-8 representation, and a buffer its bytes. A parent is `D(0x01 || leftRaw64 || rightRaw64)`. Preserve input order. Promote an unpaired last node unchanged. A singleton root is its leaf hash. An empty tree is rejected.

**Proof.** `getProof(index)` emits `{schema,index,leafCount,leafHash,root,steps}`. Each step carries a sibling digest as text and its `position` (`left` or `right`). Verification derives the required sequence of positions from index and width. At each level use the previous node for an odd index or the following node for a paired even index, then halve the index (floor) and width (ceil). Promotion consumes no step. The recomputed hash must equal the expected root. Authenticate the count as well as the root when applying proof bounds.

**Fast turn.** Domain `mosler-mtr/v1:fast-turn-receipt`. The signed JSON object contains `schema`, `kind: "fast-turn-receipt"`, `domain`, `payloadDigest` (text form) and `signerKeys` (Ed25519 and ML-DSA-87 public PEMs and the dual fingerprint of those DER SPKIs, in order). Both families sign `LP(domain) || LP(D(canonicalBytes))`. The returned receipt carries the payload digest object, canonical base64url signatures and signature sizes.

**Root anchor.** Domain `mosler-mtr/v1:merkle-root-anchor`. Sign the same length-prefixed frame over the canonical JSON of `{schema,root,leafCount,signerKeys}`, adding `metadata` when non-null. The key object includes `ed25519PublicPem`, `mlDsa87PublicPem`, `slhDsaAlgorithm`, `slhDsaPublicPem` and the three-key fingerprint. Signature slots are `ed25519`, `ml_dsa_87` and `slh_dsa`. The default root key generator uses 256s. Both 256s and 256f are supported. Pin the expected signer independently. A self-contained valid anchor authenticates a root under its enclosed keys. A proof alone establishes neither authorship nor completeness of the underlying event log.

### Browser interoperability vector

For leaves `["a","b","c"]` the zero-based index 2 has one left sibling in its proof. The first level promotes the leaf unchanged. The next level combines the two-leaf subtree on the left with the promoted leaf on the right. This example checks that structure against the expected root using only the browser-compatible module. It is an inclusion calculation for this vector. Use the signed anchor to authenticate the expected root and count in a protocol.

```js
import { concatBytes, dualHashAsync } from './src/verifier/webcrypto.mjs'

const leaf = await dualHashAsync(Uint8Array.of(0x00, 0x63)) // prefix and UTF-8 "c"
const sibling = '3a1b04dc337c52de42fea494e0d0e9d2dbff423fab70eac5c605b9ca7de18417' +
  ':0404b8384a628f48c3c629dd5f1412732874d8c4a653b0d5e6a96aebb37af08c'
const raw = digest => Uint8Array.from(digest.replace(':', '').match(/../g), byte => parseInt(byte, 16))
const root = await dualHashAsync(concatBytes(Uint8Array.of(0x01), raw(sibling), raw(leaf.combined)))
const expected = 'bed73e4d84c11bb74ec419164e954320866d754238bfec060eb17014be740c3b' +
  ':afa59b34f273949422df218f237e0789598ceddaf5f212964b60cd902281cd5d'
if (root.combined !== expected) throw new Error('Merkle root mismatch')
```

## Verifiable Compliance Receipts

The builder emits `mosler.vcr.receipt.v1`. The verifier also reads legacy `zef.vcr.receipt.v1`. The `receiptDigest` is SHA-256 in lowercase hex over the UTF-8 prefix `mosler-vcr:receipt:v1\0` and canonical receipt without `receiptDigest` or `pq_witness`. The legacy prefix is `zef-vcr:receipt:v1\0`. This digest can be recomputed by anyone. [Receipt builder and verifier](src/vcr/receipt.mjs) · [VCR exports](src/vcr/index.mjs)

| Tier | Evidence and interpretation |
|---|---|
| `cryptographically_proven` | Recompute chain links and head, validate the deterministic predicate summary and bounds, verify signatures on observer commitments against supplied keys. Checked counters still depend on their producer. |
| `hardware_attested` | Verify the supplied TEE receipts and RA-TLS quotes against the caller's policy. A successful empty tier records no hardware observation. |
| `empirically_estimated` | Includes model scores, uplift and analytical circuit estimates. A consistent cost model or record-coverage statement does not establish execution of a zero-knowledge prover. |

- **Commitments.** VCR uses `SHA-256(salt || payload)` and `SHA3-256(salt || payload)`. Its deterministic HMAC-SHA3-256 object scope is UTF-8 `mosler-commit-salt/v1|runId|seq|slot`, with text substitution and no escaping. Use unambiguous scope values. The secret-set tree uses sorted, deduplicated leaf hashes, `SHA-256(0x00 || salt || secret)`, and `SHA-256(0x01 || leftRaw32 || rightRaw32)`. Duplicate the last hash at odd widths. The empty root hashes UTF-8 `zef-vcr:empty-merkle:v1`. Its companion SHA3-256 digest covers the canonical JSON array of sorted leaf hashes, or the same UTF-8 label for the empty case. This tree has a different encoding from the turn-receipt tree. [Commitments](src/vcr/commitments.mjs)
- **Chain.** Genesis defaults to 64 ASCII zeroes. Hash the UTF-8 strings `zef-vcr:chain-entry:v1`, previous hash, canonical metadata, C_X, C_V, C_K and policy hash in order, separated by single NUL bytes. When the SHA3 fields object is present, append NUL, `sha3-256`, NUL and its three C_X/C_V/C_K strings separated by NUL (missing values become empty). SHA-256 of the result is the hex entry hash.
- **Observer.** Schema `zef.vcr.observer-commitment.v1`. Sign UTF-8 `zef-vcr:observer-commitment:v1\n` plus canonical commitment with `signature` and `mlDsaSignature` removed. The observed byte counts and ciphertext hashes describe the CONNECT tunnel. Require the optional ML-DSA co-signature explicitly when policy needs it. [Observer](src/vcr/observer-proxy.mjs)
- **TEE.** Schema `zef.vcr.vpc-tee-receipt.v1`. Sign UTF-8 `zef-vcr:vpc-tee-receipt:v1\n` plus canonical receipt without `signature`. Its application-level report digest is SHA-256 over canonical `{enclaveMeasurement,wireSha256,encoding,policyHash}`. The separate hardware report-data check is described below. [TEE egress](src/vcr/tee-egress.mjs)
- **Circuit estimates.** Schema `zef.vcr.vole-izk-statement.v1`. Statement hash is SHA-256 over `zef-vcr:vole-izk-statement:v1\0` plus the canonical statement without `statementHash`. The model specifies identity encoding and full transcript or stateful delta coverage. Its flags are `isCryptographicProof: false` and `proverExecuted: false`. [Analytical circuit model](src/vcr/vole-izk.mjs)
- **Optional signature.** Schema `mosler.vcr.pq-envelope.v1`. Form the payload from `aculeus.mosler.vcr.triple_witness.v1\n` followed by canonical base receipt **including** `receiptDigest` and excluding `pq_witness`. Sign using the general Triple-Witness frame with that same domain by default. Verification requires trusted public keys when a witness or receipt PQ fingerprint is present, `pqPublicKeys` is supplied, or `requirePqWitness` is true. Requiring the witness in local policy prevents removal of all PQ-related fields from turning a required signed receipt into an acceptable unsigned receipt.

The mandatory `non_bypass_boundary` disclosure limits claims to traffic that crossed the gateway. Preventing a parallel socket or unmanaged process from bypassing it requires independently enforced OS containment or network egress controls. Signatures and ciphertext observations cannot establish that a provider discarded its data.

## RA-TLS binary attestation

Envelope schema is `mosler.ra-tls.hardware-quote.v1`. Use `quoteBytes` or `rawQuote` and a leaf-first `certChainPem`. Parsing alone checks the binary layout. The following ranges describe fields consumed by the parser. Integers in both quote layouts are little-endian. [Attestation implementation](src/ra-tls/attestation.mjs)

| Intel TDX DCAP v4 range (decimal) | Meaning |
|---|---|
| Header [0,48) | u16 version 4 at 0, u16 key type 2/3 at 2, u32 TEE type 0x81 at 4, u16 QE/PCE SVN at 8/10, nonzero vendor ID [12,28), user data [28,48). |
| TD10 body, **relative to byte 48** | TEE TCB SVN [0,16), MRSEAM [16,64), MRSIGNERSEAM [64,112), SEAM attributes [112,120), TD attributes [120,128), XFAM [128,136), nonzero MRTD [136,184), MRCONFIGID [184,232), MROWNER [232,280), MROWNERCONFIG [280,328). Debug is bit 0 of the first TD attributes byte. |
| Remainder of TD10 body, same origin | Four consecutive 48-byte RTMRs [328,520), report data [520,584). |
| Absolute [632,636), [636,end) | u32 signature-data length and exactly that many bytes. Verify over [0,632). Use the first 64 bytes (P-256/SHA-256) or 96 bytes (P-384/SHA-384) as P1363 r and s. Each component must be nonzero. |

| AMD SEV-SNP range (hexadecimal, absolute) | Meaning |
|---|---|
| 0x000–0x038 | u32 version at 0 (accepts 2 through 16 in this fixed layout), guest SVN at 4, u64 policy at 8 (debug bit 19), 16-byte family/image IDs at 0x10/0x20, u32 VMPL 0–3 at 0x30, u32 signature algorithm 1 at 0x34. |
| 0x038–0x0c0 | u64 current TCB/platform info at 0x38/0x40, u32 flags at 0x48, report data [0x50,0x90), nonzero launch measurement [0x90,0xc0). |
| 0x0c0–0x2a0 | Host data [0xc0,0xe0), ID/author key digests [0xe0,0x110)/[0x110,0x140), report ID [0x140,0x160), reported TCB at 0x180 (u64), chip ID [0x1a0,0x1e0). |
| 0x2a0–0x4a0 | Exact total size 1,184. Verify the first 672 bytes using P-384/SHA-384. At 0x2a0 and 0x2e8 read 72-byte little-endian r and s, require zero in their upper 24 bytes, reverse the low 48 of each into big-endian P1363 form. |

**Bindings.** The 64 report-data bytes are `SHA3-256(exporterBytes || enclavePqPubKeyHashBytes) || SHA3-256("mosler-ra-tls-nonce/v1|" || nonceText)`. Raw byte inputs stay binary for the first hash. Strings of exactly 64 hex digits decode to 32 bytes and other accepted strings use trimmed UTF-8. For the second hash a binary nonce becomes lowercase hex text, a string nonce stays text. The standalone data helper can fill the second half with zeroes for an absent nonce. The hardware verifier requires a nonce. The default TLS exporter uses label `EXPORTER-aculeus-ra-tls`, length 32 and TLS 1.3.

**Verification policy.** Accept one through eight certificates. Validate certificate validity intervals, issuer CA status, issuance and signatures, root self-signature, and SHA-256 of root DER SPKI against configured pins. Verify the binary signed region directly with the leaf certificate's EC key. Compare both halves of report data, the expected nonce, the measurement allowlist, and configured RTMR or VMPL constraints. Debug is default-denied. Supply `expectedEnclavePqPubKeyHash` to restrict the PQ key identity. Consume the nonce after checks succeed and reuse a verifier or nonce cache across connections. Optional envelope time windows and application-supplied weight/runtime labels sit outside the binary signed region.

This is a pinned-envelope profile. The TDX path consumes the leading quote signature and a supplied certificate chain. It does not implement a full Intel QE-report/certification-data, collateral or revocation appraisal. A passing parser or a synthetic signed fixture cannot demonstrate acceptance of a vendor production quote.

**Mock profile.** `zef.ra-tls.cc-gpu-quote.v1` uses Ed25519 over `zef-ra-tls:hardware-quote:v1\n` plus canonical unsigned JSON. Mock report data hashes `zef-ra-tls:report-data:v1\0` followed by LP-framed exporter text, nonce text, weight root, runtime digest and zero-logging config hash using SHA-256. Mock evidence requires explicit test policy `allowMockAttestation: true`. The binary hardware verifier rejects a mock-marked envelope regardless.

## Browser and native verification

The evidence-pack schema is `dayton.compliance-evidence-pack.v1`. Each entry hash is SHA-256 of the canonical entry excluding `entry_hash` but including `prev_hash`. The default genesis hash is 64 ASCII zeroes. The pack SHA-256 excludes `pack_sha256`, `pack_signature` and `pq_witness`. The exporter signs a v2 statement framed as UTF-8 domain, LF, and canonical `{v,domain,tenant_id,statement_id,signer_id,alg,body}` with domain `aculeus.dayton.compliance_pack.v2`. The passkey challenge is base64url of SHA-256 over `"aculeus.dayton.passkey.v2\n" || u8(nonceLength) || nonce || signingBytes`, with a 1–64-byte decoded nonce. Legacy Ed25519 events sign `"aculeus.dayton.event.v1\n" || canonical(eventWithoutSignature)`. [WebCrypto verifier](src/verifier/webcrypto.mjs)

The pack's PQ domain is `aculeus.dayton.compliance_pack.v2:pq_witness`. PQ payload bytes are this domain, LF, and canonical JSON containing schema, pack_id, tenant_id, pack_sha256, chain_head_hash, entry_count, pq_required (true) and pq_fingerprint. The general witness frame binds those bytes to the PQ domain again.

A `dayton-org-key/2` record carries an Ed25519 SPKI and a PQ key set. Check the Ed25519 DER SHA-256 against its declared pin when supplied, validate the algorithms, sizes and DER prefixes, and recompute the required PQ fingerprint over the concatenated DER SPKIs in Ed, ML, 256f-if-present, 256s-if-present order. Obtain the record independently of the evidence. A legacy `dayton-org-key/1` record provides a classical key only.

For supported bundles the browser checks classical signatures, hash chains, dual hashes, SPKI structure/fingerprints and PQ blob shape. SHA3-256 is implemented in JavaScript. WebCrypto checks Ed25519. An otherwise acceptable required PQ witness displays amber `requires_native_cli_verifier` with `pq_verified` false. Signature length and encoding cannot establish FIPS 204/205 validity. The Node CLI calls native verification for the supported PQ family and format. The dedicated Merkle API authenticates roots and verifies inclusion against an expected root. Check the result field for the relevant API (`.ok`, `.valid` or `.verified`) before accepting evidence.
