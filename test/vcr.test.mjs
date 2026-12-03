// Comprehensive unit and loopback integration tests for tools/zef/vcr/
// (Interface I9: Verifiable Compliance Receipts).
// Zero external dependencies; synthetic .example fixtures only.

import assert from "node:assert/strict"
import crypto from "node:crypto"
import http from "node:http"
import net from "node:net"
import { performance } from "node:perf_hooks"
import test from "node:test"
import {
  AES_128_CTR_ANDS_PER_BLOCK_MAX,
  AES_128_CTR_ANDS_PER_BLOCK_MIN,
  ANALYTICAL_CIRCUIT_MODEL_KIND,
  COMMITMENT_SALT_DOMAIN,
  EMPTY_MERKLE_ROOT,
  GENESIS_HASH,
  MAX_TEE_RECEIPT_BYTES,
  MAX_TEE_WIRE_BYTES,
  STANDARD_PAYLOAD_SIZES,
  VCR_PQ_ENVELOPE_SCHEMA,
  VCR_SCHEMA_VERSION,
  VoleIzkPartialRecordError,
  VoleIzkUnsupportedEncodingError,
  benchmarkStandardPayloadSizes,
  benchmarkVoleIzkCircuit,
  buildSecretMerkleRoot,
  buildVcrReceipt,
  buildVoleIzkStatement,
  computeReceiptDigest,
  createCommitmentChain,
  createHidingCommitment,
  createObserverProxy,
  createVpcTeeReceipt,
  deriveCommitmentSalt,
  generateTeeKeyPair,
  openCommitmentEntry,
  openHidingCommitment,
  openSecretMerkleLeaf,
  sha256Hex,
  sha3_256Hex,
  signVcrReceiptPq,
  verifyCommitmentChain,
  verifyHidingCommitment,
  verifyMerkleInclusion,
  verifyMerkleNonMembership,
  verifyObserverSignature,
  verifyVcrReceipt,
  verifyVcrReceiptPq,
  verifyVoleIzkStatement,
  verifyVpcTeeReceipt,
} from "../src/vcr/index.mjs"
import {
  createMockHardwareQuote,
  generateHardwareAttestationKeyPair,
} from "../src/ra-tls/attestation.mjs"
import {
  generateMlDsaKeyPair,
  generateTripleWitnessKeyPair,
} from "../src/hybrid-pqc.mjs"

const SYNTHETIC_SECRETS = [
  "Project Helios Merger Target",
  "jane.roe@helios.example",
  "+44 20 7946 0958",
  "helios-internal-acct-994102",
  "Q4 EBITDA 42.8M USD",
]

const POLICY_HASH = sha256Hex("zef-policy:horizon1-strict:v1")

// Helper to frame encrypted bytes into valid TLS 1.3 record headers so the
// Observer Proxy exercises real ClientHello / ServerHello / C_req[0..N-1]
// framing observation without any external openssl binary dependency.
function buildTlsRecord(contentType, payload, legacyVersion = [0x03, 0x03]) {
  const header = Buffer.alloc(5)
  header[0] = contentType
  header[1] = legacyVersion[0]
  header[2] = legacyVersion[1]
  header.writeUInt16BE(payload.length, 3)
  return Buffer.concat([header, payload])
}

function aesGcmEncrypt(key, plaintext) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([iv, ciphertext, tag])
}

// ---------------------------------------------------------------------------
// 1. Secret Merkle Root & Inclusion / Non-Membership
// ---------------------------------------------------------------------------

test("buildSecretMerkleRoot builds hiding salted Merkle tree with zero raw secrets and verifiable inclusion/non-membership proofs", () => {
  const vaultEntries = [
    SYNTHETIC_SECRETS[0],
    { real: SYNTHETIC_SECRETS[1], token: "EMAIL_1" },
    { value: SYNTHETIC_SECRETS[2], kind: "phone" },
    SYNTHETIC_SECRETS[3],
    SYNTHETIC_SECRETS[4],
  ]

  const treeA = buildSecretMerkleRoot(vaultEntries)
  const treeB = buildSecretMerkleRoot(vaultEntries)

  assert.match(treeA.root, /^[0-9a-f]{64}$/)
  assert.equal(treeA.count, SYNTHETIC_SECRETS.length)
  assert.equal(treeA.sorted, true)
  // Salted hiding commitment: independent builds produce distinct roots.
  assert.notEqual(treeA.root, treeB.root)

  // Zero raw secrets anywhere in serialized public JSON.
  const serialized = JSON.stringify(treeA)
  for (const secret of SYNTHETIC_SECRETS) {
    assert.equal(serialized.includes(secret), false, `Raw secret leaked into Merkle JSON: ${secret}`)
  }

  // Inclusion proofs verify for every leaf and reject tampering.
  for (let i = 0; i < treeA.leafCommitments.length; i++) {
    const leaf = treeA.leafCommitments[i]
    const proof = treeA.proveInclusion(i)
    assert.equal(verifyMerkleInclusion(treeA.root, leaf, proof), true)
    assert.equal(verifyMerkleInclusion(treeB.root, leaf, proof), false)
    const tamperedLeaf = "f".repeat(64)
    assert.equal(verifyMerkleInclusion(treeA.root, tamperedLeaf, proof), false)
  }

  // Non-membership proofs: below_min, between, above_max.
  const belowMin = "0".repeat(64)
  if (!treeA.leafCommitments.includes(belowMin)) {
    const nmBelow = treeA.proveNonMembership(belowMin)
    assert.equal(nmBelow.mode, "below_min")
    assert.equal(verifyMerkleNonMembership(treeA.root, belowMin, nmBelow), true)
    assert.equal(verifyMerkleNonMembership(treeB.root, belowMin, nmBelow), false)
  }

  const aboveMax = "f".repeat(64)
  if (!treeA.leafCommitments.includes(aboveMax)) {
    const nmAbove = treeA.proveNonMembership(aboveMax)
    assert.equal(nmAbove.mode, "above_max")
    assert.equal(verifyMerkleNonMembership(treeA.root, aboveMax, nmAbove), true)
  }

  // Construct a candidate strictly between leaf[0] and leaf[1].
  const leftBig = BigInt("0x" + treeA.leafCommitments[0])
  const rightBig = BigInt("0x" + treeA.leafCommitments[1])
  if (rightBig - leftBig > 1n) {
    const midHex = ((leftBig + rightBig) / 2n).toString(16).padStart(64, "0")
    const nmBetween = treeA.proveNonMembership(midHex)
    assert.equal(nmBetween.mode, "between")
    assert.equal(verifyMerkleNonMembership(treeA.root, midHex, nmBetween), true)
    // Reject claiming an actual member is absent.
    assert.throws(() => treeA.proveNonMembership(treeA.leafCommitments[0]), /present in the tree/)
  }

  // Empty secret list commits deterministically to EMPTY_MERKLE_ROOT.
  const emptyTree = buildSecretMerkleRoot([])
  assert.equal(emptyTree.root, EMPTY_MERKLE_ROOT)
  assert.equal(emptyTree.count, 0)
  const nmEmpty = emptyTree.proveNonMembership(sha256Hex("absent"))
  assert.equal(nmEmpty.mode, "empty")
  assert.equal(verifyMerkleNonMembership(EMPTY_MERKLE_ROOT, sha256Hex("absent"), nmEmpty), true)
})

// ---------------------------------------------------------------------------
// 2. Commitment Chain (<2 ms append, tamper detection, zero plaintext)
// ---------------------------------------------------------------------------

test("createCommitmentChain appends in <2 ms, stores zero plaintext, and detects any edit, deletion, or reordering", () => {
  const merkle = buildSecretMerkleRoot(SYNTHETIC_SECRETS)
  const chain = createCommitmentChain({ policyHash: POLICY_HASH })

  // Verify hiding commitment round-trip utility.
  const hiding = createHidingCommitment("secret-pre-mask-payload")
  assert.equal(verifyHidingCommitment("secret-pre-mask-payload", hiding.saltHex, hiding.commitment), true)
  assert.equal(verifyHidingCommitment("wrong-payload", hiding.saltHex, hiding.commitment), false)

  // Warm up one append, then time 20 realistic turns with ~16 KiB payloads.
  const wirePad = "x".repeat(16 * 1024)
  chain.append({
    preMaskInput: `Warmup prompt mentioning ${SYNTHETIC_SECRETS[0]}`,
    wireBytes: Buffer.from(JSON.stringify({ model: "frontier-test", content: wirePad })),
    secretMerkleRoot: merkle,
    meta: { turn: 0, upstream: "provider-a", encoding: "identity" },
  })

  const durationsMs = []
  for (let i = 1; i <= 20; i++) {
    const preMask = `Turn ${i}: analyze ${SYNTHETIC_SECRETS[i % SYNTHETIC_SECRETS.length]} with confidential notes`
    const wire = Buffer.from(JSON.stringify({ turn: i, masked: `ENTITY_${i}`, pad: wirePad }))
    const t0 = performance.now()
    chain.append({
      preMaskInput: preMask,
      wireBytes: wire,
      secretMerkleRoot: merkle,
      meta: { turn: i, upstream: "provider-a", encoding: "identity", wireByteLength: wire.length },
    })
    durationsMs.push(performance.now() - t0)
  }

  const avgMs = durationsMs.reduce((a, b) => a + b, 0) / durationsMs.length
  const sortedMs = [...durationsMs].sort((a, b) => a - b)
  const p95Ms = sortedMs[Math.floor(sortedMs.length * 0.95)]
  assert.ok(avgMs < 2.0, `Expected average append <2 ms, got ${avgMs.toFixed(3)} ms`)
  assert.ok(p95Ms < 5.0, `Expected p95 append <5 ms, got ${p95Ms.toFixed(3)} ms`)

  const entries = chain.entries()
  assert.equal(entries.length, 21)
  assert.equal(entries[0].prevHash, GENESIS_HASH)
  assert.equal(chain.head(), entries.at(-1).hash)

  // Valid chain passes verification.
  const ok = verifyCommitmentChain(entries, { expectedPolicyHash: POLICY_HASH })
  assert.equal(ok.valid, true, ok.errors.join("; "))
  assert.equal(ok.count, 21)

  // Zero plaintext anywhere in serialized chain JSON.
  const serialized = JSON.stringify(chain.toJSON())
  for (const secret of SYNTHETIC_SECRETS) {
    assert.equal(serialized.includes(secret), false, `Plaintext secret leaked into chain JSON: ${secret}`)
  }
  assert.equal(serialized.includes("confidential notes"), false)
  assert.equal(serialized.includes(wirePad.slice(0, 64)), false)

  // Forbidden plaintext key in meta is rejected upfront.
  assert.throws(
    () =>
      chain.append({
        preMaskInput: "x",
        wireBytes: "y",
        secretMerkleRoot: merkle,
        meta: { plaintext: "must-never-store" },
      }),
    /Forbidden plaintext\/secret metadata field/,
  )

  // Tamper 1: edit meta field.
  const editedMeta = structuredClone(entries)
  editedMeta[5].meta.turn = 999
  assert.equal(verifyCommitmentChain(editedMeta).valid, false)

  // Tamper 2: edit C_V commitment.
  const editedCv = structuredClone(entries)
  editedCv[3].commitments.C_V = sha256Hex("forged-wire-bytes")
  assert.equal(verifyCommitmentChain(editedCv).valid, false)

  // Tamper 3: delete middle entry.
  const deletedMid = entries.filter((_, idx) => idx !== 10)
  assert.equal(verifyCommitmentChain(deletedMid).valid, false)

  // Tamper 4: delete first entry.
  const deletedFirst = entries.slice(1)
  assert.equal(verifyCommitmentChain(deletedFirst).valid, false)

  // Tamper 5: reorder two adjacent entries.
  const reordered = structuredClone(entries)
  ;[reordered[4], reordered[5]] = [reordered[5], reordered[4]]
  assert.equal(verifyCommitmentChain(reordered).valid, false)
})

// ---------------------------------------------------------------------------
// 3. Real Loopback HTTP CONNECT Observer Proxy
// ---------------------------------------------------------------------------

test("createObserverProxy tunnels encrypted TLS 1.3 records over HTTP CONNECT, records 0 plaintext, and signs verifiable Ed25519 transcript commitment", async () => {
  const proxy = await createObserverProxy()
  const sessionKey = crypto.randomBytes(32)
  const serverReceived = []
  let expectedServerWire = Buffer.alloc(0)

  // Synthetic TLS 1.3 peer on loopback receiving ClientHello + 3 encrypted C_req records
  // and replying with ServerHello + 1 encrypted C_res record.
  const upstreamServer = net.createServer((socket) => {
    const chunks = []
    socket.on("data", (chunk) => {
      chunks.push(chunk)
    })
    socket.on("end", () => {
      serverReceived.push(Buffer.concat(chunks))
      const serverHelloPayload = Buffer.concat([Buffer.from([0x02, 0x00, 0x00, 0x20]), crypto.randomBytes(32)])
      const serverAppCiphertext = aesGcmEncrypt(sessionKey, Buffer.from('{"ok":true,"answer":"masked_response"}'))
      expectedServerWire = Buffer.concat([
        buildTlsRecord(22, serverHelloPayload, [0x03, 0x03]),
        buildTlsRecord(23, serverAppCiphertext, [0x03, 0x03]),
      ])
      socket.end(expectedServerWire)
    })
  })
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve))
  const upstreamPort = upstreamServer.address().port

  try {
    // Verify non-CONNECT plaintext HTTP request is refused (405).
    const plainStatus = await new Promise((resolve, reject) => {
      const req = http.get(proxy.url, (res) => {
        res.resume()
        resolve(res.statusCode)
      })
      req.on("error", reject)
    })
    assert.equal(plainStatus, 405)

    // Build client TLS 1.3 records: ClientHello + 3 encrypted application_data records.
    const clientHelloPayload = Buffer.concat([Buffer.from([0x01, 0x00, 0x00, 0x28]), crypto.randomBytes(40)])
    const rec0 = buildTlsRecord(23, aesGcmEncrypt(sessionKey, Buffer.from("turn-1-masked-payload-0")))
    const rec1 = buildTlsRecord(23, aesGcmEncrypt(sessionKey, Buffer.from("turn-2-masked-payload-1")))
    const rec2 = buildTlsRecord(23, aesGcmEncrypt(sessionKey, Buffer.from("turn-3-masked-payload-2")))
    const clientWire = Buffer.concat([
      buildTlsRecord(22, clientHelloPayload, [0x03, 0x01]),
      rec0,
      rec1,
      rec2,
    ])

    // Tunnel through Observer Proxy via HTTP CONNECT.
    const responseWire = await new Promise((resolve, reject) => {
      const connectReq = http.request({
        host: proxy.host,
        port: proxy.port,
        method: "CONNECT",
        path: `127.0.0.1:${upstreamPort}`,
      })
      connectReq.on("connect", (res, socket, head) => {
        if (res.statusCode !== 200) {
          socket.destroy()
          reject(new Error(`Expected 200 from CONNECT, got ${res.statusCode}`))
          return
        }
        const replyChunks = head.length ? [head] : []
        socket.on("data", (chunk) => replyChunks.push(chunk))
        socket.on("end", () => resolve(Buffer.concat(replyChunks)))
        socket.on("error", reject)
        // Write in small chunks to verify TLS record reassembly across TCP boundaries.
        for (let offset = 0; offset < clientWire.length; offset += 13) {
          socket.write(clientWire.subarray(offset, offset + 13))
        }
        socket.end()
      })
      connectReq.on("error", reject)
      connectReq.end()
    })

    // Exact transparent byte delivery in both directions.
    assert.equal(serverReceived.length, 1)
    assert.deepEqual(serverReceived[0], clientWire)
    assert.deepEqual(responseWire, expectedServerWire)

    const [commitment] = await proxy.waitForCommitments(1)
    assert.equal(commitment.target, `127.0.0.1:${upstreamPort}`)
    assert.equal(commitment.clientBytes, clientWire.length)
    assert.equal(commitment.serverBytes, expectedServerWire.length)
    assert.equal(commitment.clientCiphertextSha256, sha256Hex(clientWire))
    assert.equal(commitment.serverCiphertextSha256, sha256Hex(expectedServerWire))
    assert.equal(commitment.plaintextVisibility, "none")

    // Verify TLS 1.3 handshake & per-record C_req[0..2] hashes.
    assert.equal(commitment.tls.framingDetected, true)
    assert.equal(commitment.tls.clientHelloObserved, true)
    assert.equal(commitment.tls.serverHelloObserved, true)
    assert.equal(commitment.tls.clientApplicationRecords.length, 3)
    assert.equal(commitment.tls.clientApplicationRecords[0].sha256, sha256Hex(rec0))
    assert.equal(commitment.tls.clientApplicationRecords[1].sha256, sha256Hex(rec1))
    assert.equal(commitment.tls.clientApplicationRecords[2].sha256, sha256Hex(rec2))

    // Zero plaintext in serialized commitment.
    const commitmentJson = JSON.stringify(commitment)
    assert.equal(commitmentJson.includes("turn-1-masked-payload"), false)
    assert.equal(commitmentJson.includes("masked_response"), false)

    // Verify Ed25519 signature and tamper rejection.
    assert.equal(verifyObserverSignature(commitment, proxy.publicKeyPem), true)

    const tamperedBytes = { ...commitment, clientBytes: commitment.clientBytes + 1 }
    assert.equal(verifyObserverSignature(tamperedBytes, proxy.publicKeyPem), false)

    const tamperedDigest = { ...commitment, clientCiphertextSha256: sha256Hex("tampered") }
    assert.equal(verifyObserverSignature(tamperedDigest, proxy.publicKeyPem), false)

    const wrongKey = crypto.generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString()
    assert.equal(verifyObserverSignature(commitment, wrongKey), false)
  } finally {
    await proxy.close()
    await new Promise((resolve) => upstreamServer.close(resolve))
  }
})

// ---------------------------------------------------------------------------
// 4. VOLE-IZK Statement Enforcement & Gate-Cost Benchmarks
// ---------------------------------------------------------------------------

test("VOLE-IZK refuses compressed upstreams (zstd/gzip/br), refuses stateless partial-record skipping, allows stateful_delta with previous_response_id, and benchmarks 100 KiB / 512 KiB / 2 MiB", () => {
  const merkle = buildSecretMerkleRoot(SYNTHETIC_SECRETS)
  const wireStateless = Buffer.from(
    JSON.stringify({
      model: "frontier-stateless",
      messages: [
        { role: "user", content: "Masked turn 1 with ENTITY_1" },
        { role: "assistant", content: "Acknowledged ENTITY_1" },
        { role: "user", content: "Masked turn 2 with ENTITY_2" },
      ],
    }),
  )

  const fakeObserverCommitment = {
    transcriptId: "tx-vole-001",
    target: "upstream.example:443",
    clientBytes: 42_000,
    clientCiphertextSha256: sha256Hex("ciphertext-stream"),
    tls: {
      clientApplicationRecords: [
        { index: 0, contentType: 23, length: 14_000, sha256: sha256Hex("rec-0") },
        { index: 1, contentType: 23, length: 14_000, sha256: sha256Hex("rec-1") },
        { index: 2, contentType: 23, length: 14_000, sha256: sha256Hex("rec-2") },
      ],
    },
  }

  // 1. Refuse compressed upstreams (zstd, gzip, br).
  for (const encoding of ["zstd", "gzip", "br", "ZSTD"]) {
    assert.throws(
      () =>
        buildVoleIzkStatement({
          wireBytes: wireStateless,
          encoding,
          observerCommitment: fakeObserverCommitment,
          secretMerkleRoot: merkle.root,
          policyHash: POLICY_HASH,
          apiStyle: "stateless",
        }),
      (err) => err instanceof VoleIzkUnsupportedEncodingError && err.code === "VOLE_IZK_UNSUPPORTED_ENCODING",
    )
  }

  // 2. Refuse naive selective record skipping on stateless APIs.
  assert.throws(
    () =>
      buildVoleIzkStatement({
        wireBytes: wireStateless,
        encoding: "identity",
        observerCommitment: fakeObserverCommitment,
        secretMerkleRoot: merkle.root,
        policyHash: POLICY_HASH,
        apiStyle: "stateless",
        coveredRecordIndices: [2],
      }),
    (err) => err instanceof VoleIzkPartialRecordError && err.code === "VOLE_IZK_PARTIAL_RECORD_SKIP",
  )

  assert.throws(
    () =>
      buildVoleIzkStatement({
        wireBytes: wireStateless,
        encoding: "identity",
        observerCommitment: fakeObserverCommitment,
        secretMerkleRoot: merkle.root,
        policyHash: POLICY_HASH,
        apiStyle: "stateless",
        deltaOnly: true,
      }),
    VoleIzkPartialRecordError,
  )

  // 3. Stateless full-record proof succeeds when covering all N records [0, 1, 2].
  const statelessStmt = buildVoleIzkStatement({
    wireBytes: wireStateless,
    encoding: "identity",
    observerCommitment: fakeObserverCommitment,
    secretMerkleRoot: merkle,
    policyHash: POLICY_HASH,
    apiStyle: "stateless",
  })
  assert.equal(statelessStmt.provingScope, "full_transcript")
  assert.deepEqual(statelessStmt.recordCoverage.coveredRecordIndices, [0, 1, 2])
  assert.equal(statelessStmt.recordCoverage.complete, true)
  assert.equal(statelessStmt.plaintextIncluded, false)
  assert.equal(JSON.stringify(statelessStmt).includes("Masked turn 1"), false)
  assert.equal(verifyVoleIzkStatement(statelessStmt).valid, true)

  // 4. stateful_delta WITHOUT previous_response_id is refused.
  assert.throws(
    () =>
      buildVoleIzkStatement({
        wireBytes: wireStateless,
        encoding: "identity",
        observerCommitment: fakeObserverCommitment,
        secretMerkleRoot: merkle.root,
        policyHash: POLICY_HASH,
        apiStyle: "stateful_delta",
        coveredRecordIndices: [2],
      }),
    VoleIzkPartialRecordError,
  )

  // 5. stateful_delta WITH previous_response_id succeeds for delta-only record proving.
  const wireStatefulDelta = Buffer.from(
    JSON.stringify({
      model: "frontier-responses",
      previous_response_id: "resp_01J9EXAMPLEPREVIOUS",
      input: "Delta turn payload for ENTITY_2",
    }),
  )
  const deltaStmt = buildVoleIzkStatement({
    wireBytes: wireStatefulDelta,
    encoding: "identity",
    observerCommitment: fakeObserverCommitment,
    secretMerkleRoot: merkle.root,
    policyHash: POLICY_HASH,
    apiStyle: "stateful_delta",
    coveredRecordIndices: [2],
  })
  assert.equal(deltaStmt.provingScope, "stateful_delta")
  assert.deepEqual(deltaStmt.recordCoverage.coveredRecordIndices, [2])
  assert.equal(deltaStmt.recordCoverage.complete, false)
  assert.equal(deltaStmt.recordCoverage.previousResponseIdBound, true)
  assert.equal(
    deltaStmt.recordCoverage.previousResponseIdSha256,
    sha256Hex("resp_01J9EXAMPLEPREVIOUS"),
  )
  assert.equal(verifyVoleIzkStatement(deltaStmt).valid, true)

  // Tampered statement fails verification.
  const tamperedStmt = { ...statelessStmt, encoding: "zstd" }
  assert.equal(verifyVoleIzkStatement(tamperedStmt).valid, false)

  // 6. Benchmark gate-cost & bandwidth across 100 KiB, 512 KiB, and 2 MiB.
  const benches = benchmarkStandardPayloadSizes({ vaultEntries: 100 })
  assert.equal(benches.length, 3)
  assert.deepEqual(
    benches.map((b) => b.payloadBytes),
    STANDARD_PAYLOAD_SIZES,
  )

  const tableLines = ["VOLE-IZK Circuit Gate-Cost & Bandwidth Comparison (vaultEntries=100):"]
  for (const b of benches) {
    assert.equal(b.aes128Ctr.andsPerBlockRange[0], AES_128_CTR_ANDS_PER_BLOCK_MIN)
    assert.equal(b.aes128Ctr.andsPerBlockRange[1], AES_128_CTR_ANDS_PER_BLOCK_MAX)
    assert.ok(b.aes128Ctr.totalAnds > 0)
    assert.ok(b.phiPredicate.totalAnds > 0)
    assert.ok(b.phiPredicate.ahoCorasickNaiveComparison.totalAnds > b.phiPredicate.rollingHashTotalAnds)
    // Live 2PC-GC TLSNotary is >1 GiB at 100 KiB and >20 GiB at 2 MiB; QuickSilver VOLE-IZK is >100x lower.
    assert.ok(b.bandwidthComparison.tlsNotaryLive2pcGcMiB > 1000)
    assert.ok(b.bandwidthComparison.bandwidthReductionFactor > 100)
    tableLines.push(
      `  ${b.payloadKiB} KiB | AES-CTR=${(b.aes128Ctr.totalAnds / 1e6).toFixed(2)}M ANDs | Phi(M)=${(b.phiPredicate.totalAnds / 1e6).toFixed(2)}M ANDs (naive AC=${(b.phiPredicate.ahoCorasickNaiveComparison.totalAnds / 1e6).toFixed(2)}M) | TLSNotary=${b.bandwidthComparison.tlsNotaryLive2pcGcMiB} MiB vs VOLE-IZK=${b.bandwidthComparison.voleIzkAsyncQuickSilverMiB} MiB (${b.bandwidthComparison.bandwidthReductionFactor}x smaller)`,
    )
  }
  console.log(tableLines.join("\n"))

  // Verify custom aesAndsPerBlock upper bound (6400 ANDs/16B block).
  const maxAesBench = benchmarkVoleIzkCircuit({
    payloadBytes: 100 * 1024,
    vaultEntries: 100,
    aesAndsPerBlock: AES_128_CTR_ANDS_PER_BLOCK_MAX,
  })
  assert.equal(maxAesBench.aes128Ctr.totalAnds, (100 * 1024 / 16) * 6400)
})

// ---------------------------------------------------------------------------
// 5. VPC TEE Attested Egress Proxy Receipt (zstd up to 64 MiB, O(1) <= 4 KiB)
// ---------------------------------------------------------------------------

test("createVpcTeeReceipt supports zstd upstreams up to 64 MiB with O(1) <= 4 KiB shape and <1 ms overhead", () => {
  const teeKeys = generateTeeKeyPair()
  const measurement = sha256Hex("tdx-mrtd-aculeus-egress-v1")
  const wireSha = sha256Hex("zstd-compressed-wire-payload")

  // Warmup once, then measure creation latency across 20 receipts.
  createVpcTeeReceipt({
    enclaveMeasurement: measurement,
    wireSha256: wireSha,
    encoding: "zstd",
    policyHash: POLICY_HASH,
    signingKeyPair: teeKeys,
    platform: "tdx",
    wireByteLength: 1024,
  })

  const times = []
  let smallReceipt
  let largeReceipt
  for (let i = 0; i < 20; i++) {
    const t0 = performance.now()
    const r = createVpcTeeReceipt({
      enclaveMeasurement: measurement,
      wireSha256: wireSha,
      encoding: "zstd",
      policyHash: POLICY_HASH,
      signingKeyPair: teeKeys,
      platform: i % 3 === 0 ? "tdx" : i % 3 === 1 ? "sev-snp" : "nitro",
      wireByteLength: i === 0 ? 1024 : MAX_TEE_WIRE_BYTES,
    })
    times.push(performance.now() - t0)
    if (i === 0) smallReceipt = r
    if (i === 19) largeReceipt = r
  }

  const avgMs = times.reduce((a, b) => a + b, 0) / times.length
  assert.ok(avgMs < 1.0, `Expected average VPC TEE receipt creation <1 ms, got ${avgMs.toFixed(3)} ms`)

  const smallBytes = Buffer.byteLength(JSON.stringify(smallReceipt), "utf8")
  const largeBytes = Buffer.byteLength(JSON.stringify(largeReceipt), "utf8")
  assert.ok(smallBytes <= MAX_TEE_RECEIPT_BYTES)
  assert.ok(largeBytes <= MAX_TEE_RECEIPT_BYTES)
  // O(1) receipt size: 64 MiB payload produces practically the same receipt size as 1 KiB.
  assert.ok(Math.abs(largeBytes - smallBytes) < 128)

  const okSmall = verifyVpcTeeReceipt(smallReceipt, teeKeys.publicKeyPem, {
    expectedMeasurement: measurement,
    expectedPolicyHash: POLICY_HASH,
    allowMockAttestation: true,
  })
  assert.equal(okSmall.valid, true, okSmall.errors.join("; "))
  assert.equal(okSmall.encoding, "zstd")
  assert.equal(okSmall.mock, true)

  // Mock VPC TEE stamp MUST fail closed when allowMockAttestation is omitted or false.
  const rejectedDefault = verifyVpcTeeReceipt(smallReceipt, teeKeys.publicKeyPem, {
    expectedMeasurement: measurement,
    expectedPolicyHash: POLICY_HASH,
  })
  assert.equal(rejectedDefault.valid, false)
  assert.match(rejectedDefault.errors.join("; "), /mock_attestation_rejected_in_production/)

  assert.throws(
    () =>
      createVpcTeeReceipt({
        enclaveMeasurement: measurement,
        wireSha256: wireSha,
        encoding: "zstd",
        policyHash: POLICY_HASH,
        signingKeyPair: teeKeys,
        allowMockAttestation: false,
      }),
    /mock_attestation_rejected_in_production/,
  )

  const okLarge = verifyVpcTeeReceipt(largeReceipt, teeKeys.publicKeyPem, { allowMockAttestation: true })
  assert.equal(okLarge.valid, true, okLarge.errors.join("; "))

  // Reject payloads exceeding 64 MiB cap.
  assert.throws(
    () =>
      createVpcTeeReceipt({
        enclaveMeasurement: measurement,
        wireSha256: wireSha,
        encoding: "zstd",
        policyHash: POLICY_HASH,
        signingKeyPair: teeKeys,
        wireByteLength: MAX_TEE_WIRE_BYTES + 1,
      }),
    RangeError,
  )

  // Tamper checks fail closed.
  assert.equal(
    verifyVpcTeeReceipt({ ...largeReceipt, wireSha256: sha256Hex("forged") }, teeKeys.publicKeyPem, {
      allowMockAttestation: true,
    }).valid,
    false,
  )
  assert.equal(
    verifyVpcTeeReceipt({ ...largeReceipt, enclaveMeasurement: sha256Hex("wrong-enclave") }, teeKeys.publicKeyPem, {
      allowMockAttestation: true,
    }).valid,
    false,
  )
  const wrongKeys = generateTeeKeyPair()
  assert.equal(verifyVpcTeeReceipt(largeReceipt, wrongKeys.publicKeyPem, { allowMockAttestation: true }).valid, false)
})

// ---------------------------------------------------------------------------
// 6. Canonical 3-Tier VCR Receipt Schema & End-to-End Verification
// ---------------------------------------------------------------------------

test("buildVcrReceipt and verifyVcrReceipt enforce 3-tier partition, signatures, hash chain, non_bypass_boundary, and zero plaintext", async () => {
  const merkle = buildSecretMerkleRoot(SYNTHETIC_SECRETS)
  const chain = createCommitmentChain({ policyHash: POLICY_HASH })
  const teeKeys = generateTeeKeyPair()
  const observerProxy = await createObserverProxy()

  // Loopback echo peer to generate a real signed Observer Proxy commitment.
  const targetServer = net.createServer((socket) => {
    socket.on("data", () => {})
    socket.on("end", () => {
      const sh = buildTlsRecord(22, Buffer.concat([Buffer.from([0x02, 0x00, 0x00, 0x08]), crypto.randomBytes(8)]))
      const app = buildTlsRecord(23, crypto.randomBytes(64))
      socket.end(Buffer.concat([sh, app]))
    })
  })
  await new Promise((resolve) => targetServer.listen(0, "127.0.0.1", resolve))
  const targetPort = targetServer.address().port

  try {
    const ch = buildTlsRecord(22, Buffer.concat([Buffer.from([0x01, 0x00, 0x00, 0x08]), crypto.randomBytes(8)]), [0x03, 0x01])
    const appReq = buildTlsRecord(23, crypto.randomBytes(128))
    const rawWireBytes = Buffer.from(JSON.stringify({ model: "frontier-vcr", messages: [{ role: "user", content: "Masked ENTITY_1" }] }))

    await new Promise((resolve, reject) => {
      const req = http.request({
        host: observerProxy.host,
        port: observerProxy.port,
        method: "CONNECT",
        path: `127.0.0.1:${targetPort}`,
      })
      req.on("connect", (res, socket) => {
        if (res.statusCode !== 200) return reject(new Error(`CONNECT status ${res.statusCode}`))
        socket.resume()
        socket.on("end", resolve)
        socket.on("error", reject)
        socket.end(Buffer.concat([ch, appReq]))
      })
      req.on("error", reject)
      req.end()
    })

    const [observerCommitment] = await observerProxy.waitForCommitments(1)

    chain.append({
      preMaskInput: `Secret input mentioning ${SYNTHETIC_SECRETS[0]}`,
      wireBytes: rawWireBytes,
      secretMerkleRoot: merkle,
      meta: { turn: 1, upstream: "provider-identity", encoding: "identity", transcriptId: observerCommitment.transcriptId },
    })

    const voleStmt = buildVoleIzkStatement({
      wireBytes: rawWireBytes,
      encoding: "identity",
      observerCommitment,
      secretMerkleRoot: merkle,
      policyHash: POLICY_HASH,
      apiStyle: "stateless",
    })

    const teeMeasurement = sha256Hex("tdx-mrtd-prod-egress-01")
    const teeReceipt = createVpcTeeReceipt({
      enclaveMeasurement: teeMeasurement,
      wireSha256: sha256Hex(rawWireBytes),
      encoding: "zstd",
      policyHash: POLICY_HASH,
      signingKeyPair: teeKeys,
      platform: "tdx",
      wireByteLength: rawWireBytes.length,
    })

    const vcr = buildVcrReceipt({
      runId: "run-vcr-001",
      project: "helios-audit",
      chainEntries: chain.entries(),
      observerCommitments: [observerCommitment],
      voleStatements: [voleStmt],
      teeReceipts: [teeReceipt],
      estimatorSummary: {
        tier1CheckedRequests: 1,
        tier1Violations: 0,
        cegisBitCap: 9,
        cegisObservedBits: 6,
        prngSeedIndependent: true,
        tier2SlmLowerBoundScore: 0.04,
        alphaUplift: 1.35,
        masseyBitsDebited: 6,
        modelId: "local-slm-loopback-v1",
        sampleCount: 1,
      },
      networkConfinement: {
        mode: "corporate_egress_firewall",
        firewallPolicyId: "fw-egress-lock-2026",
        osContainment: "linux-netns-egress-only",
      },
    })

    // Canonical 3-tier schema structure checks.
    assert.equal(vcr.schema, VCR_SCHEMA_VERSION)
    assert.equal(vcr.cryptographically_proven.assurance, "cryptographic")
    assert.equal(vcr.cryptographically_proven.tier1_wire_predicate.vole_izk_statements, undefined)
    assert.equal(vcr.cryptographically_proven.cegis_bounds.bit_cap, 9)
    assert.equal(vcr.cryptographically_proven.cegis_bounds.observed_bits, 6)
    assert.equal(vcr.cryptographically_proven.cegis_bounds.within_cap, true)
    assert.equal(vcr.cryptographically_proven.cegis_bounds.prng_seed_independent, true)
    assert.equal(vcr.hardware_attested.assurance, "hardware_tee")
    assert.equal(vcr.hardware_attested.vpc_tee_receipts.length, 1)
    assert.equal(vcr.empirically_estimated.assurance, "empirical_lower_bound")
    assert.equal(vcr.empirically_estimated.is_cryptographic_proof, false)
    assert.equal(vcr.empirically_estimated.analytical_circuit_estimates.length, 1)
    assert.equal(vcr.empirically_estimated.analytical_circuit_estimates[0].isCryptographicProof, false)
    assert.equal(vcr.empirically_estimated.analytical_circuit_estimates[0].kind, ANALYTICAL_CIRCUIT_MODEL_KIND)
    assert.equal(vcr.empirically_estimated.tier2_slm_lower_bound_score, 0.04)
    assert.equal(vcr.empirically_estimated.alpha_uplift, 1.35)
    assert.equal(vcr.empirically_estimated.uplifted_lower_bound, 0.054)
    assert.equal(vcr.non_bypass_boundary.mandatory, true)
    assert.equal(vcr.non_bypass_boundary.gateway_scope_only, true)
    assert.equal(vcr.non_bypass_boundary.attested_by_receipt, false)
    assert.match(vcr.non_bypass_boundary.disclosure, /firewall/i)
    assert.match(vcr.non_bypass_boundary.disclosure, /bypass/i)

    // Zero raw plaintext anywhere in serialized VCR JSON.
    const vcrJson = JSON.stringify(vcr)
    for (const secret of SYNTHETIC_SECRETS) {
      assert.equal(vcrJson.includes(secret), false, `Plaintext leaked into VCR JSON: ${secret}`)
    }

    // Full verification passes when given both trusted public keys (and allowMockAttestation for mock TEE stamp).
    const verified = verifyVcrReceipt(vcr, {
      observerPublicKey: observerProxy.publicKeyPem,
      teePublicKey: teeKeys.publicKeyPem,
      expectedPolicyHash: POLICY_HASH,
      expectedEnclaveMeasurement: teeMeasurement,
      allowMockAttestation: true,
    })
    assert.equal(verified.valid, true, verified.errors.join("; "))
    assert.deepEqual(Object.values(verified.checks).every(Boolean), true)

    // Fail closed if allowMockAttestation is omitted for a mock VPC TEE receipt.
    const rejectedMockTee = verifyVcrReceipt(vcr, {
      observerPublicKey: observerProxy.publicKeyPem,
      teePublicKey: teeKeys.publicKeyPem,
      expectedPolicyHash: POLICY_HASH,
      expectedEnclaveMeasurement: teeMeasurement,
    })
    assert.equal(rejectedMockTee.valid, false)
    assert.equal(rejectedMockTee.checks.teeReceipts, false)

    // Fail closed if observerPublicKey or teePublicKey is missing or wrong.
    assert.equal(
      verifyVcrReceipt(vcr, { teePublicKey: teeKeys.publicKeyPem, allowMockAttestation: true }).valid,
      false,
    )
    assert.equal(
      verifyVcrReceipt(vcr, { observerPublicKey: observerProxy.publicKeyPem, allowMockAttestation: true }).valid,
      false,
    )

    // Fail closed if non_bypass_boundary is stripped or weakened.
    const withoutBoundary = structuredClone(vcr)
    delete withoutBoundary.non_bypass_boundary
    assert.equal(
      verifyVcrReceipt(withoutBoundary, {
        observerPublicKey: observerProxy.publicKeyPem,
        teePublicKey: teeKeys.publicKeyPem,
        allowMockAttestation: true,
      }).valid,
      false,
    )

    const weakenedBoundary = structuredClone(vcr)
    weakenedBoundary.non_bypass_boundary.attested_by_receipt = true
    assert.equal(
      verifyVcrReceipt(weakenedBoundary, {
        observerPublicKey: observerProxy.publicKeyPem,
        teePublicKey: teeKeys.publicKeyPem,
        allowMockAttestation: true,
      }).valid,
      false,
    )

    // Fail closed if empirical score claims to be cryptographic or is smuggled into tier 1.
    const launderedEmpirical = structuredClone(vcr)
    launderedEmpirical.empirically_estimated.is_cryptographic_proof = true
    assert.equal(
      verifyVcrReceipt(launderedEmpirical, {
        observerPublicKey: observerProxy.publicKeyPem,
        teePublicKey: teeKeys.publicKeyPem,
        allowMockAttestation: true,
      }).valid,
      false,
    )

    const smuggledIntoCrypto = structuredClone(vcr)
    smuggledIntoCrypto.cryptographically_proven.alpha_uplift = 1.35
    const smuggledResult = verifyVcrReceipt(smuggledIntoCrypto, {
      observerPublicKey: observerProxy.publicKeyPem,
      teePublicKey: teeKeys.publicKeyPem,
      allowMockAttestation: true,
    })
    assert.equal(smuggledResult.valid, false)
    assert.equal(smuggledResult.checks.tierPartition, false)

    // CRITICAL NEGATIVE TEST: smuggling vole_izk_statements into cryptographically_proven MUST fail closed even with recomputed receiptDigest!
    const smuggledVole = structuredClone(vcr)
    smuggledVole.cryptographically_proven.tier1_wire_predicate.vole_izk_statements = [voleStmt]
    delete smuggledVole.receiptDigest
    smuggledVole.receiptDigest = computeReceiptDigest(smuggledVole)
    const smuggledVoleRes = verifyVcrReceipt(smuggledVole, {
      observerPublicKey: observerProxy.publicKeyPem,
      teePublicKey: teeKeys.publicKeyPem,
      allowMockAttestation: true,
    })
    assert.equal(smuggledVoleRes.valid, false)
    assert.equal(smuggledVoleRes.checks.tierPartition, false)
    assert.match(smuggledVoleRes.errors.join("; "), /vole_izk_statements/)

    // Fail closed if CEGIS observed bits exceed bit_cap.
    const exceededCegis = buildVcrReceipt({
      runId: "run-vcr-002",
      project: "helios-audit",
      chainEntries: chain.entries(),
      estimatorSummary: { cegisBitCap: 9, cegisObservedBits: 12 },
    })
    const exceededResult = verifyVcrReceipt(exceededCegis)
    assert.equal(exceededResult.valid, false)
    assert.equal(exceededResult.checks.cegisBounds, false)

    // Fail closed if raw vaultEntries array is smuggled into estimatorSummary.
    assert.throws(
      () =>
        buildVcrReceipt({
          runId: "run-vcr-003",
          project: "helios-audit",
          estimatorSummary: { vaultEntries: ["should-never-enter-vcr"] },
        }),
      /Forbidden plaintext\/secret field/,
    )

    // CRITICAL NEGATIVE TEST: Forged/unverified Horizon 2 RA-TLS quotes MUST cause checks.raTlsQuotes = false and valid = false!
    const vcrWithForgedRaTls = buildVcrReceipt({
      runId: "run-vcr-004",
      project: "helios-audit",
      chainEntries: chain.entries(),
      raTlsQuotes: [
        {
          completely_forged: true,
          signature: "NOT_VALID",
        },
      ],
    })
    assert.equal(vcrWithForgedRaTls.hardware_attested.horizon2_ra_tls_quotes.length, 1)
    const forgedRaRes = verifyVcrReceipt(vcrWithForgedRaTls)
    assert.equal(forgedRaRes.valid, false)
    assert.equal(forgedRaRes.checks.raTlsQuotes, false)

    // Valid mock RA-TLS quote in VCR: REJECTED when allowMockAttestation is omitted/false, PASSES ONLY when explicitly allowed + verified against raTlsPolicy!
    const hwKeys = generateHardwareAttestationKeyPair()
    const tlsExporterKey = crypto.randomBytes(32)
    const nonce = crypto.randomBytes(16).toString("hex")
    const nowMs = 1_800_000_000_000
    const mockQuote = createMockHardwareQuote({
      cpuMeasurement: "tdx-mrtd-mock-v1",
      gpuMeasurement: "nvidia-h100-cc-v1",
      runtimeDigest: sha256Hex("zero-log-runtime-v1"),
      weightMerkleRoot: sha256Hex("model-weights-v1"),
      zeroLoggingConfigHash: sha256Hex("zero-logging-true"),
      tlsExporterKey,
      nonce,
      issuedAtMs: nowMs - 1_000,
      expiresAtMs: nowMs + 60_000,
      hardwareSigningKey: hwKeys.privateKey,
    })
    const vcrWithMockRaTls = buildVcrReceipt({
      runId: "run-vcr-005",
      project: "helios-audit",
      chainEntries: chain.entries(),
      raTlsQuotes: [mockQuote],
    })
    const raTlsPolicy = {
      hardwarePublicKey: hwKeys.publicKeyPem,
      tlsExporterKey,
      expectedNonce: nonce,
      allowedCpuMeasurements: ["tdx-mrtd-mock-v1"],
      allowedGpuMeasurements: ["nvidia-h100-cc-v1"],
      allowedRuntimeDigests: [sha256Hex("zero-log-runtime-v1")],
      pinnedWeightMerkleRoot: sha256Hex("model-weights-v1"),
      expectedZeroLoggingConfigHash: sha256Hex("zero-logging-true"),
      nowMs,
    }
    const deniedByDefault = verifyVcrReceipt(vcrWithMockRaTls, { raTlsPolicy })
    assert.equal(deniedByDefault.valid, false)
    assert.equal(deniedByDefault.checks.raTlsQuotes, false)
    assert.match(deniedByDefault.errors.join("; "), /mock_attestation_rejected_in_production/)

    const acceptedMock = verifyVcrReceipt(vcrWithMockRaTls, {
      raTlsPolicy,
      allowMockAttestation: true,
    })
    assert.equal(acceptedMock.valid, true, acceptedMock.errors.join("; "))
    assert.equal(acceptedMock.checks.raTlsQuotes, true)
  } finally {
    await observerProxy.close()
    await new Promise((resolve) => targetServer.close(resolve))
  }
})

test("createObserverProxy handles opaque ciphertext and pipelined CONNECT head bytes accurately", async () => {
  const proxy = await createObserverProxy()
  const received = []
  const serverReply = crypto.randomBytes(96)

  const echoPeer = net.createServer((socket) => {
    const chunks = []
    socket.on("data", (chunk) => chunks.push(chunk))
    socket.on("end", () => {
      received.push(Buffer.concat(chunks))
      socket.end(serverReply)
    })
  })
  await new Promise((resolve) => echoPeer.listen(0, "127.0.0.1", resolve))
  const peerPort = echoPeer.address().port

  try {
    // Send raw HTTP CONNECT plus pipelined ciphertext bytes in one TCP write.
    const clientOpaque = Buffer.concat([Buffer.from([0x99, 0xaa, 0xbb, 0xcc]), crypto.randomBytes(120)])
    const reply = await new Promise((resolve, reject) => {
      const sock = net.connect(proxy.port, proxy.host, () => {
        const reqHead = Buffer.from(`CONNECT 127.0.0.1:${peerPort} HTTP/1.1\r\nHost: 127.0.0.1:${peerPort}\r\n\r\n`)
        sock.write(Buffer.concat([reqHead, clientOpaque]))
        sock.end()
      })
      const parts = []
      sock.on("data", (chunk) => parts.push(chunk))
      sock.on("end", () => resolve(Buffer.concat(parts)))
      sock.on("error", reject)
    })

    const headerEnd = reply.indexOf("\r\n\r\n")
    assert.ok(headerEnd > 0)
    assert.ok(reply.subarray(0, headerEnd).toString("utf8").startsWith("HTTP/1.1 200"))
    assert.deepEqual(reply.subarray(headerEnd + 4), serverReply)
    assert.deepEqual(received[0], clientOpaque)

    const [commitment] = await proxy.waitForCommitments(1)
    assert.equal(commitment.clientBytes, clientOpaque.length)
    assert.equal(commitment.serverBytes, serverReply.length)
    assert.equal(commitment.clientCiphertextSha256, sha256Hex(clientOpaque))
    assert.equal(commitment.serverCiphertextSha256, sha256Hex(serverReply))
    assert.equal(commitment.tls.framingDetected, false)
    assert.equal(verifyObserverSignature(commitment, proxy.publicKeyPem), true)
  } finally {
    await proxy.close()
    await new Promise((resolve) => echoPeer.close(resolve))
  }
})

// ---------------------------------------------------------------------------
// 7. Locally Openable Commitments (localVaultSeed + HMAC-SHA3-256 + Dual Hash)
// ---------------------------------------------------------------------------

test("locally openable commitments derive deterministic HMAC-SHA3-256 salts, open C_X/C_V/C_K/R_secrets locally, leak zero salts, and fail on tampered payload or wrong seed", () => {
  const localVaultSeed = crypto.randomBytes(32)
  const wrongSeed = crypto.randomBytes(32)
  const runId = "run-local-open-001"

  // Exact HMAC-SHA3-256(localVaultSeed, "mosler-commit-salt/v1|" + runId + "|" + seq + "|" + slot)
  const derivedX = deriveCommitmentSalt(localVaultSeed, { runId, seq: 1, slot: "C_X" })
  const expectedManualX = crypto
    .createHmac("sha3-256", localVaultSeed)
    .update(`${COMMITMENT_SALT_DOMAIN}|${runId}|1|C_X`, "utf8")
    .digest("hex")
  assert.equal(derivedX, expectedManualX)
  assert.match(derivedX, /^[0-9a-f]{64}$/)
  assert.notEqual(derivedX, deriveCommitmentSalt(wrongSeed, { runId, seq: 1, slot: "C_X" }))
  assert.notEqual(derivedX, deriveCommitmentSalt(localVaultSeed, { runId, seq: 2, slot: "C_X" }))
  assert.notEqual(derivedX, deriveCommitmentSalt(localVaultSeed, { runId, seq: 1, slot: "C_V" }))

  // Standalone createHidingCommitment with localVaultSeed returns dual-hash + opening metadata.
  const payload = "Confidential merger brief for Project Helios"
  const c = createHidingCommitment(payload, {
    localVaultSeed,
    scope: { runId, seq: 1, slot: "C_X" },
  })
  assert.equal(c.saltHex, derivedX)
  assert.match(c.commitment, /^[0-9a-f]{64}$/)
  assert.match(c.sha3_256, /^[0-9a-f]{64}$/)
  assert.equal(c.opening.derivation, "hmac-sha3-256")
  assert.equal(c.opening.saltHex, derivedX)

  // Local opening succeeds with matching seed/salt and fails on tampered payload or wrong seed.
  assert.equal(openHidingCommitment(c.commitment, payload, derivedX).valid, true)
  assert.equal(openHidingCommitment({ commitment: c.commitment, sha3_256: c.sha3_256 }, payload, derivedX).valid, true)
  assert.equal(openHidingCommitment(c.commitment, `${payload}!`, derivedX).valid, false)
  assert.equal(
    openHidingCommitment(c.commitment, payload, deriveCommitmentSalt(wrongSeed, { runId, seq: 1, slot: "C_X" })).valid,
    false,
  )
  assert.equal(
    openHidingCommitment(c.commitment, payload, derivedX, { expectedSha3_256: sha3_256Hex("tampered") }).valid,
    false,
  )

  // R_secrets deterministic local opening with localVaultSeed.
  const merkle = buildSecretMerkleRoot(SYNTHETIC_SECRETS, { localVaultSeed, runId, seq: 1 })
  assert.equal(merkle.saltDerivation, "hmac-sha3-256")
  assert.match(merkle.sha3_256, /^[0-9a-f]{64}$/)

  const leaf0Salt = deriveCommitmentSalt(localVaultSeed, { runId, seq: 1, slot: "R_secrets[0]" })
  const openings = merkle.localOpenings()
  assert.equal(openings[0].saltHex, leaf0Salt)
  const leaf0Proof = merkle.proveInclusion(openings[0].leafHash)
  assert.equal(openSecretMerkleLeaf(merkle.root, SYNTHETIC_SECRETS[0], leaf0Salt, leaf0Proof).valid, true)
  assert.equal(openSecretMerkleLeaf(merkle.root, "wrong-secret", leaf0Salt, leaf0Proof).valid, false)
  assert.equal(
    openSecretMerkleLeaf(
      merkle.root,
      SYNTHETIC_SECRETS[0],
      deriveCommitmentSalt(wrongSeed, { runId, seq: 1, slot: "R_secrets[0]" }),
      leaf0Proof,
    ).valid,
    false,
  )

  // Zero salts leaked into serialized Merkle JSON.
  const merkleJson = JSON.stringify(merkle)
  assert.equal(merkleJson.includes(leaf0Salt), false)

  // Commitment chain with localVaultSeed opens C_X, C_V, C_K deterministically from public entry only.
  const preMask = `Analyze ${SYNTHETIC_SECRETS[0]} valuation`
  const wire = Buffer.from(JSON.stringify({ masked: "ENTITY_1", turn: 1 }))
  const chain = createCommitmentChain({ policyHash: POLICY_HASH, localVaultSeed, runId })
  const entry = chain.append({
    preMaskInput: preMask,
    wireBytes: wire,
    secretMerkleRoot: merkle,
    meta: { turn: 1 },
  })
  assert.match(entry.commitments.sha3_256.C_X, /^[0-9a-f]{64}$/)
  assert.match(entry.commitments.sha3_256.C_V, /^[0-9a-f]{64}$/)
  assert.match(entry.commitments.sha3_256.C_K, /^[0-9a-f]{64}$/)
  assert.equal(chain.verify().valid, true)

  // Zero salts leaked into public chain JSON.
  const chainMeta = chain.getOpeningMetadata(1)
  assert.equal(chainMeta.salts.C_X, derivedX)
  const chainJson = JSON.stringify(chain.toJSON())
  assert.equal(chainJson.includes(chainMeta.salts.C_X), false)
  assert.equal(chainJson.includes(chainMeta.salts.C_V), false)
  assert.equal(chainJson.includes(chainMeta.salts.C_K), false)

  // Customer re-opens public entry later using ONLY localVaultSeed + runId + original payloads!
  const openedOk = openCommitmentEntry(entry, {
    preMaskInput: preMask,
    wireBytes: wire,
    secretMerkleRoot: merkle,
    localVaultSeed,
    runId,
  })
  assert.equal(openedOk.valid, true)
  assert.equal(openedOk.opened.C_X.valid, true)
  assert.equal(openedOk.opened.C_V.valid, true)
  assert.equal(openedOk.opened.C_K.valid, true)

  // Tampered payload or wrong seed fails opening.
  assert.equal(
    openCommitmentEntry(entry, { preMaskInput: "tampered", localVaultSeed, runId }).valid,
    false,
  )
  assert.equal(
    openCommitmentEntry(entry, { preMaskInput: preMask, wireBytes: wire, localVaultSeed: wrongSeed, runId }).valid,
    false,
  )

  // Tampering with sha3_256 on entry breaks hash-chain verification!
  const tamperedSha3Chain = chain.entries()
  tamperedSha3Chain[0].commitments.sha3_256.C_V = sha3_256Hex("tampered")
  assert.equal(verifyCommitmentChain(tamperedSha3Chain).valid, false)
})

// ---------------------------------------------------------------------------
// 8. Timing Channel Quantization Enforcement in verifyVcrReceipt
// ---------------------------------------------------------------------------

test("verifyVcrReceipt enforces timing_channel_quantized when requireTimingQuantization or H1_CEGIS + strictTiming is set", () => {
  const chain = createCommitmentChain({ policyHash: POLICY_HASH })
  chain.append({ preMaskInput: "x", wireBytes: "y", meta: { turn: 1 } })

  const unquantized = buildVcrReceipt({
    runId: "run-timing-001",
    project: "timing-audit",
    mode: "H1_CEGIS",
    chainEntries: chain.entries(),
    estimatorSummary: { cegisBitCap: 9, cegisObservedBits: 3, timingChannelQuantized: false },
  })
  assert.equal(unquantized.cryptographically_proven.cegis_bounds.timing_channel_quantized, false)

  // Without strict timing flag, default check still validates schema/boolean.
  assert.equal(verifyVcrReceipt(unquantized).valid, true)

  // With requireTimingQuantization: true -> FAILS CLOSED!
  const reqRes = verifyVcrReceipt(unquantized, { requireTimingQuantization: true })
  assert.equal(reqRes.valid, false)
  assert.equal(reqRes.checks.timingChannel, false)

  // With mode === "H1_CEGIS" and strictTiming: true -> FAILS CLOSED!
  const strictRes = verifyVcrReceipt(unquantized, { strictTiming: true })
  assert.equal(strictRes.valid, false)
  assert.equal(strictRes.checks.timingChannel, false)

  // Quantized receipt passes both checks cleanly.
  const quantized = buildVcrReceipt({
    runId: "run-timing-002",
    project: "timing-audit",
    mode: "H1_CEGIS",
    chainEntries: chain.entries(),
    estimatorSummary: { cegisBitCap: 9, cegisObservedBits: 3, timingChannelQuantized: true },
  })
  const okRes = verifyVcrReceipt(quantized, { requireTimingQuantization: true, strictTiming: true })
  assert.equal(okRes.valid, true, okRes.errors.join("; "))
  assert.equal(okRes.checks.timingChannel, true)
})

// ---------------------------------------------------------------------------
// 9. Post-Quantum Triple-Witness VCR Receipt Signing & Tamper Rejection
// ---------------------------------------------------------------------------

test("signVcrReceiptPq and verifyVcrReceiptPq enforce Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256f Triple-Witness signatures and reject tampering or stripping", () => {
  const pqKeys = generateTripleWitnessKeyPair()
  const attackerKeys = generateTripleWitnessKeyPair()
  const chain = createCommitmentChain({ policyHash: POLICY_HASH })
  chain.append({ preMaskInput: "pq-prompt", wireBytes: '{"masked":"TOK_1"}', meta: { turn: 1 } })

  // 1. Standalone signVcrReceiptPq / verifyVcrReceiptPq
  const unsigned = buildVcrReceipt({
    runId: "run-pq-001",
    project: "pqc-audit",
    chainEntries: chain.entries(),
    estimatorSummary: { timingChannelQuantized: true },
  })
  const signed = signVcrReceiptPq(unsigned, pqKeys)
  assert.equal(signed.pq_witness.schema, VCR_PQ_ENVELOPE_SCHEMA)
  assert.equal(signed.pq_witness.scheme, "triple-witness-v1")

  const pqOk = verifyVcrReceiptPq(signed, pqKeys.publicKeys)
  assert.equal(pqOk.valid, true, pqOk.errors.join("; "))
  assert.deepEqual(pqOk.families, { ed25519: true, mlDsa87: true, slhDsaShake256f: true })

  // Full verifyVcrReceipt with pqPublicKeys passes and reports checks.pqWitness = true.
  const fullOk = verifyVcrReceipt(signed, { pqPublicKeys: pqKeys.publicKeys, requirePqWitness: true })
  assert.equal(fullOk.valid, true, fullOk.errors.join("; "))
  assert.equal(fullOk.checks.pqWitness, true)

  // Missing pqPublicKeys fails closed (never trusts unpinned embedded key).
  assert.equal(verifyVcrReceiptPq(signed, null).valid, false)
  assert.equal(verifyVcrReceipt(signed).valid, false)

  // Wrong / attacker key fails closed.
  assert.equal(verifyVcrReceiptPq(signed, attackerKeys.publicKeys).valid, false)

  // 1-bit tamper in each of the 3 signature families fails closed!
  for (const field of ["ed25519", "ml_dsa_87", "slh_dsa_shake_256f"]) {
    const mutated = structuredClone(signed)
    const raw = Buffer.from(mutated.pq_witness.signatures[field], "base64url")
    raw[Math.floor(raw.length / 2)] ^= 0x01
    mutated.pq_witness.signatures[field] = raw.toString("base64url")
    const res = verifyVcrReceiptPq(mutated, pqKeys.publicKeys)
    assert.equal(res.valid, false, `1-bit tamper in ${field} MUST fail`)
  }

  // Tampering with receipt body (even with recomputed receiptDigest!) fails PQ signature.
  const tamperedBody = structuredClone(signed)
  tamperedBody.project = "tampered-project"
  const { receiptDigest: _d, pq_witness: savedWitness, ...bodyNoDigest } = tamperedBody
  tamperedBody.receiptDigest = computeReceiptDigest(bodyNoDigest)
  tamperedBody.pq_witness = savedWitness
  assert.equal(verifyVcrReceiptPq(tamperedBody, pqKeys.publicKeys).valid, false)

  // 2. buildVcrReceipt({ pqKeyBundle }) binds pq_key_fingerprint inside receiptDigest to block PQ strip-downgrade!
  const boundSigned = buildVcrReceipt({
    runId: "run-pq-002",
    project: "pqc-bound-audit",
    chainEntries: chain.entries(),
    pqKeyBundle: pqKeys,
  })
  assert.equal(boundSigned.pq_key_fingerprint, pqKeys.publicKeys.fingerprint)
  assert.equal(verifyVcrReceipt(boundSigned, { pqPublicKeys: pqKeys.publicKeys }).valid, true)

  // Stripping pq_witness from a pq_key_fingerprint-bound receipt FAILS CLOSED!
  const stripped = structuredClone(boundSigned)
  delete stripped.pq_witness
  const strippedRes = verifyVcrReceipt(stripped, { pqPublicKeys: pqKeys.publicKeys })
  assert.equal(strippedRes.valid, false)
  assert.equal(strippedRes.checks.pqWitness, false)
})

// ---------------------------------------------------------------------------
// 10. Observer Proxy FIPS 204 ML-DSA-87 Co-Signing
// ---------------------------------------------------------------------------

test("createObserverProxy supports optional ML-DSA-87 co-signing alongside Ed25519 and rejects stripped or tampered PQ signatures", async () => {
  const mlDsaKeys = generateMlDsaKeyPair("ml-dsa-87")
  const proxy = await createObserverProxy({ mlDsaKeyPair: mlDsaKeys })
  const serverReply = crypto.randomBytes(48)

  const peer = net.createServer((socket) => {
    socket.on("data", () => {})
    socket.on("end", () => socket.end(serverReply))
  })
  await new Promise((resolve) => peer.listen(0, "127.0.0.1", resolve))
  const peerPort = peer.address().port

  try {
    await new Promise((resolve, reject) => {
      const req = http.request({
        host: proxy.host,
        port: proxy.port,
        method: "CONNECT",
        path: `127.0.0.1:${peerPort}`,
      })
      req.on("connect", (res, socket) => {
        if (res.statusCode !== 200) return reject(new Error(`CONNECT status ${res.statusCode}`))
        socket.resume()
        socket.on("end", resolve)
        socket.on("error", reject)
        socket.end(crypto.randomBytes(64))
      })
      req.on("error", reject)
      req.end()
    })

    const [commitment] = await proxy.waitForCommitments(1)
    assert.equal(commitment.signatureAlgorithm, "Ed25519+ML-DSA-87")
    assert.equal(typeof commitment.mlDsaSignature, "string")
    assert.ok(proxy.mlDsaPublicKeyPem)

    // Valid Ed25519 + ML-DSA-87 verification passes.
    assert.equal(
      verifyObserverSignature(commitment, proxy.publicKeyPem, {
        mlDsaPublicKeyPem: proxy.mlDsaPublicKeyPem,
        requireMlDsa: true,
      }),
      true,
    )

    // Missing mlDsaPublicKeyPem fails closed when commitment declares Ed25519+ML-DSA-87.
    assert.equal(verifyObserverSignature(commitment, proxy.publicKeyPem), false)

    // Stripping mlDsaSignature fails closed (signatureAlgorithm & fingerprint are Ed25519-signed).
    const stripped = { ...commitment }
    delete stripped.mlDsaSignature
    assert.equal(
      verifyObserverSignature(stripped, proxy.publicKeyPem, { mlDsaPublicKeyPem: proxy.mlDsaPublicKeyPem }),
      false,
    )

    // 1-bit tamper in ML-DSA-87 signature fails closed.
    const mlBuf = Buffer.from(commitment.mlDsaSignature, "base64")
    mlBuf[10] ^= 0x01
    assert.equal(
      verifyObserverSignature(
        { ...commitment, mlDsaSignature: mlBuf.toString("base64") },
        proxy.publicKeyPem,
        { mlDsaPublicKeyPem: proxy.mlDsaPublicKeyPem },
      ),
      false,
    )
  } finally {
    await proxy.close()
    await new Promise((resolve) => peer.close(resolve))
  }
})
