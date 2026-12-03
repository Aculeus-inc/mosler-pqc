// @ts-nocheck
// Lightweight HTTP CONNECT Observer Proxy for TLS-Bound Verifiable Compliance
// Receipts (VCR). Transparently tunnels raw TLS bytes between Gateway and
// Upstream while recording ONLY ciphertext metadata, TLS record framing hashes
// (ClientHello / ServerHello / C_req[0..N-1]), and an Ed25519 signature
// (optionally co-signed with FIPS 204 ML-DSA-87 on Node 24+ / OpenSSL 3.5+).
// Zero plaintext visibility. Zero external dependencies (Node 22+ built-ins).

import crypto from "node:crypto"
import http from "node:http"
import net from "node:net"
import { Transform } from "node:stream"
import { generateMlDsaKeyPair } from "../hybrid-pqc.mjs"
import { canonicalJson, sha256Hex } from "./commitments.mjs"

export const OBSERVER_SCHEMA = "zef.vcr.observer-commitment.v1"
const OBSERVER_SIG_DOMAIN = "zef-vcr:observer-commitment:v1\n"

const TLS_CONTENT_CHANGE_CIPHER_SPEC = 20
const TLS_CONTENT_ALERT = 21
const TLS_CONTENT_HANDSHAKE = 22
const TLS_CONTENT_APPLICATION_DATA = 23
const TLS_MAX_RECORD_PAYLOAD = 16384 + 256

function isValidTlsHeader(buf, offset) {
  const contentType = buf[offset]
  const major = buf[offset + 1]
  const minor = buf[offset + 2]
  const length = (buf[offset + 3] << 8) | buf[offset + 4]
  return (
    contentType >= TLS_CONTENT_CHANGE_CIPHER_SPEC &&
    contentType <= TLS_CONTENT_APPLICATION_DATA &&
    major === 0x03 &&
    minor <= 0x04 &&
    length <= TLS_MAX_RECORD_PAYLOAD
  )
}

// Incremental observer over one direction of raw TLS tunnel bytes.
// Never buffers plaintext or retains payload slices — only updates SHA-256
// digests and parses 5-byte TLS record headers to hash C_req[0..N-1].
export function createTlsRecordObserver(direction = "client") {
  const streamHash = crypto.createHash("sha256")
  let bytes = 0
  let framingEnabled = true
  let framingDetected = false
  let sawClientHello = false
  let sawServerHello = false
  let recordCount = 0
  let handshakeRecordCount = 0
  const applicationRecords = []

  // Small parser state machine across arbitrary TCP chunk boundaries.
  let headerBytes = Buffer.alloc(0)
  let inRecord = false
  let currentType = 0
  let currentDeclaredLen = 0
  let currentRemaining = 0
  let currentRecordHash = null
  let currentFirstPayloadByte = null

  function finishRecord() {
    const digest = currentRecordHash.digest("hex")
    recordCount++
    if (currentType === TLS_CONTENT_HANDSHAKE) {
      handshakeRecordCount++
      if (direction === "client" && currentFirstPayloadByte === 0x01) sawClientHello = true
      if (direction === "server" && currentFirstPayloadByte === 0x02) sawServerHello = true
    } else if (currentType === TLS_CONTENT_APPLICATION_DATA) {
      applicationRecords.push({
        index: applicationRecords.length,
        contentType: TLS_CONTENT_APPLICATION_DATA,
        length: currentDeclaredLen,
        sha256: digest,
      })
    }
    inRecord = false
    currentType = 0
    currentDeclaredLen = 0
    currentRemaining = 0
    currentRecordHash = null
    currentFirstPayloadByte = null
  }

  function update(chunk) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    if (buf.length === 0) return
    bytes += buf.length
    streamHash.update(buf)

    if (!framingEnabled) return

    let offset = 0
    while (offset < buf.length) {
      if (!inRecord) {
        const needed = 5 - headerBytes.length
        const take = Math.min(needed, buf.length - offset)
        headerBytes = Buffer.concat([headerBytes, buf.subarray(offset, offset + take)])
        offset += take
        if (headerBytes.length < 5) break

        if (!isValidTlsHeader(headerBytes, 0)) {
          // Stream is opaque ciphertext without TLS record framing (or truncated);
          // disable framing parser while keeping full-stream SHA-256 intact.
          framingEnabled = false
          headerBytes = Buffer.alloc(0)
          break
        }

        framingDetected = true
        currentType = headerBytes[0]
        currentDeclaredLen = (headerBytes[3] << 8) | headerBytes[4]
        currentRemaining = currentDeclaredLen
        currentRecordHash = crypto.createHash("sha256")
        currentRecordHash.update(headerBytes)
        currentFirstPayloadByte = null
        headerBytes = Buffer.alloc(0)
        inRecord = true

        if (currentRemaining === 0) {
          finishRecord()
        }
      } else {
        const take = Math.min(currentRemaining, buf.length - offset)
        const slice = buf.subarray(offset, offset + take)
        if (currentFirstPayloadByte === null && slice.length > 0) {
          currentFirstPayloadByte = slice[0]
        }
        currentRecordHash.update(slice)
        currentRemaining -= take
        offset += take
        if (currentRemaining === 0) {
          finishRecord()
        }
      }
    }
  }

  function finalize() {
    return {
      bytes,
      streamSha256: streamHash.digest("hex"),
      tlsFramingDetected: framingDetected,
      sawClientHello,
      sawServerHello,
      recordCount,
      handshakeRecordCount,
      applicationRecords: applicationRecords.map((rec) => ({ ...rec })),
    }
  }

  return { update, finalize }
}

function normalizeSigningKeys(signingKeyPair) {
  if (!signingKeyPair) {
    const pair = crypto.generateKeyPairSync("ed25519")
    const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString()
    return { privateKey: pair.privateKey, publicKey: pair.publicKey, publicKeyPem }
  }
  const privateKey =
    typeof signingKeyPair.privateKey === "string"
      ? crypto.createPrivateKey(signingKeyPair.privateKey)
      : signingKeyPair.privateKey
  const publicKey = signingKeyPair.publicKey
    ? typeof signingKeyPair.publicKey === "string"
      ? crypto.createPublicKey(signingKeyPair.publicKey)
      : signingKeyPair.publicKey
    : crypto.createPublicKey(privateKey)
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
  return { privateKey, publicKey, publicKeyPem }
}

function normalizeMlDsaSigningKeys(mlDsaKeyPair, enablePqCoSign) {
  if (!mlDsaKeyPair && !enablePqCoSign) {
    return null
  }
  if (!mlDsaKeyPair) {
    const pair = generateMlDsaKeyPair("ml-dsa-87")
    return {
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      publicKeyPem: pair.publicKeyPem,
      fingerprint: sha256Hex(pair.publicKeyPem),
    }
  }
  const privateKey =
    typeof mlDsaKeyPair.privateKey === "string" || Buffer.isBuffer(mlDsaKeyPair.privateKey)
      ? crypto.createPrivateKey(mlDsaKeyPair.privateKey)
      : mlDsaKeyPair.privateKey
  if (!privateKey || privateKey.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("mlDsaKeyPair.privateKey must be an ml-dsa-87 private key")
  }
  const publicKey = mlDsaKeyPair.publicKey
    ? typeof mlDsaKeyPair.publicKey === "string" || Buffer.isBuffer(mlDsaKeyPair.publicKey)
      ? crypto.createPublicKey(mlDsaKeyPair.publicKey)
      : mlDsaKeyPair.publicKey
    : crypto.createPublicKey(privateKey)
  if (publicKey.asymmetricKeyType !== "ml-dsa-87") {
    throw new TypeError("mlDsaKeyPair.publicKey must be an ml-dsa-87 public key")
  }
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
  return {
    privateKey,
    publicKey,
    publicKeyPem,
    fingerprint: sha256Hex(publicKeyPem),
  }
}

function parseConnectTarget(authority) {
  if (typeof authority !== "string" || authority.length === 0) return null
  let host
  let portStr
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]:")
    if (end === -1) return null
    host = authority.slice(1, end)
    portStr = authority.slice(end + 2)
  } else {
    const sep = authority.lastIndexOf(":")
    if (sep <= 0) return null
    host = authority.slice(0, sep)
    portStr = authority.slice(sep + 1)
  }
  if (!host || !/^\d{1,5}$/.test(portStr)) return null
  const port = Number(portStr)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { host, port }
}

function observerSigningPayload(commitment) {
  const { signature: _ignored, mlDsaSignature: _ignoredPq, ...unsigned } = commitment
  return Buffer.from(OBSERVER_SIG_DOMAIN + canonicalJson(unsigned), "utf8")
}

export function verifyObserverSignature(
  commitment,
  publicKeyPem,
  { mlDsaPublicKeyPem, requireMlDsa = false } = {},
) {
  if (!commitment || typeof commitment !== "object") return false
  if (typeof commitment.signature !== "string" || commitment.signature.length === 0) return false
  if (
    typeof commitment.transcriptId !== "string" ||
    typeof commitment.target !== "string" ||
    !Number.isInteger(commitment.clientBytes) ||
    !Number.isInteger(commitment.serverBytes) ||
    typeof commitment.clientCiphertextSha256 !== "string" ||
    typeof commitment.serverCiphertextSha256 !== "string"
  ) {
    return false
  }

  let resolvedEdKeyInput = publicKeyPem
  let resolvedMlDsaKeyInput = mlDsaPublicKeyPem
  if (
    publicKeyPem &&
    typeof publicKeyPem === "object" &&
    !Buffer.isBuffer(publicKeyPem) &&
    typeof publicKeyPem.asymmetricKeyType !== "string"
  ) {
    resolvedEdKeyInput = publicKeyPem.ed25519PublicKeyPem ?? publicKeyPem.publicKeyPem ?? publicKeyPem.publicKey
    resolvedMlDsaKeyInput =
      resolvedMlDsaKeyInput ?? publicKeyPem.mlDsaPublicKeyPem ?? publicKeyPem.mlDsaPublicKey
  }

  if (!resolvedEdKeyInput) return false
  const payload = observerSigningPayload(commitment)
  try {
    const key =
      typeof resolvedEdKeyInput === "string" || Buffer.isBuffer(resolvedEdKeyInput)
        ? crypto.createPublicKey(resolvedEdKeyInput)
        : resolvedEdKeyInput
    if (key.asymmetricKeyType !== "ed25519") return false
    const sigBuf = Buffer.from(commitment.signature, "base64")
    if (sigBuf.length === 0) return false
    if (!crypto.verify(null, payload, key, sigBuf)) {
      return false
    }
  } catch {
    return false
  }

  // Enforce optional FIPS 204 ML-DSA-87 co-signature (fail closed on strip or tamper).
  const pqDeclared =
    commitment.signatureAlgorithm === "Ed25519+ML-DSA-87" ||
    commitment.mlDsaSignature !== undefined ||
    commitment.mlDsaPublicKeyFingerprint !== undefined

  if (pqDeclared || requireMlDsa || resolvedMlDsaKeyInput !== undefined) {
    if (typeof commitment.mlDsaSignature !== "string" || commitment.mlDsaSignature.length === 0) {
      return false
    }
    if (!resolvedMlDsaKeyInput) {
      return false
    }
    try {
      const mlKey =
        typeof resolvedMlDsaKeyInput === "string" || Buffer.isBuffer(resolvedMlDsaKeyInput)
          ? crypto.createPublicKey(resolvedMlDsaKeyInput)
          : resolvedMlDsaKeyInput
      if (mlKey.asymmetricKeyType !== "ml-dsa-87") return false
      if (commitment.mlDsaPublicKeyFingerprint !== undefined) {
        const expectedFp = sha256Hex(mlKey.export({ type: "spki", format: "pem" }).toString())
        if (commitment.mlDsaPublicKeyFingerprint !== expectedFp) return false
      }
      const mlSigBuf = Buffer.from(commitment.mlDsaSignature, "base64")
      if (mlSigBuf.length === 0) return false
      if (!crypto.verify(null, payload, mlKey, mlSigBuf)) {
        return false
      }
    } catch {
      return false
    }
  }

  return true
}

function createTapStream(observer) {
  return new Transform({
    transform(chunk, _encoding, callback) {
      observer.update(chunk)
      callback(null, chunk)
    },
  })
}

export async function createObserverProxy({
  signingKeyPair,
  mlDsaKeyPair,
  enablePqCoSign = false,
  host = "127.0.0.1",
  port = 0,
  allowTarget,
  connectTimeoutMs = 10_000,
  onCommitment,
} = {}) {
  const { privateKey, publicKeyPem } = normalizeSigningKeys(signingKeyPair)
  const mlDsaKeys = normalizeMlDsaSigningKeys(mlDsaKeyPair, enablePqCoSign)
  const publicKeyFingerprint = sha256Hex(publicKeyPem)
  const recorded = []
  const waiters = []
  const activeSockets = new Set()

  function notifyWaiters() {
    for (let i = waiters.length - 1; i >= 0; i--) {
      const waiter = waiters[i]
      if (recorded.length >= waiter.count) {
        clearTimeout(waiter.timer)
        waiters.splice(i, 1)
        waiter.resolve(recorded.map((entry) => structuredClone(entry)))
      }
    }
  }

  const server = http.createServer((_req, res) => {
    // Strictly a CONNECT tunnel observer; plaintext HTTP requests are refused.
    res.writeHead(405, { "content-type": "text/plain" })
    res.end("Observer proxy accepts HTTP CONNECT tunnels only")
  })

  server.on("connect", (req, clientSocket, head) => {
    activeSockets.add(clientSocket)
    clientSocket.once("close", () => activeSockets.delete(clientSocket))

    const parsed = parseConnectTarget(req.url)
    if (!parsed) {
      clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n")
      return
    }
    if (allowTarget && !allowTarget(parsed.host, parsed.port)) {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n")
      return
    }

    const transcriptId = crypto.randomUUID()
    const startedAt = new Date().toISOString()
    const target = `${parsed.host}:${parsed.port}`
    const clientObserver = createTlsRecordObserver("client")
    const serverObserver = createTlsRecordObserver("server")

    let connected = false
    let finalized = false
    let clientTap = null
    let serverTap = null
    let upstreamSocket = null

    const finalize = () => {
      if (finalized) return
      finalized = true
      const clientStats = clientObserver.finalize()
      const serverStats = serverObserver.finalize()
      const unsigned = {
        schema: OBSERVER_SCHEMA,
        transcriptId,
        target,
        timestamp: startedAt,
        finishedAt: new Date().toISOString(),
        clientBytes: clientStats.bytes,
        serverBytes: serverStats.bytes,
        clientCiphertextSha256: clientStats.streamSha256,
        serverCiphertextSha256: serverStats.streamSha256,
        tls: {
          framingDetected: clientStats.tlsFramingDetected || serverStats.tlsFramingDetected,
          clientHelloObserved: clientStats.sawClientHello,
          serverHelloObserved: serverStats.sawServerHello,
          clientRecordCount: clientStats.recordCount,
          serverRecordCount: serverStats.recordCount,
          clientApplicationRecords: clientStats.applicationRecords,
          serverApplicationRecordCount: serverStats.applicationRecords.length,
        },
        plaintextVisibility: "none",
        signatureAlgorithm: mlDsaKeys ? "Ed25519+ML-DSA-87" : "Ed25519",
        publicKeyFingerprint,
        ...(mlDsaKeys ? { mlDsaPublicKeyFingerprint: mlDsaKeys.fingerprint } : {}),
      }
      const signingBytes = observerSigningPayload(unsigned)
      const signature = crypto.sign(null, signingBytes, privateKey).toString("base64")
      const mlDsaSignature = mlDsaKeys
        ? crypto.sign(null, signingBytes, mlDsaKeys.privateKey).toString("base64")
        : undefined
      const commitment = Object.freeze({
        ...unsigned,
        signature,
        ...(mlDsaSignature ? { mlDsaSignature } : {}),
      })
      recorded.push(commitment)
      if (typeof onCommitment === "function") {
        try {
          onCommitment(structuredClone(commitment))
        } catch {}
      }
      notifyWaiters()
    }

    upstreamSocket = net.connect({ host: parsed.host, port: parsed.port })
    activeSockets.add(upstreamSocket)
    upstreamSocket.once("close", () => activeSockets.delete(upstreamSocket))
    upstreamSocket.setTimeout(connectTimeoutMs, () => {
      upstreamSocket.destroy(new Error(`Observer proxy connect timeout to ${target}`))
    })

    upstreamSocket.once("connect", () => {
      connected = true
      upstreamSocket.setTimeout(0)
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")

      clientTap = createTapStream(clientObserver)
      serverTap = createTapStream(serverObserver)

      if (head && head.length > 0) {
        clientObserver.update(head)
        upstreamSocket.write(head)
      }

      let clientDone = false
      let serverDone = false
      const markClientDone = () => {
        if (clientDone) return
        clientDone = true
        if (clientDone && serverDone) finalize()
      }
      const markServerDone = () => {
        if (serverDone) return
        serverDone = true
        if (clientDone && serverDone) finalize()
      }

      // Wait for the transform taps to finish processing all buffered bytes
      // before finalizing digests.
      clientTap.once("finish", markClientDone)
      clientTap.once("close", markClientDone)
      serverTap.once("finish", markServerDone)
      serverTap.once("close", markServerDone)

      clientSocket.once("close", () => {
        if (!clientTap.writableEnded) clientTap.end()
        if (!upstreamSocket.destroyed) upstreamSocket.end()
      })
      upstreamSocket.once("close", () => {
        if (!serverTap.writableEnded) serverTap.end()
        if (!clientSocket.destroyed) clientSocket.end()
      })

      clientSocket.pipe(clientTap).pipe(upstreamSocket)
      upstreamSocket.pipe(serverTap).pipe(clientSocket)
    })

    upstreamSocket.on("error", () => {
      if (!connected && !clientSocket.destroyed) {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n")
      } else {
        clientSocket.destroy()
      }
      if (connected) finalize()
    })

    clientSocket.on("error", () => {
      upstreamSocket.destroy()
      if (connected) finalize()
    })
  })

  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(port, host, () => {
      server.removeListener("error", reject)
      resolve()
    })
  })

  const address = server.address()
  const boundPort = typeof address === "object" && address ? address.port : port

  return {
    server,
    host,
    port: boundPort,
    url: `http://${host}:${boundPort}`,
    publicKeyPem,
    publicKeyFingerprint,
    mlDsaPublicKeyPem: mlDsaKeys?.publicKeyPem ?? null,
    mlDsaPublicKeyFingerprint: mlDsaKeys?.fingerprint ?? null,
    commitments: () => recorded.map((entry) => structuredClone(entry)),
    latestCommitment: () => (recorded.length ? structuredClone(recorded[recorded.length - 1]) : null),
    waitForCommitments: (count = 1, timeoutMs = 5_000) => {
      if (recorded.length >= count) {
        return Promise.resolve(recorded.map((entry) => structuredClone(entry)))
      }
      return new Promise((resolve, reject) => {
        const entry = {
          count,
          resolve,
          timer: setTimeout(() => {
            const idx = waiters.indexOf(entry)
            if (idx !== -1) waiters.splice(idx, 1)
            reject(new Error(`Timed out waiting for ${count} observer commitment(s); got ${recorded.length}`))
          }, timeoutMs),
        }
        waiters.push(entry)
      })
    },
    close: async () => {
      for (const waiter of waiters.splice(0)) clearTimeout(waiter.timer)
      for (const socket of activeSockets) socket.destroy()
      activeSockets.clear()
      server.closeAllConnections?.()
      await new Promise((resolve) => server.close(() => resolve()))
    },
  }
}
