# Tight Core v1.0 benchmarks

From the repository root, run `node scripts/bench.mjs`. The script uses only Node built-ins and the two source modules. It prints the machine and runtime, per-operation latencies, and measured lengths. A failed round trip or verification assertion terminates the run with an error.

## Reference run

Intel(R) Core(TM) i5-14400F, Windows_NT 10.0.26300 x64, Node.js v24.15.0, OpenSSL 3.5.5. The command exited 0. Each row measures one synchronous public API call with `performance.now()` after one untimed warm-up. The p50 is the middle observation and the mean is the arithmetic mean. Assertions run outside the timed interval. Keys, signatures and encapsulations use the native random source.

| Operation | Samples | p50 (ms) | Mean (ms) |
|---|---:|---:|---:|
| X-Wing key generation | 51 | 0.1709 | 0.2024 |
| X-Wing encapsulation, expanded public key | 51 | 0.1319 | 0.1645 |
| X-Wing decapsulation, expanded private key | 51 | 0.0735 | 0.0792 |
| Dual-AEAD v2 seal | 101 | 0.0292 | 0.0395 |
| Dual-AEAD v2 open | 101 | 0.0225 | 0.0349 |
| Fast turn sign | 51 | 0.8465 | 0.9526 |
| Fast turn verify | 51 | 0.6611 | 0.6916 |
| 64-leaf Merkle tree build | 101 | 0.4597 | 0.5462 |
| Inclusion proof verify, leaf 37 (zero-based) | 101 | 0.0239 | 0.0263 |
| Triple-Witness root sign, SHAKE-256f | 5 | 101.6531 | 102.2773 |
| Triple-Witness root verify, SHAKE-256f | 21 | 3.7156 | 3.7657 |
| Triple-Witness root sign, SHAKE-256s | 5 | 929.4617 | 948.8511 |
| Triple-Witness root verify, SHAKE-256s | 21 | 2.1635 | 2.2077 |

The AEAD and turn-receipt payloads are 1,024 bytes. AEAD uses 8 bytes of additional authenticated data. The tree takes 64 precomputed dual-hash strings. Proof extraction, key setup for signatures, and JSON serialization are outside the timed calls. Signature verification uses the separately held public keys. Results describe serial, in-process latency on this machine. System load, CPU, OpenSSL build and sampling variation affect subsequent runs, particularly the five-sample signing rows.

## Sizes from the same run

| Item | Bytes |
|---|---:|
| X-Wing seed / raw public key / encapsulation / shared secret | 32 / 1,216 / 1,120 / 32 |
| Dual-AEAD envelope for 1,024 bytes | 1,089 |
| Merkle root, raw dual digest / printable text | 64 / 129 |
| Six-sibling proof for leaf 37, compact UTF-8 JSON | 1,301 |

| Signed object | Ed25519 | ML-DSA-87 | SLH-DSA | Total raw signatures | Complete compact UTF-8 JSON |
|---|---:|---:|---:|---:|---:|
| Fast turn | 64 | 4,627 | — | 4,691 | 10,758 |
| Root with SHAKE-256f | 64 | 4,627 | 49,856 | 54,547 | 77,663 |
| Root with SHAKE-256s | 64 | 4,627 | 29,792 | 34,483 | 50,911 |

JSON lengths include the base64url signatures, public keys, fingerprints and other receipt fields. Adding metadata to a root changes its serialized size.
