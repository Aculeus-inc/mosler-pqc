# Security policy

Report suspected vulnerabilities privately to **security@aculeus.ai**. Include the affected package version or commit, Node and OpenSSL versions, the API or verifier involved, the expected security property, and what you observed. A minimal synthetic input or failing test helps maintainers investigate. Keep signing material, opening seeds, TLS exporter secrets, production receipts, and personal data out of the report.

## Supported versions

Security reports are accepted for the 1.x release line on Node.js 24.5.0 or newer with OpenSSL 3.5.0 or newer and the required native algorithms enabled. The offline browser verifier has a narrower verification surface as described in the [specification](SPEC.md).

## In scope

- X-Wing key encoding, shared-secret derivation and low-order handling, Dual-AEAD framing and authentication, signature verification and domain separation.
- Receipt commitments, digest and key binding, Merkle inclusion and anchor verification, evidence classification and the optional witness requirement.
- Binary quote parsing, certificate and measurement pinning, session binding, replay handling and production rejection of mock evidence.
- Differences between a verifier's reported assurance and the checks it actually performs, including handling of malformed input or missing evidence in the browser and CLI.

The integrating system controls key custody, trust-anchor distribution, policy selection, network confinement and traffic routing. Receipts cover observed traffic. Empirical scores and circuit estimates cannot establish a cryptographic proof. Platform firmware, Node and OpenSSL have separate maintainers. Please describe any package-level impact when a finding involves those components.

## Coordinated disclosure

Maintainers triage the report privately, request missing evidence, and assess affected versions and deployment conditions. For a confirmed issue, maintainers coordinate a correction or mitigation and disclosure with the reporter. An advisory can identify the affected versions, impact, remediation and verification steps. Coordinate publication through the reporting address so users can act on accurate guidance.
