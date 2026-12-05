# Security Policy & Coordinated Vulnerability Disclosure

**ZKBOM (`ZK-SBOM-PASSPORT v7.4.1` · wire spec `v7.4.0`)** follows European Cyber Resilience Act (Regulation (EU) 2024/2847 Art. 13(6)) and ISO/IEC 29147 principles for Coordinated Vulnerability Disclosure (CVD).

Official RFC 9116 disclosure manifest: [`https://zkbom.com/.well-known/security.txt`](https://zkbom.com/.well-known/security.txt) · Official channels: [`zkbom.com`](https://zkbom.com) · [`LinkedIn`](https://www.linkedin.com/company/zkbom/) · [`Bluesky (@zkbom.com)`](https://bsky.app/profile/zkbom.com) · [`Fediverse (@zkbom@zkbom.com)`](https://social.zkbom.com/@zkbom) · [`RSS Releases`](https://zkbom.com/feed.xml)

---

## 1. Supported Protocol & Verifier Versions

| Protocol Version | Security Support Status | Baseline Guarantee |
| :--- | :--- | :--- |
| `7.4.x` (`v7.4.1` release · `v7.4.0` wire spec) | Supported | Active release: sole public zero-GPL PQ-only offline verifier (`zkbom-airgapped-verifier-v7.4-pq.html`, `854,921 B`), fail-closed `zk-sbom-trust-pins/v1` parity, Round 12 DoS/ASN.1/DER/mTLS hardening, M25/M26 PQC hardening (`24/24` suites / `85/85` tests `PASS`), zero-import `545,381 B` STARK WASM verifier, `0` known npm/Cargo advisories |
| `7.3.x` | Critical security fixes only | Upgrade to `7.4.1` for Zero-TOFU `zk-sbom-trust-pins/v1` enforcement, Ingress HTTPS re-encryption, and leaf-DER TLS pinning |
| `< 7.3.0` | End of Life | Unsupported; upgrade to `7.4.x` |

---

## 2. In-Scope Security Boundaries

Security researchers and auditors are invited to report vulnerabilities affecting:

1. **Cryptographic & Zero-Knowledge Soundness:**
   - Constraint soundness, witness leakage, or `CWE-789` memory-exhaustion vectors in the `128`-bit Winterfell STARK verifier / `545,381 B` WebAssembly module
   - Clean-room BN254 Poseidon permutation deviations (`ePrint 2019/458` reference parity)
   - Dual `Ed25519 + ML-DSA-65 / ML-DSA-87` downgrade, mixed-field, or canonical JCS malleability bypasses
2. **Trust-Root Pinning, TSA, SD-JWT & Schema Validation:**
   - `zk-sbom-trust-pins/v1` bypasses (`CA:TRUE` validation, `16,384`-node limit, secret-key smuggling, non-override precedence)
   - RFC 3161 ASN.1 DER timestamp parser / X.509 extension or `pathLenConstraint` bypasses (`MAX_DER_DEPTH = 32`)
   - EU DPP `SD-JWT VC` disclosure hashing, Bitstring Status List, DID resolution, or RFC 9162 SCITT consistency proof flaws
3. **Air-Gapped Web Verifier & Sovereign Edge Infrastructure (`zkbom.com`):**
   - `connect-src 'none'` / `Content-Security-Policy` bypasses, DOM XSS sinks, or unauthorized outbound network requests in `zkbom-airgapped-verifier-v7.4-pq.html` or any zero-upload validator on [`zkbom.com`](https://zkbom.com)

Out of scope: automated volumetric DoS/flooding against `zkbom.com`, social engineering, and reports lacking a concrete minimal reproduction.

---

## 3. Private Reporting & Response SLAs

**Do NOT open public GitHub issues for undisclosed vulnerabilities.**

Send encrypted or detailed private vulnerability reports directly to:

- **Primary Security Contact:** [`security@zkbom.com`](mailto:security@zkbom.com)
- **RFC 9116 Policy:** [`https://zkbom.com/security`](https://zkbom.com/security)

Please include:
- A minimal deterministic reproduction (malformed JSON/CBOR/DER input, synthetic test vector, or PoC)
- Affected release/protocol version (`v7.4.1` / wire `v7.4.0`), schema identifier, or verified SHA-256 of the air-gapped HTML bundle

| Severity (CVSS v4.0 / Soundness Impact) | Initial Acknowledgment | Triage & Reproduction | Target Fix & Advisory SLA |
| :--- | :---: | :---: | :---: |
| **Critical** (ZK soundness break, signature forgery, sandbox escape) | `<= 24 hours` | `<= 48 hours` | `<= 7 days` |
| **High** (Trust-pin/TSA/VC bypass, verifier memory exhaustion DoS) | `<= 48 hours` | `<= 5 days` | `<= 14 days` |
| **Medium / Low** (Non-default parser edge cases, schema ambiguity) | `<= 5 business days` | `<= 10 days` | Next minor or patch release |
