# ZK-SBOM-PASSPORT Wire & Verification Specification v7.4.1 (Wire Spec v7.4.0)

- **Release Version:** `7.4.1` (`M24+R12+M25+M26` Audit & Fail-Closed PQC Hardening)
- **Wire Protocol Baseline:** `7.4.0` (`Milestone 24 · Round 12 Security Audit Baseline`)
- **Open Standard License:** Apache-2.0 ([`../LICENSE`](../LICENSE)) for specification text, canonical JSON/OpenAPI schemas, conformance vectors, and the Air-Gapped Verifier verification contract
- **Commercial Implementations:** Proprietary Enterprise Prover CLI/CI Runner, Kubernetes/Helm/Terraform/MCP Operators, Tier-2 Managed Confidential TEE Portal, and Tier-3 Zero-Source Forensics are licensed commercially by **SKOPION Intelligence** (`https://skopion.de` / `https://zkbom.com/#contact`)
- **Canonical Schemas:** [`../schemas/`](../schemas/) (`https://zkbom.com/schemas/`)
- **Official Channels:** [`zkbom.com`](https://zkbom.com) · [`GitHub`](https://github.com/SKOPION-Intelligence/zkbom-spec) · [`LinkedIn`](https://www.linkedin.com/company/zkbom/) · [`Bluesky (@zkbom.com)`](https://bsky.app/profile/zkbom.com) · [`Fediverse (@zkbom@zkbom.com)`](https://social.zkbom.com/@zkbom) · [`Zenodo DOI`](https://doi.org/10.5281/zenodo.24295340) · [`ORCID`](https://orcid.org/0009-0002-1713-9490) · [`RSS`](https://zkbom.com/feed.xml)

---

## 1. Cryptographic Primitives & Zero-Knowledge Circuit Geometry

### 1.1 Clean-Room BN254 Poseidon Hash
To eliminate GPL-3.0 dependency ambiguity and transitive npm supply-chain risk (`circomlibjs`), `ZK-SBOM-PASSPORT v7.0+` specifies a clean-room Grassi (`ePrint 2019/458`) BN254 Poseidon permutation bit-for-bit aligned to standard Circomlib test vectors:

1. **Field Modulus:** Prime scalar field $\mathbb{F}_r$ over BN254:
   `BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617`
2. **S-Box & Rounds:** $x^5$ S-box (`pow5`), $N_{\text{ROUNDS}\_F} = 8$ full rounds, and partial round counts `N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]` across arities `1..16` (`t = 2..17`).
3. **MDS & Constants:** Round constants are derived deterministically via Grain LFSR (`bits = 254`, `t`, `rP`); the Cauchy MDS matrix $M_{i,j} = (x_i + y_j)^{-1} \bmod r$ is derived from fixed seed coordinates.

### 1.2 128-Bit Formal ZK Trace-Blinded Winterfell STARK
1. **AIR Parameters:** `TRACE_WIDTH = 58`, `BLINDING_ROWS = 256`, `132` Algebraic Intermediate Representation (AIR) constraints, `24` boundary/trace assertions.
2. **Pre-Deserializer DoS Guard (`CWE-789`):** Verifiers execute zero-allocation `prevalidate_proof_bytes` before deserializing Winterfell FRI proof structures to reject malformed length prefixes natively and inside WebAssembly (`545,381 B` zero-import STARK WASM verifier).
3. **PLONK BN254 Chunk Proofs:** Supported alongside STARK proofs in the [`zk-sbom-passport-v1.schema.json`](../schemas/zk-sbom-passport-v1.schema.json) envelope.

### 1.3 Post-Quantum Hybrid Signatures (`FIPS 204` + `Ed25519`)
Passports and policy bundles enforce dual classical + lattice signatures serialized using RFC 8785 JSON Canonicalization Scheme (JCS):
- **Category 5 Profile (`--require-pq-level5`):** `Ed25519` (`32 B` public key, `64 B` signature) paired with NIST FIPS 204 `ML-DSA-87` (`2,592 B` public key, `4,627 B` signature, `COSE_ALG = -50`, VC suite `zkpass-ed25519-mldsa87-jcs-2026`).
- **Category 3 Profile:** `Ed25519` paired with NIST FIPS 204 `ML-DSA-65` (`1,952 B` public key, `3,309 B` signature, VC suite `zkpass-ed25519-mldsa65-jcs-2026`).
- **Mixed-Field Rejection:** Public key bundles mixing `mldsa65_*` and `mldsa87_*` attributes MUST be rejected fail-closed.
- **Hardware Custody Compatibility:** Supports AWS KMS (`ML_DSA_87` / `ML_DSA_65`) and HashiCorp Vault Transit (`vaultPrehashed = false` for Vault `1.18+` `ed25519` compatibility alongside PQ custody).

---

## 2. Fail-Closed Zero-TOFU Trust Pinning (`zk-sbom-trust-pins/v1`)

Protocol version `7.4.0` mandates uniform fail-closed trust-pin enforcement across CLI verifiers, Anchor Portal endpoints, MCP tools, Kubernetes admission webhooks, EU CRA Audit Dossiers, and offline verification stations (`SCHEMA_VERSION_TRUST_PINS = 'zk-sbom-trust-pins/v1'`).

Normative parser constraints (see synthetic structural example in [`../vectors/trust-pins-v1.example.json`](../vectors/trust-pins-v1.example.json)):

1. **Strict Top-Level Allowlist:** Only recognized keys (`schema_version`, `authority_keys`, `supplier_keys`, `aggregator_keys`, `supplier_keys_by_key_id`, `issuer_keys`, `exporter_keys`, `status_issuer_keys`, `revocation_keys`, `scitt_log_keys`, `tee_endorser_keys`, `expected_issuer_did`, `allowed_tee_measurements`, `trusted_tsa_root_pem`, `silicon_roots`, `min_tdx_tcb_svn`, `min_snp_tcb`, `revoked_cert_serials`) are permitted. Unknown keys MUST cause fail-closed rejection.
2. **Prototype & Secret Key Rejection:** Keys `__proto__`, `constructor`, `prototype`, `private_bundle`, `ed25519_pkcs8_pem`, `mldsa65_pkcs8_pem`, `mldsa87_pkcs8_pem`, or Unicode `\u`-escaped equivalents MUST be rejected immediately.
3. **Bounds & Resource Protection:** Maximum nesting depth `16`, maximum recursive node budget `16,384` nodes (`MAX_SAFE_TREE_NODES`), and maximum raw trust-pins payload size `4 MiB` (`4,194,304` bytes) checked both pre-read and post-read.
4. **Root Certificate Validation:** `trusted_tsa_root_pem`, `silicon_roots.intel_tdx_root_pem`, `amd_ark_root_pem`, and `aws_nitro_root_pem` MUST each contain **exactly one** valid X.509 PEM certificate with `BasicConstraints CA:TRUE`.
5. **Hardware Silicon TCB Floors:**
   - `min_tdx_tcb_svn`: `32`-character hex string or `16`-element integer array (`0..255`).
   - `min_snp_tcb`: plain object containing integer `0..255` floors over `{boot_loader, tee, snp, microcode}`.
   - `allowed_tee_measurements`: `1..512` lowercase hex strings (`64..96` hex characters).
   - `revoked_cert_serials`: `1..4096` normalized hexadecimal X.509 serial strings.
6. **Non-Override Precedence:** When a verification server configures `expectedIssuerDid` or `trustedTsaRootPem`, client request overrides MUST be rejected with HTTP `403 ISSUER_DID_OVERRIDE_FORBIDDEN` or `403 TSA_ROOT_OVERRIDE_FORBIDDEN` (and unprivileged `supplier` callers MUST be blocked from injecting self-signed TSA roots).

---

## 3. Portable Compliance Envelopes & Regulatory Profiles

### 3.1 Core & Composite Passports
- **Single-Artifact Passport ([`zk-sbom-passport-v1.schema.json`](../schemas/zk-sbom-passport-v1.schema.json)):** Binds SHA-256 artifact digest, signed `policy-bundle/v1` commitment, STARK/PLONK ZK proof, dual classical + ML-DSA signature, and policy evaluation metadata without embedding raw private dependencies.
- **Composite DAG Passport ([`composite-passport-v1.schema.json`](../schemas/composite-passport-v1.schema.json)):** Aggregates sub-component passports into a directed acyclic compliance graph with fail-closed cycle detection and a `16,384`-node traversal bound.

### 3.2 EU CRA Audit Dossier & RFC 3161 Timestamps ([`eu-cra-audit-dossier-v1.schema.json`](../schemas/eu-cra-audit-dossier-v1.schema.json))
EU Cyber Resilience Act (Regulation 2024/2847) and BSI TR-03183-2 audit bundles bind one or more passports to RFC 3161 Time-Stamp Authority (TSA) DER tokens and exporter/trust-pin commitments:
1. **Strict ASN.1 DER Bounds:** `MAX_DER_DEPTH = 32` (accommodating OpenSSL `ESSCertIDv2` structures), strict UTC calendar rollover validation, strict PEM Base64 character allowlists, and `TBSCertificate.signature == outer signatureAlgorithm` equality.
2. **X.509 Chain Hygiene:** Unknown critical extensions MUST cause rejection; `KeyUsage`, `BasicConstraints.pathLenConstraint`, intermediate `nowMs` validity windows, CMS `SignedData` `digestAlgorithms` membership, `TSTInfo` nonces, and RSA PKCS#1 v1.5 / ECDSA P1363 / Ed25519 signatures MUST verify deterministically offline.

### 3.3 EU ESPR Digital Product Passports ([`eu-dpp-vc-v2.schema.json`](../schemas/eu-dpp-vc-v2.schema.json))
Supports IETF Selective Disclosure JWT Verifiable Credentials (`SD-JWT VC`, RFC 9901) paired with ISO/IEC 15459 or optional GS1 Digital Link QR URIs (`/01/<GTIN>/21/<serial>`; GS1 is one supported encoding option, not mandated by Reg. (EU) 2023/1542 Art. 77):
- Selective claims hash via SHA-256 over raw Base64URL disclosure strings and verify membership inside `payload._sd` with fail-closed artifact digest cross-checking against `passport.artifact_sha256`.
- W3C VC 2.0 Bitstring Status List v1.0 (`status_issuer_keys`) and `did:key` / `did:web` resolution are enforced alongside RFC 9162 SCITT log consistency proofs (`<= 128` path entries) and tenant revocation gates (`pinnedRevocationKeys`).

---

## 4. Kubernetes Admission, OCI v1.1 Referrers & Portal Contract

1. **Pod Annotation Precedence (`zkpass.io/*`):** Kubernetes `ValidatingAdmissionWebhook` inspects pod annotations to verify `ZK-SBOM-PASSPORT` payloads below the `262,144 B` API metadata limit using gzip compression (`MAX_ANNOTATION_PASSPORT_BYTES = 2 MiB`):
   - Precedence order: `zkpass.io/passport-gz-b64.<container>` -> `zkpass.io/passport-b64.<container>` -> `zkpass.io/passport-gz-b64` -> `zkpass.io/passport-b64`.
   - Dual encodings within the same scope (both compressed and uncompressed annotations for the same container or pod) MUST be rejected fail-closed.
   - Zero-annotation pods fall back to **OCI Distribution v1.1 Referrers** resolution against pinned container image digests.
2. **Transport & API Security ([`openapi-v3.yaml`](../schemas/openapi-v3.yaml)):**
   - Portal, MCP, and Admission interfaces mandate TLS 1.2+ (optional mTLS client-certificate pinning), HTTPS backend Ingress re-encryption (no `insecureSkipVerify`), constant-time SHA-256 Bearer/`X-API-Key` validation, PostgreSQL `FORCE ROW LEVEL SECURITY` tenant isolation, `S256` OIDC PKCE (`GET /api/auth/oidc-config`), and strict SSRF protections rejecting private/loopback/link-local/`.localhost`/IPv4-mapped IPv6 IdP/KMS/TSA destinations unless explicitly configured for local testing.

---

## 5. Air-Gapped Browser Verifier Contract (`connect-src 'none'`)

Published air-gapped releases (see [`../verify/SHA256SUMS.txt`](../verify/SHA256SUMS.txt)) MUST enforce:
- Single self-contained HTML artifact (`zkbom-airgapped-verifier-v7.4-pq.html`, `854,921 B` in `v7.4.1`, sole public downloadable verifier; zero external fonts, scripts, images, or remote fetch calls). *(Historical note: the retired `v7.4.0` legacy hybrid bundle `zkbom-airgapped-verifier-v7.4.html`, `1,184,249 B`, has been withdrawn from public web distribution.)*
- Declarative `<meta http-equiv="Content-Security-Policy">` prohibiting outbound network (`connect-src 'none'`, `worker-src blob:` for the bundled `545,381 B` zero-import Rust Winterfell STARK WebAssembly module).
- Offline browser verification across PQ STARK (`#requirePqZk` locked enabled), `Ed25519` + `ML-DSA-65/87` (opt-in `#requirePqLevel5` Cat 5 enforcement), `SD-JWT VC`, RFC 9162 consistency proofs, RFC 3161 TSA DER chains, and EU CRA Audit Dossiers *(classical `PLONK BN254` verification was retired from public web distribution with the `v7.4.0` hybrid bundle)*.
- **Component Licensing & Verification-Only Scope:** SKOPION-authored verifier components designated for open release use Apache-2.0; bundled third-party cryptography in `zkbom-airgapped-verifier-v7.4-pq.html` uses permissive Apache-2.0 / MIT licenses only (`@noble/*`, zero GPL-3.0). *(Historical note: the retired `v7.4.0` legacy hybrid bundle included `snarkjs 0.7.6` / `ffjavascript 0.3.1` under GPL-3.0.)* Public examples and the offline verifier verify existing passports only and do not generate or issue new passports.

---

## 6. Trust Tiers Overview

- **Tier 1 (`Open Standard · Apache-2.0`):** Self-attested supplier passports verified deterministically against `zk-sbom-trust-pins/v1` using [`zkbom.com/verify`](https://zkbom.com/verify) or the downloadable air-gapped verifier HTML.
- **Tier 2 (`Confidential TEE Anchor · Commercial`):** Scheduled hardware-attested Intel TDX / AMD SEV-SNP confidential computing re-proving against fresh CISA KEV catalogs without storing raw supplier SBOMs.
- **Tier 3 (`Zero-Source Binary & Firmware Forensics · Commercial`):** Deterministic binary decomposition, CBOM OID recovery, and sealed EU CRA Audit Dossiers delivered in Germany by **SKOPION Intelligence** (`https://skopion.de`) when vendor SBOMs or source code are unavailable.
