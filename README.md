<p align="center">
  <a href="https://zkbom.com">
    <img src="assets/zkbom-header-1500x500.png" width="100%" alt="ZKBOM — Bioluminescent Proof Atlas · ZK-SBOM-PASSPORT v7.4.1" />
  </a>
</p>

<p align="center">
  <a href="https://zkbom.com/spec"><img src="https://img.shields.io/badge/Release-v7.4.1_(Wire_v7.4.0)-00E5FF?style=for-the-badge&labelColor=080909" alt="Release v7.4.1 (Wire Spec v7.4.0)" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Standard-Apache--2.0-00E5FF?style=for-the-badge&labelColor=080909" alt="Standard License Apache-2.0" /></a>
  <a href="./spec/ZK-SBOM-PASSPORT-V7.md"><img src="https://img.shields.io/badge/ZK_Proof-128--bit_Winterfell_STARK-0F1722?style=for-the-badge&labelColor=080909" alt="128-bit Winterfell STARK" /></a>
  <a href="./spec/ZK-SBOM-PASSPORT-V7.md"><img src="https://img.shields.io/badge/PQ_Signature-FIPS_204_ML--DSA--87-0F1722?style=for-the-badge&labelColor=080909" alt="FIPS 204 ML-DSA-87" /></a>
  <a href="https://zkbom.com/verify"><img src="https://img.shields.io/badge/Air--Gap_Verifier-0_B_Egress-00E5FF?style=for-the-badge&labelColor=080909" alt="Air-Gapped Verifier 0 B Egress" /></a>
</p>

<p align="center">
  <a href="https://skopion.de"><img src="https://img.shields.io/badge/EU_PIC-861665939-003399?style=for-the-badge&labelColor=080909" alt="EU PIC 861665939" /></a>
  <a href="https://transparency-register.europa.eu/apply-or-update/organisation-detail_en?id=6754991107431-09"><img src="https://img.shields.io/badge/EU_Transparency_Register-6754991107431--09-003399?style=for-the-badge&labelColor=080909" alt="EU Transparency Register 6754991107431-09" /></a>
  <a href="https://doi.org/10.5281/zenodo.24295340"><img src="https://img.shields.io/badge/Zenodo_DOI-10.5281%2Fzenodo.24295340-1B2226?style=for-the-badge&labelColor=080909" alt="Zenodo DOI 10.5281/zenodo.24295340" /></a>
  <a href="https://orcid.org/0009-0002-1713-9490"><img src="https://img.shields.io/badge/ORCID-0009--0002--1713--9490-A6CE39?style=for-the-badge&labelColor=080909" alt="ORCID 0009-0002-1713-9490" /></a>
  <a href="https://www.linkedin.com/company/zkbom/"><img src="https://img.shields.io/badge/LinkedIn-ZKBOM-0A66C2?style=for-the-badge&labelColor=080909" alt="LinkedIn ZKBOM" /></a>
  <a href="https://bsky.app/profile/zkbom.com"><img src="https://img.shields.io/badge/Bluesky-%40zkbom.com-00E5FF?style=for-the-badge&labelColor=080909" alt="Bluesky @zkbom.com" /></a>
  <a href="https://social.zkbom.com/@zkbom"><img src="https://img.shields.io/badge/Fediverse-%40zkbom%40zkbom.com-0F1722?style=for-the-badge&labelColor=080909" alt="Fediverse @zkbom@zkbom.com" /></a>
</p>

<p align="center">
  <a href="https://zkbom.com/verify"><strong>Live Air-Gapped Verifier</strong></a> ·
  <a href="./spec/ZK-SBOM-PASSPORT-V7.md"><strong>Specification v7.4.1 (Wire v7.4.0)</strong></a> ·
  <a href="./schemas/"><strong>JSON &amp; OpenAPI Schemas</strong></a> ·
  <a href="./vectors/"><strong>Conformance Vectors</strong></a> ·
  <a href="#open-standard-vs-commercial-licensing"><strong>Licensing Boundary</strong></a> ·
  <a href="https://www.linkedin.com/company/zkbom/"><strong>LinkedIn</strong></a> ·
  <a href="https://bsky.app/profile/zkbom.com"><strong>Bluesky</strong></a> ·
  <a href="https://social.zkbom.com/@zkbom"><strong>Fediverse</strong></a> ·
  <a href="https://zkbom.com/feed.xml"><strong>RSS</strong></a> ·
  <a href="./SECURITY.md"><strong>Security &amp; Disclosure</strong></a>
</p>

---

# ZKBOM (`ZK-SBOM-PASSPORT v7.4.1`) — Open Standard, Wire Schemas & Air-Gapped Integrity

**Cryptographic software, cryptography, AI, and product compliance passports without exposing proprietary dependency graphs or source secrets.**

This repository publishes the canonical **open specification**, **wire JSON/OpenAPI schemas**, **synthetic conformance test vectors**, and **cryptographic checksum manifests** for the **`ZK-SBOM-PASSPORT v7.4.1`** release (`wire spec v7.4.0` · `M24+R12+M25+M26` audit & PQC fail-closed hardening), operated and maintained in Germany by **[SKOPION Intelligence](https://skopion.de)**.

> **Scope of this Repository:** This public repository contains the **Apache-2.0 Open Standard** (specification, canonical schemas, conformance vectors, governance, and offline verifier integrity hashes). The commercial proving runtime, enterprise CI runners, Kubernetes/Helm/Terraform/MCP operators, managed Tier-2 Confidential TEE Anchor Portal, and Tier-3 binary forensics tooling remain proprietary intellectual property of **SKOPION Intelligence**. See [Open Standard vs Commercial Licensing](#open-standard-vs-commercial-licensing) and [GOVERNANCE.md](./GOVERNANCE.md).

---

## Protocol Architecture

Organizations shipping software or connected hardware under **EU Cyber Resilience Act (Regulation 2024/2847)**, **BSI TR-03183-2**, **NIS-2 Article 21**, **NSA CNSA 2.0**, or **EU AI Act (2024/1689) Annex IV** face a structural conflict: regulators and OEM buyers demand deterministic supply-chain proof, yet plaintext SBOMs disclose private supplier relationships, exact fork versions, and unpatched attack surfaces.

`ZK-SBOM-PASSPORT v7.4.1` (`wire spec v7.4.0`) separates **private composition evidence** from **publicly verifiable policy conformance**:

```mermaid
flowchart LR
    A["Supplier Private BOMs<br/>CycloneDX 1.6/1.7 · SPDX 2.3/3.0.1<br/>CBOM · AI-BOM · OpenVEX v0.2"] -->|"Local build · Zero raw upload"| B["Prover & Signing Custody<br/>128-bit Winterfell STARK + BN254 Poseidon<br/>FIPS 204 ML-DSA-87 + Ed25519 + RFC 3161 TSA"]
    B -->|"Portable cryptographic envelope"| C["ZK-SBOM-PASSPORT v7.4.1<br/>wire v7.4.0 · zk-sbom-passport/v1<br/>SD-JWT VC + Bitstring Status List"]
    C -->|"Pinned roots: zk-sbom-trust-pins/v1"| D["Air-Gapped Browser Verifier<br/>0.82 MB PQ-Only Zero-GPL HTML · 545 KB STARK WASM<br/>CSP connect-src 'none' · 0 B Egress"]
    D -->|"Deterministic local verify"| E["Audit Verdict<br/>PASS / WARN / FAIL + SHA-256 Receipt<br/>+ Pinned Root Attestation"]

    classDef voidNode fill:#080909,stroke:#223644,color:#EBF7F7,stroke-width:1.5px;
    classDef cyanNode fill:#0A0E14,stroke:#00E5FF,color:#EBF7F7,stroke-width:2px;
    class A,B voidNode;
    class C,D,E cyanNode;
```

---

## Canonical Wire Schemas & OpenAPI 3.1

All published schemas in [`schemas/`](./schemas/) are byte-for-byte identical to the immutable endpoints served at `https://zkbom.com/schemas/` and covered under [`Apache-2.0`](./LICENSE).

| Artifact | Purpose & Wire Domain | Bytes | Live Edge Endpoint |
| :--- | :--- | :---: | :--- |
| [`schemas/zk-sbom-passport-v1.schema.json`](./schemas/zk-sbom-passport-v1.schema.json) | Core single-artifact STARK/PLONK passport, dual `Ed25519 + ML-DSA-65/87` signatures, `did:key`/`did:web` VC 2.0, Bitstring Status List | `12,696` | [`zkbom.com/schemas/zk-sbom-passport-v1.schema.json`](https://zkbom.com/schemas/zk-sbom-passport-v1.schema.json) |
| [`schemas/composite-passport-v1.schema.json`](./schemas/composite-passport-v1.schema.json) | Recursive multi-artifact dependency DAG aggregation (`16,384`-node fail-closed traversal cap) | `6,279` | [`zkbom.com/schemas/composite-passport-v1.schema.json`](https://zkbom.com/schemas/composite-passport-v1.schema.json) |
| [`schemas/eu-cra-audit-dossier-v1.schema.json`](./schemas/eu-cra-audit-dossier-v1.schema.json) | Portable EU CRA (2024/2847) & BSI TR-03183-2 audit bundle with RFC 3161 TSA token & trust-pin binding | `5,116` | [`zkbom.com/schemas/eu-cra-audit-dossier-v1.schema.json`](https://zkbom.com/schemas/eu-cra-audit-dossier-v1.schema.json) |
| [`schemas/eu-dpp-vc-v2.schema.json`](./schemas/eu-dpp-vc-v2.schema.json) | EU ESPR &amp; Battery Passport DPP (`SD-JWT VC` RFC 9901 + ISO/IEC 15459 / optional GS1 Digital Link `/01/<GTIN>/21/<serial>`) | `6,165` | [`zkbom.com/schemas/eu-dpp-vc-v2.schema.json`](https://zkbom.com/schemas/eu-dpp-vc-v2.schema.json) |
| [`schemas/policy-bundle-v1.schema.json`](./schemas/policy-bundle-v1.schema.json) | Signed procurement compliance policy (KEV exclusions, copyleft license gates, PQ security levels) | `5,362` | [`zkbom.com/schemas/policy-bundle-v1.schema.json`](https://zkbom.com/schemas/policy-bundle-v1.schema.json) |
| [`schemas/openapi-v3.yaml`](./schemas/openapi-v3.yaml) | Anchor Portal, SCITT RFC 9162 consistency proof, PKCE OIDC, and Tenant RBAC API contract (OpenAPI 3.1) | `7,167` | [`zkbom.com/schemas/openapi-v3.yaml`](https://zkbom.com/schemas/openapi-v3.yaml) |

Verify local schema integrity against [`schemas/SHA256SUMS.txt`](./schemas/SHA256SUMS.txt):

```bash
cd schemas && sha256sum -c SHA256SUMS.txt
```

---

## Offline Air-Gapped Verifier Verification

ZKBOM publishes a single standalone offline HTML verifier (embedding the `545,381`-byte zero-import Rust Winterfell STARK WebAssembly module) designed for classified or air-gapped procurement stations with `Content-Security-Policy: connect-src 'none'`:
- **`zkbom-airgapped-verifier-v7.4-pq.html`** (`854,921` bytes — **Sole Public Download, PQ-Only Zero-GPL**): strips classical BN254 PLONK/`snarkjs`/`ffjavascript` dependencies and verifies PQ STARK + ML-DSA-87/65 artifacts under permissive Apache-2.0 / MIT third-party cryptography (`@noble/*`).
- **Retired Legacy Hybrid Bundle (`zkbom-airgapped-verifier-v7.4.html`):** Previously bundled `snarkjs 0.7.6` / `ffjavascript 0.3.1` (`GPL-3.0`); retired from public web distribution to eliminate GPL-3.0 distribution ambiguity.

The public verifier validates existing artifacts offline only and does not generate or issue passports. **Fail-Closed Verifier Controls:** `#requirePqZk` (STARK-only, rejecting classical proofs) is locked enabled (`checked disabled`); `#requirePqLevel5` (`ML-DSA-87` Category 5 only, whereas default accepts `ML-DSA-65`/`ML-DSA-87`) is an explicit opt-in UI checkbox (enforced by default in enterprise Helm/Terraform configs); enterprise acceptance requires uploading a pinned `zk-sbom-trust-pins/v1` file (`[PINNED_ROOTS]`), whereas unpinned checks report `VALID [TOFU_UNPINNED]`.

Verify authenticity before moving the artifact onto an offline workstation:

```bash
curl -fsSLO https://zkbom.com/downloads/zkbom-airgapped-verifier-v7.4-pq.html
curl -fsSL  https://zkbom.com/downloads/SHA256SUMS.txt | sha256sum -c -
```

Expected pinned digest inside [`verify/SHA256SUMS.txt`](./verify/SHA256SUMS.txt):

```text
0c81f371af6013d23ff95f5b2f3fd27e87f437c9adf1bbf1a9f27a8d96c44df4  zkbom-airgapped-verifier-v7.4-pq.html
```

Online zero-upload validators (executing 100% locally inside browser WebCrypto/WASM with `0 B` server transmission):
- [Air-Gapped PQ STARK & ML-DSA-87 Verifier](https://zkbom.com/verify)
- [SBOM Validator (CycloneDX 1.6/1.7, SPDX 2.2/2.3/3.0.1, NTIA)](https://zkbom.com/sbom-validator)
- [EU CRA & BSI TR-03183-2 Readiness Checker](https://zkbom.com/eu-cra-checker)
- [CISA KEV & OpenVEX v0.2.0 Matcher](https://zkbom.com/cisa-kev)
- [CBOM & Post-Quantum CNSA 2.0 / FIPS 204 Auditor](https://zkbom.com/cbom-validator)
- [EU AI Act Annex IV AI-BOM Validator](https://zkbom.com/aibom)
- [EU ESPR / Battery DPP SD-JWT VC & ISO/IEC 15459 / GS1 Verifier](https://zkbom.com/dpp-verifier)

---

## Regulatory & Cryptographic Alignment Matrix

| Regulation / Standard | Enforced Protocol Control (`v7.4.1` · Wire `v7.4.0`) | Wire Binding |
| :--- | :--- | :--- |
| **EU Cyber Resilience Act (2024/2847)** | PSIRT security contact, PURL/CPE coverage, SHA-256/512 digests, RFC 3161 timestamps, portable EU CRA Audit Dossier | [`eu-cra-audit-dossier-v1.schema.json`](./schemas/eu-cra-audit-dossier-v1.schema.json) |
| **German BSI TR-03183-2** | Supplier metadata completeness, dependency graph resolution, component hash integrity, deterministic policy PIN | [`policy-bundle-v1.schema.json`](./schemas/policy-bundle-v1.schema.json) |
| **NIS-2 Directive Art. 21** | Supplier risk attestation without raw dependency leakage; continuous TEE re-proving readiness | [`zk-sbom-passport-v1.schema.json`](./schemas/zk-sbom-passport-v1.schema.json) |
| **CISA KEV & OpenVEX v0.2.0** | Epoch/prerelease-aware range checks with signed `not_affected` justification suppression inside ZK witnesses | [`policy-bundle-v1.schema.json`](./schemas/policy-bundle-v1.schema.json) |
| **NIST FIPS 203/204 & NSA CNSA 2.0** | Hybrid `Ed25519 + ML-DSA-87` Cat 5 (`COSE_ALG=-50`), clean-room BN254 Poseidon, CBOM classical-transition audit | [`spec/ZK-SBOM-PASSPORT-V7.md`](./spec/ZK-SBOM-PASSPORT-V7.md) |
| **EU AI Act (2024/1689) Annex IV** | Model card lineage, weights SHA-256 commitment, dataset license provenance, human oversight disclosure | [AI-BOM Validator](https://zkbom.com/aibom) |
| **EU ESPR / Battery DPP** | Selective-disclosure IETF `SD-JWT VC` (`_sd` SHA-256 commitments) + ISO/IEC 15459 / optional GS1 Digital Link `/01/<GTIN>/21/<serial>` (Reg. (EU) 2023/1542 Art. 77 applies from 18 Feb 2027 to LMT, industrial > 2 kWh, and EV batteries) | [`eu-dpp-vc-v2.schema.json`](./schemas/eu-dpp-vc-v2.schema.json) |

---

## Verified Release Benchmarks (`v7.4.1` · `M24+R12+M25+M26`)

Metrics below reflect the pre-release engineering gates:
- **Sequential Verification Gate:** `v7.4.1` (`M24+R12+M25+M26` audit & PQC hardening): **`24/24` suites (`85/85` tests `PASS`, `0` skipped, `0` failed)**, expanding the `v7.4.0` (`Milestone 24 · Round 12`) `22/22` (`80/80`) baseline with M25 PQCA/CBOMkit interoperability, M26 PQC fail-closed defaults, and zero-GPL PQ-only verifier validation.
- **Zero-CVE Dependency & Rust Hygiene:** `0` npm vulnerabilities (`npm audit`), `0` Cargo advisories across `56` native and `51` `wasm32-unknown-unknown` Rust crates, `0` Clippy warnings (`-D warnings`).
- **Deterministic Parser Fuzzing:** `5,200` fuzz cases (`10,350` controlled fail-closed rejections across BN254 Poseidon, RFC 3161 ASN.1 DER, SD-JWT, Bitstring Status List, DID, and TAR parsers).
- **Load & Verification Speed:** `120/120` concurrent HTTP load checks at `38.4 RPS` with token-bucket/semaphore backpressure; `44.1 ms` observed reference benchmark in Chromium WASM for STARK proof verification against `[PINNED_ROOTS]` (`0 B` egress; runtime scales with client CPU).
- **Third-Party CBOM Interoperability ([`vectors/`](./vectors/)):** Strict CycloneDX `1.6` conformance validated against unmodified upstream [`PQCA/cbomkit`](https://github.com/PQCA/cbomkit) (`Apache-2.0`) reference exports (`flick`, `kafka`, `keycloak`).

---

## Open Standard vs Commercial Licensing

ZKBOM maintains a strict institutional boundary between the **open verification standard** (royalty-free for any supplier, OEM, or regulator to verify) and **commercial proving / enterprise infrastructure**:

| Deliverable / Capability | License & Governance | Distribution |
| :--- | :--- | :--- |
| **Open Specification (`v7.4.1` · wire `v7.4.0`), JSON/OpenAPI Schemas & Test Vectors** | **`Apache-2.0`** ([LICENSE](./LICENSE)) | [`SKOPION-Intelligence/zkbom-spec`](https://github.com/SKOPION-Intelligence/zkbom-spec) · [`zkbom.com/spec`](https://zkbom.com/spec) |
| **Air-Gapped HTML Verifier (`v7.4-pq`) & Zero-Upload Browser Validators** | **`zkbom-airgapped-verifier-v7.4-pq.html`** (sole public downloadable verifier): Apache-2.0 / MIT third-party cryptography (`@noble/*`, zero GPL-3.0). Legacy hybrid `v7.4.html` (`snarkjs 0.7.6` / `ffjavascript 0.3.1`, GPL-3.0) retired from public web distribution. Verifies existing artifacts only (non-issuing). | [`zkbom.com/verify`](https://zkbom.com/verify) · [`zkbom.com/downloads/`](https://zkbom.com/verify) |
| **Enterprise Prover CLI/CI Runner & Kubernetes/Helm/Terraform/MCP Operators** | **Commercial** (Proprietary — **SKOPION Intelligence**) | First contact by email without attachments. The parties sign an NDA before exchanging non-public technical details or files. [hello@zkbom.com](mailto:hello@zkbom.com) / [`zkbom.com/#contact`](https://zkbom.com/#contact) |
| **Tier-2 Managed Confidential TEE Anchor Portal (Intel TDX / AMD SEV-SNP)** | **Commercial** (Early Access — **SKOPION Intelligence**) | Managed multi-tenant re-proving & SCITT anchoring ([`partners@zkbom.com`](mailto:partners@zkbom.com)) |
| **Tier-3 Zero-Source Binary & Firmware Forensics** | **Commercial Engagement** (**SKOPION Intelligence**, Germany) | Deterministic binary reconstruction & CRA Audit Dossier sealing via [`skopion.de`](https://skopion.de) |

---

## Mandatory EU CRA Legal Boundary

> **Statutory Disclaimer:** Deterministic cryptographic attestation under `ZK-SBOM-PASSPORT` proves artifact integrity and policy satisfaction at timestamp *T* against pinned cryptographic policy bundles. It does not constitute legal advice and **does not replace mandatory conformity assessment by an accredited EU Cyber Resilience Act Notified Body** for Class II, Critical products, or Class I where required under Art. 32(2) of Regulation (EU) 2024/2847.

---

## Maintainer, Provenance & European Compliance Ecosystem

Operated and maintained in Germany by **[SKOPION Intelligence](https://skopion.de)** (`Einzelunternehmen`, Owner: Bartosz Joachimiak, Nobelstr. 3-5, 41189 Mönchengladbach, Germany):
- **VAT ID (§ 27a UStG):** `DE297106209` · **Business ID (§ 139c AO):** `DE297106209-00001`
- **BSFZ R&D Attestation:** `BSFZ-Siegel 2026 (§ 2 FZulG) for in-house R&D` (German Federal R&D Tax Certification Office — refers strictly to in-house R&D, not certification of commercial offerings)
- **EU Horizon Europe PIC:** `861665939`
- **EU Transparency Register:** [`6754991107431-09`](https://transparency-register.europa.eu/apply-or-update/organisation-detail_en?id=6754991107431-09)
- **Research Provenance:** SKOPION Verdict v24.0 (`Zenodo DOI` [`10.5281/zenodo.24295340`](https://doi.org/10.5281/zenodo.24295340)) · ORCID [`0009-0002-1713-9490`](https://orcid.org/0009-0002-1713-9490)
- **Security Contact (RFC 9116):** [`security@zkbom.com`](mailto:security@zkbom.com) · [`https://zkbom.com/.well-known/security.txt`](https://zkbom.com/.well-known/security.txt)
- **Official Channels:** [`zkbom.com`](https://zkbom.com) · [`LinkedIn (ZKBOM)`](https://www.linkedin.com/company/zkbom/) · [`Bluesky (@zkbom.com)`](https://bsky.app/profile/zkbom.com) · [`Fediverse (@zkbom@zkbom.com)`](https://social.zkbom.com/@zkbom) · [`RSS Releases`](https://zkbom.com/feed.xml)
- **Ecosystem Hub:** [skopion.de](https://skopion.de) · [crasteps.eu](https://crasteps.eu) · [nis2steps.eu](https://nis2steps.eu) · [aiactsteps.eu](https://aiactsteps.eu) · [versionsec.com](https://versionsec.com)
