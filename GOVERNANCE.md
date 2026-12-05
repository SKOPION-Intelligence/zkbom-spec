# ZKBOM Open Standard Governance & IP Boundary

## 1. Stewardship & Legal Operator

The **ZKBOM** protocol (`ZK-SBOM-PASSPORT v7.4.1` · wire spec `v7.4.0`) is developed, maintained, and governed in Germany by:

- **Operator / Maintainer:** SKOPION Intelligence (`Einzelunternehmen`)
- **Owner / Principal Investigator:** Bartosz Joachimiak
- **Address:** Nobelstr. 3-5, 41189 Mönchengladbach, Germany
- **Tax & Business Identifiers:** VAT ID (§ 27a UStG) `DE297106209` · Business ID (§ 139c AO) `DE297106209-00001`
- **European Institutional Identifiers:** EU Horizon Europe PIC `861665939` · EU Transparency Register [`6754991107431-09`](https://transparency-register.europa.eu/apply-or-update/organisation-detail_en?id=6754991107431-09) · `BSFZ-Siegel 2026 (§ 2 FZulG) for in-house R&D`
- **Scientific Provenance:** Zenodo DOI [`10.5281/zenodo.24295340`](https://doi.org/10.5281/zenodo.24295340) · ORCID [`0009-0002-1713-9490`](https://orcid.org/0009-0002-1713-9490)
- **Primary Contact:** [`hello@zkbom.com`](mailto:hello@zkbom.com) · Enterprise & Partnerships: [`partners@zkbom.com`](mailto:partners@zkbom.com) · Security: [`security@zkbom.com`](mailto:security@zkbom.com)
- **Official Channels:** [`zkbom.com`](https://zkbom.com) · [`GitHub`](https://github.com/SKOPION-Intelligence/zkbom-spec) · [`LinkedIn`](https://www.linkedin.com/company/zkbom/) · [`Bluesky (@zkbom.com)`](https://bsky.app/profile/zkbom.com) · [`Fediverse (@zkbom@zkbom.com)`](https://social.zkbom.com/@zkbom) · [`RSS Releases`](https://zkbom.com/feed.xml)

---

## 2. Explicit Open Standard vs Commercial IP Boundary

ZKBOM preserves ecosystem neutrality by keeping **verification, wire interoperability, and policy conformance schemas strictly open**, while retaining commercial implementation IP under SKOPION Intelligence:

### Covered by `Apache-2.0` (`LICENSE`)
- All protocol specification documents in [`spec/`](./spec/)
- Canonical JSON Schemas and OpenAPI 3.1 contracts in [`schemas/`](./schemas/) (`https://zkbom.com/schemas/`)
- Synthetic conformance test vectors in [`vectors/`](./vectors/)
- SKOPION-authored components designated for Apache-2.0 release in the air-gapped verifier and zero-upload browser validators.

Bundled third-party components retain their own licenses. The sole public downloadable offline verifier (`zkbom-airgapped-verifier-v7.4-pq.html`, `854,921` bytes) removes all classical BN254/`snarkjs`/`ffjavascript` dependencies and ships strictly under Apache-2.0 / MIT compatible third-party cryptography (`@noble/*`, zero GPL-3.0). The legacy hybrid verifier (`zkbom-airgapped-verifier-v7.4.html`, `snarkjs 0.7.6` / `ffjavascript 0.3.1`, GPL-3.0) has been retired from public web distribution. The public verifier validates existing artifacts offline only and does not generate or issue passports. In-browser UI controls enforce `#requirePqZk` locked enabled (`checked disabled`), provide `#requirePqLevel5` (`ML-DSA-87` Cat 5) as an opt-in checkbox (enforced by default in enterprise Helm/Terraform configs), and require uploading pinned `zk-sbom-trust-pins/v1` trust roots (`[PINNED_ROOTS]`, otherwise `VALID [TOFU_UNPINNED]`).

### Proprietary Commercial Intellectual Property (SKOPION Intelligence — Not Licensed Under Apache-2.0)
- Commercial `zkpass` Prover engine, CI/CD runner distributions, and Rust STARK/Poseidon prover source code
- Enterprise Kubernetes ValidatingAdmissionWebhook, Helm charts, Terraform IaC modules, and MCP server operators
- Managed Tier-2 Confidential TEE Anchor Portal (Intel TDX / AMD SEV-SNP automated continuous re-proving & multi-tenant SCITT infrastructure)
- Tier-3 Zero-Source binary & firmware forensic decomposition pipelines and attestation engagements

Independent third parties may implement compatible verifiers and tools strictly against the published `Apache-2.0` schemas and specification, subject to trademark rules below.

---

## 3. Trademarks & Attribution

**ZKBOM**, **ZK-SBOM-PASSPORT**, and **SKOPION Intelligence** remain trademarks/trade names of Bartosz Joachimiak / SKOPION Intelligence. Under Section 6 of the Apache License 2.0, permission to use the specification and schemas does not grant endorsement or right to present commercial derivatives as official SKOPION-attested products or Tier-2/Tier-3 outputs without written authorization.

---

## 4. Specification Proposals & Issue Intake

Community feedback on schema clarity, EU CRA / BSI TR-03183-2 / ESPR / AI Act field mappings, or interoperability vectors should be submitted via GitHub Issues in `SKOPION-Intelligence/zkbom-spec`. Undisclosed cryptographic or verifier security vulnerabilities MUST be reported privately per [`SECURITY.md`](./SECURITY.md).

---

## 5. Statutory Regulatory Boundary (EU CRA / NIS-2 / AI Act)

Deterministic cryptographic verification under `ZK-SBOM-PASSPORT` proves artifact integrity and policy satisfaction at timestamp *T* against pinned cryptographic policy bundles. It does not constitute legal advice and **does not replace mandatory conformity assessment by an accredited EU Cyber Resilience Act Notified Body** for Class II, Critical products, or Class I where required under Art. 32(2) of Regulation (EU) 2024/2847.
