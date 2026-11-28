# Synthetic Conformance Test Vectors

All files in this directory are **clean synthetic test fixtures** constructed exclusively for interoperability testing and validator verification. They contain **zero** real customer inventories, **zero** production private keys, and use RFC 2606 reserved `.invalid` domains and non-production keys.

| Vector File | Target Specification / Validator | Expected Outcome | Description |
| :--- | :--- | :---: | :--- |
| [`sbom-cyclonedx-1.6-pass.json`](./sbom-cyclonedx-1.6-pass.json) | [`zkbom.com/sbom-validator`](https://zkbom.com/sbom-validator) · [`/eu-cra-checker`](https://zkbom.com/eu-cra-checker) · [`/cisa-kev`](https://zkbom.com/cisa-kev) | `PASS` | Complete CycloneDX `1.6` SBOM with supplier PSIRT contact, timestamp, dependency graph, `100%` PURL + `SHA-256` coverage, permissive licenses (`Apache-2.0`, `MIT`), and `0` KEV matches |
| [`sbom-cyclonedx-1.6-fail.json`](./sbom-cyclonedx-1.6-fail.json) | [`zkbom.com/sbom-validator`](https://zkbom.com/sbom-validator) · [`/eu-cra-checker`](https://zkbom.com/eu-cra-checker) · [`/cisa-kev`](https://zkbom.com/cisa-kev) | `FAIL` | Adversarial CycloneDX `1.6` fixture missing supplier PSIRT contact and containing banned copyleft license (`AGPL-3.0-only`) plus unmitigated `CVE-2021-44228` (`log4j-core@2.14.1`) |
| [`cbom-pqc-pass.json`](./cbom-pqc-pass.json) | [`zkbom.com/cbom-validator`](https://zkbom.com/cbom-validator) | `PASS` | CycloneDX `1.6` Cryptography Bill of Materials declaring pure CNSA 2.0 / FIPS 203 & 204 primitives (`ML-DSA-87`, `ML-KEM-1024`, `AES-256-GCM`, `SHA-384`) |
| [`trust-pins-v1.example.json`](./trust-pins-v1.example.json) | `zk-sbom-trust-pins/v1` Parser Contract | Valid Structure | Conformant `zk-sbom-trust-pins/v1` example with synthetic dummy `ML-DSA-87` + `Ed25519` authority key bundle, synthetic non-production `CA:TRUE` TSA/silicon root PEM, and hardware TCB floors |
