# PQC scan report: `ollama/ollama`

| | |
|---|---|
| Repository | [`ollama/ollama`](https://github.com/ollama/ollama) |
| Commit | [`07bf76bd3dc4`](https://github.com/ollama/ollama/tree/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721) (`main`) |
| Scanned | 2026-12-31 18:47:25 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/3 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 1** (1 medium)

| Finding | Severity | Count | In plain words |
|---|---|---:|---|
| Key generation | medium | 1 | A new RSA or elliptic-curve key pair is created. |

**Cryptographic inventory: 5 assets** (5 algorithms)

| Risk class | Assets | Meaning |
|---|---:|---|
| Classically weak or deprecated | 1 | Broken or deprecated today, regardless of quantum computers. |
| Quantum-vulnerable | 1 | Public-key cryptography that a large quantum computer breaks. NIST stops allowing it between now and the end of 2032, depending on the algorithm. |
| No known issue | 3 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |
|---|---:|---|
| Disallowed after 2027 | 1 | Elliptic curves smaller than 384 bits, such as P-256 and Ed25519. Deprecated now, disallowed after 31 December 2027. |

Dates are from [NIST Cryptographic Algorithm Transitions, updated 30 December 2026](https://csrc.nist.gov/projects/crypto-transitions). They replace the 2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying existing signatures stays permitted.

### What matters most

1. 1 asset is classically weak or deprecated today: MD5.
2. 1 asset uses an elliptic curve smaller than 384 bits, which NIST disallows for new use after 31 December 2027: Ed25519.

## Coverage

The PQC rules read **81.2%** of this repository's code; the source-level inventory scanner reads **77.0%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Go | 77.0% | scanned | scanned |
| C | 16.7% | **not covered** | **not covered** |
| TypeScript | 4.1% | scanned | rule-derived only |
| C++ | 1.0% | **not covered** | **not covered** |
| Objective-C | 0.5% | **not covered** | **not covered** |
| Shell | 0.4% | **not covered** | **not covered** |
| PowerShell | 0.3% | **not covered** | **not covered** |
| JavaScript | 0.0% | scanned | rule-derived only |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 66.7s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 65.7s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 23.4s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 10.7s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `MD5` | hash | parameter set: `128` | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | bearer-rules<br>cbomkit | 13 |
| `Ed25519` | signature | curve: `Edwards25519` | Quantum-vulnerable (disallowed after 2027) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 1 |
| `NATIVEPRNG` | random generator |  | No known issue |  | cbomkit | 1 |
| `SHA-256` | hash | parameter set: `256` | No known issue |  | cbomkit | 22 |
| `SHA-512` | hash | parameter set: `512` | No known issue |  | cbomkit | 1 |

### Where each asset is used

<details><summary><code>MD5</code> (hash): 13 occurrences</summary>

> MD2, MD4 and MD5 are broken; collisions are practical.
> Reported by Bearer's weak-cryptography rules.

- [`app/wintray/tray.go:6`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/app/wintray/tray.go#L6)
- [`app/wintray/tray.go:436`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/app/wintray/tray.go#L436)
- [`server/upload.go:5`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/upload.go#L5)
- [`server/upload.go:185`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/upload.go#L185)
- [`server/upload.go:192`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/upload.go#L192)
- [`server/upload.go:230`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/upload.go#L230)
- [`transfer/upload.go:8`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L8)
- [`transfer/upload.go:565`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L565)
- [`transfer/upload.go:584`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L584)
- [`transfer/upload.go:634`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L634)
- [`transfer/upload.go:719`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L719)
- [`transfer/upload.go:731`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L731)
- [`transfer/upload.go:750`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/upload.go#L750)

</details>

<details><summary><code>Ed25519</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.

- [`cmd/cmd.go:2356`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/cmd/cmd.go#L2356)

</details>

<details><summary><code>NATIVEPRNG</code> (random generator): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`cmd/cmd.go:2356`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/cmd/cmd.go#L2356)

</details>

<details><summary><code>SHA-256</code> (hash): 22 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`app/store/image.go:72`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/app/store/image.go#L72)
- [`app/updater/updater.go:292`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/app/updater/updater.go#L292)
- [`cmd/create_safetensors_remote.go:125`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/cmd/create_safetensors_remote.go#L125)
- [`manifest/layer.go:52`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/layer.go#L52)
- [`manifest/layer.go:96`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/layer.go#L96)
- [`manifest/manifest.go:319`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L319)
- [`manifest/manifest.go:842`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L842)
- [`manifest/manifest.go:970`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L970)
- [`manifest/manifest.go:1288`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L1288)
- [`manifest/manifest.go:1461`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L1461)
- [`manifest/manifest.go:1485`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L1485)
- [`manifest/manifest.go:1676`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/manifest/manifest.go#L1676)
- [`mlx/tensor_file.go:149`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/mlx/tensor_file.go#L149)
- [`mlx/tensor_file.go:220`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/mlx/tensor_file.go#L220)
- [`mlxrunner/cache_identity.go:119`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/mlxrunner/cache_identity.go#L119)
- [`mlxrunner/cache_identity.go:159`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/mlxrunner/cache_identity.go#L159)
- [`mlxrunner/media.go:34`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/mlxrunner/media.go#L34)
- [`openai/responses_compact.go:373`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/openai/responses_compact.go#L373)
- [`parser/parser.go:326`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/parser/parser.go#L326)
- [`server/auth.go:64`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/auth.go#L64)
- [`server/images.go:1681`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/server/images.go#L1681)
- [`transfer/download.go:301`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/transfer/download.go#L301)

</details>

<details><summary><code>SHA-512</code> (hash): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`cmd/cmd.go:2356`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/cmd/cmd.go#L2356)

</details>

## PQC findings

Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`. The rules cite NIST IR 8547, whose dates NIST replaced on 30 December 2026; the dates that now apply to each algorithm are in the inventory above.

### Key generation: 1 (medium severity)

A new RSA or elliptic-curve key pair is created. **What to do:** Record what the key is for; use ML-KEM or ML-DSA in new code.

- Replacement: FIPS 203, FIPS 204, FIPS 205
- Rule references: NIST IR 8547, IR 8547 Tables 2 and 4 · CNSA 2.0: ML-KEM-1024, ML-DSA-87
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.1.2, 11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3, 3.7); NIST SP 800-53 Rev. 5 (SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`cmd/cmd.go:2356`](https://github.com/ollama/ollama/blob/07bf76bd3dc4d6d28f7bbabeb1aa1391b42f0721/cmd/cmd.go#L2356) · `go_pqc_key_generation`

</details>

## Where to start

1. **High severity first.** Key exchange and RSA encryption protect secrets that can be recorded now and decrypted later. For each one, ask what data it protects and how long that data must stay secret.
2. **Then the TLS and SSH findings.** Usually the cheapest fix: allow TLS 1.3, remove pinned curves and algorithm lists, update the runtime.
3. **Then signatures and JWT.** Nothing breaks today, but every verifier has to change before the signer does, so start that conversation early.
4. **Use the rest as your inventory.** Key generation and cloud KMS findings tell you which keys exist and will need replacing.

## Method and limits

This is static analysis of source code at one commit. Nothing in the repository was built or run.

- **PQC findings** come from [Bearer CLI](https://github.com/Bearer/bearer) running [Bearer/pqc-rules](https://github.com/Bearer/pqc-rules). The rules match algorithm names written in code. An algorithm chosen through configuration or a variable is not reported.
- **Test and example code is left out of the findings.** Bearer skips directories named `test`, `tests`, `spec`, `__tests__`, `fixtures`, `examples`, `mocks` and `node_modules`. Cryptography there can still appear in the inventory, because the other scanners read those files.
- **The inventory** merges [CBOMkit](https://github.com/cbomkit) sonar-cryptography (Java, Python, Go source), CBOMkit-theia (certificates, key files, OpenSSL and `java.security` configuration) and entries derived from Bearer rule matches. The "Found by" column says which.
- **Risk classes and dates** follow NIST's Cryptographic Algorithm Transitions tables of 30 December 2026 (which replace the dates in SP 800-131A and NIST IR 8547), the US government joint statement on post-quantum cryptography of the same day, and FIPS 203/204/205. They are applied by the versioned policy in `pqcscan/data/crypto-risk.yml`. A date is given only where the scan could see the curve, group or key size that decides it.

Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.
