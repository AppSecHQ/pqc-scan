# PQC scan report: `AppSecHQ/pqc-scan`

| | |
|---|---|
| Repository | [`AppSecHQ/pqc-scan`](https://github.com/AppSecHQ/pqc-scan) |
| Commit | [`29899a59b0df`](https://github.com/AppSecHQ/pqc-scan/tree/29899a59b0df7cb112ec71ebafc21667c4a17783) (`main`) |
| Scanned | 2026-12-09 12:15:30 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/1 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 0**

**Cryptographic inventory: 16 assets** (11 algorithms, 1 certificates, 4 keys and other material)

| Risk class | Assets | Meaning |
|---|---:|---|
| Classically weak or deprecated | 2 | Broken or deprecated today, regardless of quantum computers. |
| Quantum-vulnerable | 8 | Broken by a large quantum computer. NIST IR 8547 deprecates these after 2030 and disallows them after 2035. |
| Needs review | 2 | Acceptable or not depending on parameters or context the scan could not determine. |
| No known issue | 3 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

### What matters most

1. 2 assets are classically weak or deprecated today: MD5, SHA-1.
2. 1 private key file is committed to the repository. Check whether any is used outside tests.

## Coverage

The PQC rules read **98.4%** of this repository's code; the source-level inventory scanner reads **97.9%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Python | 97.2% | scanned | scanned |
| Shell | 1.5% | **not covered** | **not covered** |
| Java | 0.5% | scanned | scanned |
| JavaScript | 0.3% | scanned | rule-derived only |
| Go | 0.2% | scanned | scanned |
| PHP | 0.2% | scanned | rule-derived only |
| Rust | 0.1% | **not covered** | **not covered** |
| Ruby | 0.1% | scanned | rule-derived only |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 2.8s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 3.0s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 4.2s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 0.5s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `MD5` | hash | parameter set: `128` | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | cbomkit | 1 |
| `SHA-1` | hash | parameter set: `160` | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | cbomkit | 1 |
| `ECDSA-secp256r1` | signature | curve: `secp256r1` | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 1 |
| `RSA` | public-key |  | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `RSA` | signature |  | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `RSA-2048` | public-key | parameter set: `2048` | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit | 2 |
| `RSA-PKCS1-1.5-SHA-256` | signature | parameter set: `2048` | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit<br>cbomkit-theia | 2 |
| `pqc-scan-test-fixture.invalid` | certificate | issuer: `pqc-scan-test-fixture.invalid`<br>valid until: `2036-12-03`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)<br>ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `RSA-2048` | public key file | size: `2048 bits`<br>algorithm: `RSA` | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `RSA-2048` | private key file | size: `2048 bits` | Quantum-vulnerable<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `AES-128-GCM` | authenticated encryption | parameter set: `128`<br>mode: `gcm` | Needs review | AES-256 in an authenticated mode (GCM) or ChaCha20-Poly1305 | cbomkit | 1 |
| `AES-256` | block cipher | parameter set: `256` | No known issue |  | cbomkit | 1 |
| `NATIVEPRNG` | random generator |  | No known issue |  | cbomkit | 1 |
| `SHA-256` | hash | parameter set: `256` | No known issue |  | cbomkit<br>cbomkit-theia | 3 |
| `key` | secret key (in code) | size: `2048 bits` | n/a |  | cbomkit | 1 |
| `secret-key` | secret key (in code) | size: `256 bits` | n/a |  | cbomkit | 1 |

### Where each asset is used

<details><summary><code>MD5</code> (hash): 1 occurrence</summary>

> MD2, MD4 and MD5 are broken; collisions are practical.

- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:20`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L20)

</details>

<details><summary><code>SHA-1</code> (hash): 1 occurrence</summary>

> SHA-1 is deprecated; collisions have been demonstrated and NIST disallows it for signatures.

- [`tests/fixtures/sample-app/go/main.go:17`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/go/main.go#L17)

</details>

<details><summary><code>ECDSA-secp256r1</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/go/main.go:16`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/go/main.go#L16)

</details>

<details><summary><code>RSA</code> (public-key): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)

</details>

<details><summary><code>RSA</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)

</details>

<details><summary><code>RSA-2048</code> (public-key): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/go/main.go:15`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/go/main.go#L15)
- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:13`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L13)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-256</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)
- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:17`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L17)

</details>

<details><summary><code>pqc-scan-test-fixture.invalid</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)

</details>

<details><summary><code>RSA-2048</code> (public key file): 1 occurrence</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)

</details>

<details><summary><code>RSA-2048</code> (private key file): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Private key file committed to the repository.

- [`tests/fixtures/sample-app/certs/test-only-key.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-key.pem)

</details>

<details><summary><code>AES-128-GCM</code> (authenticated encryption): 1 occurrence</summary>

> AES-128 meets NIST security category 1, but CNSA 2.0 and long-lived data call for AES-256.

- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:26`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L26)

</details>

<details><summary><code>AES-256</code> (block cipher): 1 occurrence</summary>

> Considered adequate against classical and quantum attack (NIST IR 8547 keeps symmetric algorithms and hashes).

- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:23`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L23)

</details>

<details><summary><code>NATIVEPRNG</code> (random generator): 1 occurrence</summary>

> Considered adequate against classical and quantum attack (NIST IR 8547 keeps symmetric algorithms and hashes).

- [`tests/fixtures/sample-app/go/main.go:16`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/go/main.go#L16)

</details>

<details><summary><code>SHA-256</code> (hash): 3 occurrences</summary>

> Considered adequate against classical and quantum attack (NIST IR 8547 keeps symmetric algorithms and hashes).

- [`tests/fixtures/sample-app/certs/test-only-cert.pem`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/certs/test-only-cert.pem)
- [`tests/fixtures/sample-app/go/main.go:18`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/go/main.go#L18)
- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:17`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L17)

</details>

<details><summary><code>key</code> (secret key (in code)): 1 occurrence</summary>

- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:13`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L13)

</details>

<details><summary><code>secret-key</code> (secret key (in code)): 1 occurrence</summary>

- [`tests/fixtures/sample-app/java/src/main/java/demo/App.java:23`](https://github.com/AppSecHQ/pqc-scan/blob/29899a59b0df7cb112ec71ebafc21667c4a17783/tests/fixtures/sample-app/java/src/main/java/demo/App.java#L23)

</details>

## PQC findings

No quantum-vulnerable cryptography was reported in the code the rules could read. See Coverage above.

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
- **Risk classes** follow NIST IR 8547, FIPS 203/204/205 and SP 800-131A, applied by the versioned policy in `pqcscan/data/crypto-risk.yml`.

Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.
