# PQC scan report: `paramiko/paramiko`

| | |
|---|---|
| Repository | [`paramiko/paramiko`](https://github.com/paramiko/paramiko) |
| Commit | [`e93073265bd7`](https://github.com/paramiko/paramiko/tree/e93073265bd7d3347ccf9f04fc1d37708edf5ea2) (`main`) |
| Scanned | 2026-12-31 14:13:41 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/7 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 12** (2 high, 10 medium)

| Finding | Severity | Count | In plain words |
|---|---|---:|---|
| Key exchange | high | 2 | Two sides agree on a secret key with Diffie-Hellman or an elliptic curve. |
| Signature | medium | 3 | Data is signed or verified with RSA, DSA, ECDSA or EdDSA. |
| Key generation | medium | 7 | A new RSA or elliptic-curve key pair is created. |

**Cryptographic inventory: 19 assets** (12 algorithms, 7 keys and other material)

| Risk class | Assets | Meaning |
|---|---:|---|
| Classically weak or deprecated | 3 | Broken or deprecated today, regardless of quantum computers. |
| Quantum-vulnerable | 14 | Broken by a large quantum computer. NIST IR 8547 deprecates these after 2030 and disallows them after 2035. |
| Needs review | 3 | Acceptable or not depending on parameters or context the scan could not determine. |
| No known issue | 2 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

### What matters most

1. 2 places establish or encrypt keys with quantum-vulnerable algorithms: key exchange (2). Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists.
2. 3 assets are classically weak or deprecated today: RSA-1024, SHA-1.
3. 14 private key files are committed to the repository. Check whether any is used outside tests.
4. 3 places sign or verify with quantum-vulnerable algorithms: signature (3). Every verifier has to change before the signer does.

## Coverage

The PQC rules read **100.0%** of this repository's code; the source-level inventory scanner reads **100.0%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Python | 100.0% | scanned | scanned |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 3.1s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 3.1s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 6.2s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 0.6s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `SHA-1` | hash |  | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | bearer-rules | 3 |
| `RSA-1024` | private key file | size: `1024 bits` | Classically weak or deprecated<br>Quantum-vulnerable<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 6 |
| `RSA-1024` | public key file | size: `1024 bits` | Classically weak or deprecated<br>Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 6 |
| `Classical signature (unspecified)` | signature |  | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 2 |
| `EC` | public-key |  | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 2 |
| `ECDH` | key agreement |  | Quantum-vulnerable | ML-KEM (FIPS 203), as a hybrid with a classical exchange during the transition | bearer-pqc-rules | 2 |
| `ECDSA` | signature |  | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 1 |
| `Ed25519` | signature | curve: `Edwards25519` | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 2 |
| `Ed448` | signature | curve: `Edwards448` | Quantum-vulnerable | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 2 |
| `RSA` | public-key |  | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules<br>cbomkit | 4 |
| `X25519` | key agreement | curve: `Curve25519` | Quantum-vulnerable | ML-KEM (FIPS 203), as a hybrid with a classical exchange during the transition | cbomkit | 6 |
| `X448` | key agreement | curve: `Curve448` | Quantum-vulnerable | ML-KEM (FIPS 203), as a hybrid with a classical exchange during the transition | cbomkit | 2 |
| `ECDSA` | public key file |  | Quantum-vulnerable | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 7 |
| `ECDSA` | private key file |  | Quantum-vulnerable<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 7 |
| `RSA-2048` | private key file | size: `2048 bits` | Quantum-vulnerable<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `SHA-512` | hash | parameter set: `512` | No known issue |  | cbomkit | 2 |
| `SHAKE256` | extendable-output function | parameter set: `256` | No known issue |  | cbomkit | 2 |
| `private-key` | private key (in code) |  | n/a |  | cbomkit | 3 |
| `public-key` | public key (in code) |  | n/a |  | cbomkit | 2 |

### Where each asset is used

<details><summary><code>SHA-1</code> (hash): 3 occurrences</summary>

> SHA-1 is deprecated; collisions have been demonstrated and NIST disallows it for signatures.
> Reported by Bearer's weak-cryptography rules.

- [`paramiko/config.py:449`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/config.py#L449)
- [`paramiko/transport.py:1896`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L1896)
- [`paramiko/transport.py:1902`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L1902)

</details>

<details><summary><code>RSA-1024</code> (private key file): 6 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows (SP 800-131A).
> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Private key file committed to the repository.

- [`tests/_support/rsa-lonely.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa-lonely.key)
- [`tests/_support/rsa.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>RSA-1024</code> (public key file): 6 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows (SP 800-131A).
> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/_support/rsa-lonely.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa-lonely.key)
- [`tests/_support/rsa.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>Classical signature (unspecified)</code> (signature): 2 occurrences</summary>

> Reported by pqc-rules: Signature.

- [`paramiko/ed25519key.py:58`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ed25519key.py#L58)
- [`paramiko/rsakey.py:171`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L171)

</details>

<details><summary><code>EC</code> (public-key): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Reported by pqc-rules: Key generation.

- [`paramiko/ecdsakey.py:270`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L270)
- [`paramiko/kex_ecdh_nist.py:59`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L59)

</details>

<details><summary><code>ECDH</code> (key agreement): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Reported by pqc-rules: Key exchange.

- [`paramiko/kex_ecdh_nist.py:71`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L71)
- [`paramiko/kex_ecdh_nist.py:117`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L117)

</details>

<details><summary><code>ECDSA</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Reported by pqc-rules: Signature.

- [`paramiko/ecdsakey.py:243`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L243)

</details>

<details><summary><code>Ed25519</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>Ed448</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>RSA</code> (public-key): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Reported by pqc-rules: Key generation.

- [`paramiko/rsakey.py:79`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L79)
- [`paramiko/rsakey.py:189`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L189)
- [`paramiko/rsakey.py:215`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L215)
- [`paramiko/rsakey.py:216`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L216)

</details>

<details><summary><code>X25519</code> (key agreement): 6 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`paramiko/kex_curve25519.py:30`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L30)
- [`paramiko/kex_curve25519.py:45`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L45)
- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:76`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L76)
- [`paramiko/kex_mlkem.py:84`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L84)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>X448</code> (key agreement): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>ECDSA</code> (public key file): 7 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.

- [`tests/_support/ecdsa-256.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/ecdsa-256.key)
- [`tests/test_ecdsa_384.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_384.key)
- [`tests/test_ecdsa_521.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_521.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>ECDSA</code> (private key file): 7 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Private key file committed to the repository.

- [`tests/_support/ecdsa-256.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/ecdsa-256.key)
- [`tests/test_ecdsa_384.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_384.key)
- [`tests/test_ecdsa_521.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_521.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>RSA-2048</code> (private key file): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm). NIST IR 8547 deprecates it after 2030 and disallows it after 2035.
> Private key file committed to the repository.

- [`tests/test_rsa_openssh_nopad.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_rsa_openssh_nopad.key)

</details>

<details><summary><code>SHA-512</code> (hash): 2 occurrences</summary>

> Considered adequate against classical and quantum attack (NIST IR 8547 keeps symmetric algorithms and hashes).

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>SHAKE256</code> (extendable-output function): 2 occurrences</summary>

> Considered adequate against classical and quantum attack (NIST IR 8547 keeps symmetric algorithms and hashes).

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>private-key</code> (private key (in code)): 3 occurrences</summary>

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)
- [`paramiko/rsakey.py:216`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L216)

</details>

<details><summary><code>public-key</code> (public key (in code)): 2 occurrences</summary>

- [`paramiko/rsakey.py:79`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L79)
- [`paramiko/rsakey.py:215`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L215)

</details>

## PQC findings

Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`.

### Key exchange: 2 (high severity)

Two sides agree on a secret key with Diffie-Hellman or an elliptic curve. **What to do:** Move to a hybrid exchange that adds ML-KEM.

- Replacement: FIPS 203 (ML-KEM), hybrid per RFC 10024 / SP 800-227
- NIST IR 8547: IR 8547 Table 4 · CNSA 2.0: ML-KEM-1024
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.2); PCI DSS 4.0.1 (12.3.3, 4.2.1); NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (PR.DS-02); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`paramiko/kex_ecdh_nist.py:71`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L71) · `python_pqc_key_agreement`
- [`paramiko/kex_ecdh_nist.py:117`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L117) · `python_pqc_key_agreement`

</details>

### Signature: 3 (medium severity)

Data is signed or verified with RSA, DSA, ECDSA or EdDSA. **What to do:** Plan a move to ML-DSA together with whoever verifies the signature.

- Replacement: FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- NIST IR 8547: IR 8547 Table 2 · CNSA 2.0: ML-DSA-87 (LMS/XMSS for firmware)
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3); NIST SP 800-53 Rev. 5 (SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`paramiko/ecdsakey.py:243`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L243) · `python_pqc_signature`
- [`paramiko/ed25519key.py:58`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ed25519key.py#L58) · `python_pqc_signature`
- [`paramiko/rsakey.py:171`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L171) · `python_pqc_signature`

</details>

### Key generation: 7 (medium severity)

A new RSA or elliptic-curve key pair is created. **What to do:** Record what the key is for; use ML-KEM or ML-DSA in new code.

- Replacement: FIPS 203, FIPS 204, FIPS 205
- NIST IR 8547: IR 8547 Tables 2 and 4 · CNSA 2.0: ML-KEM-1024, ML-DSA-87
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.1.2, 11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3, 3.7); NIST SP 800-53 Rev. 5 (SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`paramiko/ecdsakey.py:270`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L270) · `python_pqc_key_generation`
- [`paramiko/kex_curve25519.py:30`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L30) · `python_pqc_key_generation`
- [`paramiko/kex_curve25519.py:45`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L45) · `python_pqc_key_generation`
- [`paramiko/kex_ecdh_nist.py:59`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L59) · `python_pqc_key_generation`
- [`paramiko/kex_mlkem.py:76`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L76) · `python_pqc_key_generation`
- [`paramiko/kex_mlkem.py:84`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L84) · `python_pqc_key_generation`
- [`paramiko/rsakey.py:189`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L189) · `python_pqc_key_generation`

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
- **Risk classes** follow NIST IR 8547, FIPS 203/204/205 and SP 800-131A, applied by the versioned policy in `pqcscan/data/crypto-risk.yml`.

Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.
