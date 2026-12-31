# PQC scan report: `paramiko/paramiko`

| | |
|---|---|
| Repository | [`paramiko/paramiko`](https://github.com/paramiko/paramiko) |
| Commit | [`e93073265bd7`](https://github.com/paramiko/paramiko/tree/e93073265bd7d3347ccf9f04fc1d37708edf5ea2) (`main`) |
| Scanned | 2026-12-31 18:44:04 UTC |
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
| Quantum-vulnerable | 14 | Public-key cryptography that a large quantum computer breaks. NIST stops allowing it between now and the end of 2032, depending on the algorithm. |
| Needs review | 3 | Acceptable or not depending on parameters or context the scan could not determine. |
| No known issue | 2 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |
|---|---:|---|
| Disallowed now | 2 | NIST already disallows these for new signatures and key establishment. They include what the US government asks to be mitigated immediately (DSA, deprecated Diffie-Hellman groups, pairing-based cryptography). |
| Disallowed after 2027 | 2 | Elliptic curves smaller than 384 bits, such as P-256 and Ed25519. Deprecated now, disallowed after 31 December 2027. |
| Disallowed after 2032 | 4 | RSA of 2048 bits or more, P-384 and larger curves, safe-prime Diffie-Hellman of 2048 bits or more. Deprecated after 31 December 2028, disallowed after 31 December 2032. |
| Date not determined | 6 | The scan saw the algorithm but not the curve, group or key size that decides its date, or NIST's tables do not list it. |

Dates are from [NIST Cryptographic Algorithm Transitions, updated 30 December 2026](https://csrc.nist.gov/projects/crypto-transitions). They replace the 2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying existing signatures stays permitted.

### What matters most

1. 2 places establish or encrypt keys with quantum-vulnerable algorithms: key exchange (2). Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists.
2. 3 assets are classically weak or deprecated today: RSA-1024, SHA-1.
3. 2 assets use elliptic curves smaller than 384 bits, which NIST disallows for new use after 31 December 2027: X25519, Ed25519.
4. 14 private key files are committed to the repository. Check whether any is used outside tests.
5. 3 places sign or verify with quantum-vulnerable algorithms: signature (3). Every verifier has to change before the signer does.

## Coverage

The PQC rules read **100.0%** of this repository's code; the source-level inventory scanner reads **100.0%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Python | 100.0% | scanned | scanned |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 4.2s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 4.7s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 8.0s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 1.0s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `SHA-1` | hash |  | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | bearer-rules | 3 |
| `RSA-1024` | private key file | size: `1024 bits` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 6 |
| `RSA-1024` | public key file | size: `1024 bits` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 6 |
| `Classical signature (unspecified)` | signature |  | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 2 |
| `EC` | public-key |  | Quantum-vulnerable (date not determined) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 2 |
| `ECDH` | key agreement |  | Quantum-vulnerable (date not determined) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | bearer-pqc-rules | 2 |
| `ECDSA` | signature |  | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 1 |
| `Ed25519` | signature | curve: `Edwards25519` | Quantum-vulnerable (disallowed after 2027) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 2 |
| `Ed448` | signature | curve: `Edwards448` | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit | 2 |
| `RSA` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules<br>cbomkit | 4 |
| `X25519` | key agreement | curve: `Curve25519` | Quantum-vulnerable (disallowed after 2027) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | cbomkit | 6 |
| `X448` | key agreement | curve: `Curve448` | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | cbomkit | 2 |
| `ECDSA` | public key file |  | Quantum-vulnerable (date not determined) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 7 |
| `ECDSA` | private key file |  | Quantum-vulnerable (date not determined)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 7 |
| `RSA-2048` | private key file | size: `2048 bits` | Quantum-vulnerable (disallowed after 2032)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `SHA-512` | hash | parameter set: `512` | No known issue |  | cbomkit | 2 |
| `SHAKE256` | extendable-output function | parameter set: `256` | No known issue |  | cbomkit | 2 |
| `private-key` | private key (in code) |  | n/a |  | cbomkit | 3 |
| `public-key` | public key (in code) |  | n/a |  | cbomkit | 2 |

### Where each asset is used

<details><summary><code>SHA-1</code> (hash): 3 occurrences</summary>

> SHA-1 collisions have been demonstrated. NIST disallows it for signatures now and for every other new use after 31 December 2030.
> Reported by Bearer's weak-cryptography rules.

- [`paramiko/config.py:449`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/config.py#L449)
- [`paramiko/transport.py:1896`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L1896)
- [`paramiko/transport.py:1902`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L1902)

</details>

<details><summary><code>RSA-1024</code> (private key file): 6 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Private key file committed to the repository.

- [`tests/_support/rsa-lonely.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa-lonely.key)
- [`tests/_support/rsa.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/rsa.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>RSA-1024</code> (public key file): 6 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.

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

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Reported by pqc-rules: Key generation.

- [`paramiko/ecdsakey.py:270`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L270)
- [`paramiko/kex_ecdh_nist.py:59`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L59)

</details>

<details><summary><code>ECDH</code> (key agreement): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Reported by pqc-rules: Key exchange.

- [`paramiko/kex_ecdh_nist.py:71`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L71)
- [`paramiko/kex_ecdh_nist.py:117`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L117)

</details>

<details><summary><code>ECDSA</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Reported by pqc-rules: Signature.

- [`paramiko/ecdsakey.py:243`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L243)

</details>

<details><summary><code>Ed25519</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>Ed448</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more. NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>RSA</code> (public-key): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: Key generation.

- [`paramiko/rsakey.py:79`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L79)
- [`paramiko/rsakey.py:189`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L189)
- [`paramiko/rsakey.py:215`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L215)
- [`paramiko/rsakey.py:216`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L216)

</details>

<details><summary><code>X25519</code> (key agreement): 6 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits that NIST's tables do not list. NIST gives an unlisted curve the status of its security strength, which here means deprecated now and disallowed after 31 December 2027. The US government statement of 30 December 2026 covers prime-field curves other than P-384 and P-521.

- [`paramiko/kex_curve25519.py:30`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L30)
- [`paramiko/kex_curve25519.py:45`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L45)
- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:76`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L76)
- [`paramiko/kex_mlkem.py:84`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L84)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>X448</code> (key agreement): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more that NIST's tables do not list. NIST gives an unlisted curve the status of its security strength, which here means disallowed for new use after 31 December 2032.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>ECDSA</code> (public key file): 7 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`tests/_support/ecdsa-256.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/_support/ecdsa-256.key)
- [`tests/test_ecdsa_384.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_384.key)
- [`tests/test_ecdsa_521.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_ecdsa_521.key)
- [`tests/test_pkey.py:69`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L69)
- [`tests/test_pkey.py:87`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L87)
- [`tests/test_pkey.py:95`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L95)
- [`tests/test_pkey.py:104`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_pkey.py#L104)

</details>

<details><summary><code>ECDSA</code> (private key file): 7 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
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

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Private key file committed to the repository.

- [`tests/test_rsa_openssh_nopad.key`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/tests/test_rsa_openssh_nopad.key)

</details>

<details><summary><code>SHA-512</code> (hash): 2 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`paramiko/kex_mlkem.py:75`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L75)
- [`paramiko/kex_mlkem.py:88`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L88)

</details>

<details><summary><code>SHAKE256</code> (extendable-output function): 2 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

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

Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`. The rules cite NIST IR 8547, whose dates NIST replaced on 30 December 2026; the dates that now apply to each algorithm are in the inventory above.

### Key exchange: 2 (high severity)

Two sides agree on a secret key with Diffie-Hellman or an elliptic curve. **What to do:** Move to a hybrid exchange that adds ML-KEM.

- Replacement: FIPS 203 (ML-KEM), hybrid per RFC 10024 / SP 800-227
- Rule references: NIST IR 8547, IR 8547 Table 4 · CNSA 2.0: ML-KEM-1024
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.2); PCI DSS 4.0.1 (12.3.3, 4.2.1); NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (PR.DS-02); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`paramiko/kex_ecdh_nist.py:71`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L71) · `python_pqc_key_agreement`
- [`paramiko/kex_ecdh_nist.py:117`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L117) · `python_pqc_key_agreement`

</details>

### Signature: 3 (medium severity)

Data is signed or verified with RSA, DSA, ECDSA or EdDSA. **What to do:** Plan a move to ML-DSA together with whoever verifies the signature.

- Replacement: FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- Rule references: NIST IR 8547, IR 8547 Table 2 · CNSA 2.0: ML-DSA-87 (LMS/XMSS for firmware)
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3); NIST SP 800-53 Rev. 5 (SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`paramiko/ecdsakey.py:243`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L243) · `python_pqc_signature`
- [`paramiko/ed25519key.py:58`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ed25519key.py#L58) · `python_pqc_signature`
- [`paramiko/rsakey.py:171`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L171) · `python_pqc_signature`

</details>

### Key generation: 7 (medium severity)

A new RSA or elliptic-curve key pair is created. **What to do:** Record what the key is for; use ML-KEM or ML-DSA in new code.

- Replacement: FIPS 203, FIPS 204, FIPS 205
- Rule references: NIST IR 8547, IR 8547 Tables 2 and 4 · CNSA 2.0: ML-KEM-1024, ML-DSA-87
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
- **Risk classes and dates** follow NIST's Cryptographic Algorithm Transitions tables of 30 December 2026 (which replace the dates in SP 800-131A and NIST IR 8547), the US government joint statement on post-quantum cryptography of the same day, and FIPS 203/204/205. They are applied by the versioned policy in `pqcscan/data/crypto-risk.yml`. A date is given only where the scan could see the curve, group or key size that decides it.

Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.
