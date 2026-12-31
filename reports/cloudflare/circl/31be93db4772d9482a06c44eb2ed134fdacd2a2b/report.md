# PQC scan report: `cloudflare/circl`

| | |
|---|---|
| Repository | [`cloudflare/circl`](https://github.com/cloudflare/circl) |
| Commit | [`31be93db4772`](https://github.com/cloudflare/circl/tree/31be93db4772d9482a06c44eb2ed134fdacd2a2b) (`main`) |
| Scanned | 2026-12-31 18:45:00 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/5 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 82** (13 high, 69 medium)

| Finding | Severity | Count | In plain words |
|---|---|---:|---|
| Key exchange | high | 13 | Two sides agree on a secret key with Diffie-Hellman or an elliptic curve. |
| Signature | medium | 4 | Data is signed or verified with RSA, DSA, ECDSA or EdDSA. |
| Key generation | medium | 10 | A new RSA or elliptic-curve key pair is created. |
| Pre-standard post-quantum algorithm | medium | 55 | An early version of a post-quantum algorithm (Kyber, Dilithium and others) is used. |

**Cryptographic inventory: 28 assets** (28 algorithms)

| Risk class | Assets | Meaning |
|---|---:|---|
| Classically weak or deprecated | 2 | Broken or deprecated today, regardless of quantum computers. |
| Quantum-vulnerable | 8 | Public-key cryptography that a large quantum computer breaks. NIST stops allowing it between now and the end of 2032, depending on the algorithm. |
| Pre-standard post-quantum | 6 | An early version of a post-quantum algorithm, superseded by the final FIPS standards. |
| No known issue | 14 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |
|---|---:|---|
| Disallowed after 2027 | 4 | Elliptic curves smaller than 384 bits, such as P-256 and Ed25519. Deprecated now, disallowed after 31 December 2027. |
| Disallowed after 2032 | 4 | RSA of 2048 bits or more, P-384 and larger curves, safe-prime Diffie-Hellman of 2048 bits or more. Deprecated after 31 December 2028, disallowed after 31 December 2032. |

Dates are from [NIST Cryptographic Algorithm Transitions, updated 30 December 2026](https://csrc.nist.gov/projects/crypto-transitions). They replace the 2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying existing signatures stays permitted.

### What matters most

1. 13 places establish or encrypt keys with quantum-vulnerable algorithms: key exchange (13). Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists.
2. 2 assets are classically weak or deprecated today: SIDH, SIKE.
3. 4 assets use elliptic curves smaller than 384 bits, which NIST disallows for new use after 31 December 2027: X25519, Ed25519, ECDH, EC-secp256r1.
4. 4 places sign or verify with quantum-vulnerable algorithms: signature (4). Every verifier has to change before the signer does.
5. 55 places use a pre-standard post-quantum algorithm; move to the final FIPS 203/204/205 versions.

## Coverage

The PQC rules read **98.4%** of this repository's code; the source-level inventory scanner reads **98.4%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Go | 98.4% | scanned | scanned |
| C | 1.6% | **not covered** | **not covered** |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 16.5s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 16.1s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 25.0s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 5.0s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `SIDH` | key agreement |  | Classically weak or deprecated<br>Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 29 |
| `SIKE` | key encapsulation |  | Classically weak or deprecated<br>Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 29 |
| `EC-secp256r1` | public-key |  | Quantum-vulnerable (disallowed after 2027) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 1 |
| `EC-secp384r1` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 1 |
| `EC-secp521r1` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 1 |
| `ECDH` | key agreement | curve: `secp256r1` | Quantum-vulnerable (disallowed after 2027) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | bearer-pqc-rules<br>cbomkit | 5 |
| `Ed25519` | signature | curve: `Edwards25519` | Quantum-vulnerable (disallowed after 2027) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules<br>cbomkit | 6 |
| `Ed448` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 4 |
| `X25519` | key agreement |  | Quantum-vulnerable (disallowed after 2027) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | bearer-pqc-rules | 9 |
| `X448` | key agreement |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | bearer-pqc-rules | 5 |
| `Dilithium` | signature |  | Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 3 |
| `FrodoKEM` | key encapsulation |  | Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 1 |
| `Kyber` | key encapsulation |  | Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 14 |
| `Pre-standard PQC algorithm (unspecified)` | algorithm |  | Pre-standard post-quantum | The final parameter sets, ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 8 |
| `AES` | block cipher | parameter set: `128` | No known issue |  | cbomkit | 3 |
| `AES-GCM` | authenticated encryption | parameter set: `128`<br>mode: `gcm` | No known issue |  | cbomkit | 2 |
| `HKDF` | key derivation |  | No known issue |  | cbomkit | 1 |
| `HKDF-SHA-256` | key derivation |  | No known issue |  | cbomkit | 1 |
| `HMAC` | MAC |  | No known issue |  | cbomkit | 1 |
| `NATIVEPRNG` | random generator |  | No known issue |  | cbomkit | 12 |
| `SHA-256` | hash | parameter set: `256` | No known issue |  | cbomkit | 4 |
| `SHA-512` | hash | parameter set: `512` | No known issue |  | cbomkit | 9 |
| `SHA3-224` | hash | parameter set: `224` | No known issue |  | cbomkit | 1 |
| `SHA3-256` | hash | parameter set: `256` | No known issue |  | cbomkit | 23 |
| `SHA3-384` | hash | parameter set: `384` | No known issue |  | cbomkit | 1 |
| `SHA3-512` | hash | parameter set: `512` | No known issue |  | cbomkit | 16 |
| `SHAKE128` | extendable-output function | parameter set: `128` | No known issue |  | cbomkit | 14 |
| `SHAKE256` | extendable-output function | parameter set: `256` | No known issue |  | cbomkit | 81 |

### Where each asset is used

<details><summary><code>SIDH</code> (key agreement): 29 occurrences</summary>

> SIDH and SIKE were broken by a classical attack in 2022.
> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`kem/sike/sikep434/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L77)
- [`kem/sike/sikep434/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L102)
- [`kem/sike/sikep434/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L154)
- [`kem/sike/sikep434/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L172)
- [`kem/sike/sikep434/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L177)
- [`kem/sike/sikep434/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L189)
- [`kem/sike/sikep434/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L200)
- [`kem/sike/sikep434/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L208)
- [`kem/sike/sikep503/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L77)
- [`kem/sike/sikep503/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L102)
- [`kem/sike/sikep503/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L154)
- [`kem/sike/sikep503/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L172)
- [`kem/sike/sikep503/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L177)
- [`kem/sike/sikep503/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L189)
- [`kem/sike/sikep503/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L200)
- [`kem/sike/sikep503/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L208)
- [`kem/sike/sikep751/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L77)
- [`kem/sike/sikep751/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L102)
- [`kem/sike/sikep751/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L154)
- [`kem/sike/sikep751/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L172)
- [`kem/sike/sikep751/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L177)
- [`kem/sike/sikep751/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L189)
- [`kem/sike/sikep751/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L200)
- [`kem/sike/sikep751/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L208)
- [`kem/sike/templates/pkg.templ.go:82`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L82)
- [`kem/sike/templates/pkg.templ.go:107`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L107)
- [`kem/sike/templates/pkg.templ.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L177)
- [`kem/sike/templates/pkg.templ.go:194`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L194)
- [`kem/sike/templates/pkg.templ.go:205`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L205)

</details>

<details><summary><code>SIKE</code> (key encapsulation): 29 occurrences</summary>

> SIDH and SIKE were broken by a classical attack in 2022.
> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`kem/sike/sikep434/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L77)
- [`kem/sike/sikep434/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L102)
- [`kem/sike/sikep434/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L154)
- [`kem/sike/sikep434/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L172)
- [`kem/sike/sikep434/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L177)
- [`kem/sike/sikep434/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L189)
- [`kem/sike/sikep434/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L200)
- [`kem/sike/sikep434/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L208)
- [`kem/sike/sikep503/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L77)
- [`kem/sike/sikep503/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L102)
- [`kem/sike/sikep503/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L154)
- [`kem/sike/sikep503/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L172)
- [`kem/sike/sikep503/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L177)
- [`kem/sike/sikep503/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L189)
- [`kem/sike/sikep503/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L200)
- [`kem/sike/sikep503/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L208)
- [`kem/sike/sikep751/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L77)
- [`kem/sike/sikep751/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L102)
- [`kem/sike/sikep751/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L154)
- [`kem/sike/sikep751/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L172)
- [`kem/sike/sikep751/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L177)
- [`kem/sike/sikep751/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L189)
- [`kem/sike/sikep751/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L200)
- [`kem/sike/sikep751/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L208)
- [`kem/sike/templates/pkg.templ.go:82`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L82)
- [`kem/sike/templates/pkg.templ.go:107`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L107)
- [`kem/sike/templates/pkg.templ.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L177)
- [`kem/sike/templates/pkg.templ.go:194`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L194)
- [`kem/sike/templates/pkg.templ.go:205`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L205)

</details>

<details><summary><code>EC-secp256r1</code> (public-key): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: Key exchange.

- [`kem/schemes/schemes.go:36`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L36)

</details>

<details><summary><code>EC-secp384r1</code> (public-key): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more. NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032.
> Reported by pqc-rules: Key exchange.

- [`kem/schemes/schemes.go:37`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L37)

</details>

<details><summary><code>EC-secp521r1</code> (public-key): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more. NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032.
> Reported by pqc-rules: Key exchange.

- [`kem/schemes/schemes.go:38`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L38)

</details>

<details><summary><code>ECDH</code> (key agreement): 5 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: Key exchange.

- [`hpke/algs.go:249`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L249)
- [`hpke/algs.go:255`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L255)
- [`hpke/algs.go:261`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L261)
- [`hpke/shortkem.go:50`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/shortkem.go#L50)
- [`kem/hybrid/ckem.go:176`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/ckem.go#L176)

</details>

<details><summary><code>Ed25519</code> (signature): 6 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: Signature.

- [`sign/ed25519/ed25519.go:195`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/ed25519.go#L195)
- [`sign/ed25519/signapi.go:65`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/signapi.go#L65)
- [`sign/eddilithium2/eddilithium.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L75)
- [`sign/eddilithium2/eddilithium.go:88`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L88)
- [`sign/eddilithium2/eddilithium.go:107`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L107)
- [`sign/eddilithium2/eddilithium.go:131`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L131)

</details>

<details><summary><code>Ed448</code> (signature): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more. NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032.
> Reported by pqc-rules: Key generation.
> Reported by pqc-rules: Signature.

- [`sign/eddilithium3/eddilithium.go:68`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L68)
- [`sign/eddilithium3/eddilithium.go:81`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L81)
- [`sign/eddilithium3/eddilithium.go:101`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L101)
- [`sign/eddilithium3/eddilithium.go:126`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L126)

</details>

<details><summary><code>X25519</code> (key agreement): 9 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits that NIST's tables do not list. NIST gives an unlisted curve the status of its security strength, which here means deprecated now and disallowed after 31 December 2027. The US government statement of 30 December 2026 covers prime-field curves other than P-384 and P-521.
> Reported by pqc-rules: Key exchange.
> Reported by pqc-rules: Key generation.

- [`hpke/xkem.go:35`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L35)
- [`hpke/xkem.go:153`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L153)
- [`kem/hybrid/xkem.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L74)
- [`kem/hybrid/xkem.go:144`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L144)
- [`kem/schemes/schemes.go:39`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L39)
- [`kem/xwing/xwing.go:127`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L127)
- [`kem/xwing/xwing.go:254`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L254)
- [`kem/xwing/xwing.go:258`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L258)
- [`kem/xwing/xwing.go:292`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L292)

</details>

<details><summary><code>X448</code> (key agreement): 5 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more that NIST's tables do not list. NIST gives an unlisted curve the status of its security strength, which here means disallowed for new use after 31 December 2032.
> Reported by pqc-rules: Key exchange.
> Reported by pqc-rules: Key generation.

- [`hpke/xkem.go:43`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L43)
- [`hpke/xkem.go:158`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L158)
- [`kem/hybrid/xkem.go:79`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L79)
- [`kem/hybrid/xkem.go:152`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L152)
- [`kem/schemes/schemes.go:40`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L40)

</details>

<details><summary><code>Dilithium</code> (signature): 3 occurrences</summary>

> Pre-standard post-quantum algorithm; the final standards differ and are not interoperable with it.
> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`sign/schemes/schemes.go:36`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L36)
- [`sign/schemes/schemes.go:37`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L37)
- [`sign/schemes/schemes.go:38`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L38)

</details>

<details><summary><code>FrodoKEM</code> (key encapsulation): 1 occurrence</summary>

> Pre-standard post-quantum algorithm; the final standards differ and are not interoperable with it.
> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`kem/schemes/schemes.go:41`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L41)

</details>

<details><summary><code>Kyber</code> (key encapsulation): 14 occurrences</summary>

> Pre-standard post-quantum algorithm; the final standards differ and are not interoperable with it.
> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`hpke/algs.go:283`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L283)
- [`kem/hybrid/hybrid.go:68`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L68)
- [`kem/hybrid/hybrid.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L74)
- [`kem/hybrid/hybrid.go:80`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L80)
- [`kem/hybrid/hybrid.go:86`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L86)
- [`kem/hybrid/hybrid.go:92`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L92)
- [`kem/schemes/schemes.go:42`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L42)
- [`kem/schemes/schemes.go:43`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L43)
- [`kem/schemes/schemes.go:44`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L44)
- [`kem/schemes/schemes.go:48`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L48)
- [`kem/schemes/schemes.go:49`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L49)
- [`kem/schemes/schemes.go:50`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L50)
- [`kem/schemes/schemes.go:51`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L51)
- [`kem/schemes/schemes.go:52`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L52)

</details>

<details><summary><code>Pre-standard PQC algorithm (unspecified)</code> (algorithm): 8 occurrences</summary>

> Reported by pqc-rules: Pre-standard post-quantum algorithm.

- [`sign/eddilithium2/eddilithium.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L74)
- [`sign/eddilithium2/eddilithium.go:83`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L83)
- [`sign/eddilithium2/eddilithium.go:100`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L100)
- [`sign/eddilithium3/eddilithium.go:67`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L67)
- [`sign/eddilithium3/eddilithium.go:76`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L76)
- [`sign/eddilithium3/eddilithium.go:94`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L94)
- [`sign/schemes/schemes.go:34`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L34)
- [`sign/schemes/schemes.go:35`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L35)

</details>

<details><summary><code>AES</code> (block cipher): 3 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`hpke/algs.go:181`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L181)
- [`internal/nist/drbg.go:28`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/nist/drbg.go#L28)
- [`internal/nist/drbg.go:52`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/nist/drbg.go#L52)

</details>

<details><summary><code>AES-GCM</code> (authenticated encryption): 2 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`ot/simot/simotlocal.go:22`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/ot/simot/simotlocal.go#L22)
- [`ot/simot/simotlocal.go:45`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/ot/simot/simotlocal.go#L45)

</details>

<details><summary><code>HKDF</code> (key derivation): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`blindsign/blindrsa/partiallyblindrsa/pbrsa.go:97`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/blindsign/blindrsa/partiallyblindrsa/pbrsa.go#L97)

</details>

<details><summary><code>HKDF-SHA-256</code> (key derivation): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`sign/bls/bls.go:272`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/bls/bls.go#L272)

</details>

<details><summary><code>HMAC</code> (MAC): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`sign/slhdsa/params.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/slhdsa/params.go#L113)

</details>

<details><summary><code>NATIVEPRNG</code> (random generator): 12 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`dh/sidh/internal/p434/core.go:281`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/dh/sidh/internal/p434/core.go#L281)
- [`dh/sidh/internal/p503/core.go:281`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/dh/sidh/internal/p503/core.go#L281)
- [`dh/sidh/internal/p751/core.go:281`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/dh/sidh/internal/p751/core.go#L281)
- [`hpke/hybridkem.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/hybridkem.go#L208)
- [`kem/hybrid/ckem.go:120`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/ckem.go#L120)
- [`kem/hybrid/ckem.go:164`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/ckem.go#L164)
- [`kem/hybrid/xkem.go:104`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L104)
- [`kem/hybrid/xkem.go:127`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L127)
- [`kem/xwing/scheme.go:32`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/scheme.go#L32)
- [`sign/mldsa/mldsa44/dilithium.go:60`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa44/dilithium.go#L60)
- [`sign/mldsa/mldsa65/dilithium.go:60`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa65/dilithium.go#L60)
- [`sign/mldsa/mldsa87/dilithium.go:60`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa87/dilithium.go#L60)

</details>

<details><summary><code>SHA-256</code> (hash): 4 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`sign/bls/bls.go:272`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/bls/bls.go#L272)
- [`sign/bls/bls.go:281`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/bls/bls.go#L281)
- [`sign/slhdsa/params.go:130`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/slhdsa/params.go#L130)
- [`sign/slhdsa/state.go:69`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/slhdsa/state.go#L69)

</details>

<details><summary><code>SHA-512</code> (hash): 9 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`sign/ed25519/ed25519.go:195`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/ed25519.go#L195)
- [`sign/ed25519/ed25519.go:217`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/ed25519.go#L217)
- [`sign/ed25519/ed25519.go:230`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/ed25519.go#L230)
- [`sign/ed25519/ed25519.go:342`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/ed25519.go#L342)
- [`sign/ed25519/signapi.go:65`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed25519/signapi.go#L65)
- [`sign/eddilithium2/eddilithium.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L75)
- [`sign/eddilithium2/eddilithium.go:131`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L131)
- [`sign/slhdsa/params.go:133`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/slhdsa/params.go#L133)
- [`sign/slhdsa/state.go:70`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/slhdsa/state.go#L70)

</details>

<details><summary><code>SHA3-224</code> (hash): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`internal/sha3/hashes.go:41`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/hashes.go#L41)

</details>

<details><summary><code>SHA3-256</code> (hash): 23 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`internal/sha3/hashes.go:49`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/hashes.go#L49)
- [`kem/kyber/kyber1024/kyber.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L75)
- [`kem/kyber/kyber1024/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L128)
- [`kem/kyber/kyber1024/kyber.go:183`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L183)
- [`kem/kyber/kyber1024/kyber.go:263`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L263)
- [`kem/kyber/kyber512/kyber.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L75)
- [`kem/kyber/kyber512/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L128)
- [`kem/kyber/kyber512/kyber.go:183`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L183)
- [`kem/kyber/kyber512/kyber.go:263`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L263)
- [`kem/kyber/kyber768/kyber.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L75)
- [`kem/kyber/kyber768/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L128)
- [`kem/kyber/kyber768/kyber.go:183`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L183)
- [`kem/kyber/kyber768/kyber.go:263`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L263)
- [`kem/mlkem/mlkem1024/kyber.go:72`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L72)
- [`kem/mlkem/mlkem1024/kyber.go:220`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L220)
- [`kem/mlkem/mlkem1024/kyber.go:258`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L258)
- [`kem/mlkem/mlkem512/kyber.go:72`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L72)
- [`kem/mlkem/mlkem512/kyber.go:220`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L220)
- [`kem/mlkem/mlkem512/kyber.go:258`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L258)
- [`kem/mlkem/mlkem768/kyber.go:72`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L72)
- [`kem/mlkem/mlkem768/kyber.go:220`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L220)
- [`kem/mlkem/mlkem768/kyber.go:258`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L258)
- [`kem/xwing/xwing.go:60`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L60)

</details>

<details><summary><code>SHA3-384</code> (hash): 1 occurrence</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`internal/sha3/hashes.go:57`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/hashes.go#L57)

</details>

<details><summary><code>SHA3-512</code> (hash): 16 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`internal/sha3/hashes.go:65`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/hashes.go#L65)
- [`kem/kyber/kyber1024/kyber.go:134`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L134)
- [`kem/kyber/kyber1024/kyber.go:173`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L173)
- [`kem/kyber/kyber512/kyber.go:134`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L134)
- [`kem/kyber/kyber512/kyber.go:173`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L173)
- [`kem/kyber/kyber768/kyber.go:134`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L134)
- [`kem/kyber/kyber768/kyber.go:173`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L173)
- [`kem/mlkem/mlkem1024/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L128)
- [`kem/mlkem/mlkem1024/kyber.go:159`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L159)
- [`kem/mlkem/mlkem512/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L128)
- [`kem/mlkem/mlkem512/kyber.go:159`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L159)
- [`kem/mlkem/mlkem768/kyber.go:128`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L128)
- [`kem/mlkem/mlkem768/kyber.go:159`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L159)
- [`pke/kyber/kyber1024/internal/cpapke.go:72`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/kyber1024/internal/cpapke.go#L72)
- [`pke/kyber/kyber512/internal/cpapke.go:70`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/kyber512/internal/cpapke.go#L70)
- [`pke/kyber/kyber768/internal/cpapke.go:72`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/kyber768/internal/cpapke.go#L72)

</details>

<details><summary><code>SHAKE128</code> (extendable-output function): 14 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`internal/sha3/shake.go:91`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/shake.go#L91)
- [`kem/frodo/frodo640shake/frodo.go:98`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/frodo/frodo640shake/frodo.go#L98)
- [`kem/frodo/frodo640shake/frodo.go:198`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/frodo/frodo640shake/frodo.go#L198)
- [`kem/frodo/frodo640shake/frodo.go:284`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/frodo/frodo640shake/frodo.go#L284)
- [`ot/simot/simotlocal.go:168`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/ot/simot/simotlocal.go#L168)
- [`ot/simot/simotlocal.go:222`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/ot/simot/simotlocal.go#L222)
- [`pke/kyber/internal/common/sample.go:199`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/internal/common/sample.go#L199)
- [`sign/dilithium/mode2/internal/sample.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/sample.go#L113)
- [`sign/dilithium/mode3/internal/sample.go:111`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/sample.go#L111)
- [`sign/dilithium/mode5/internal/sample.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/sample.go#L113)
- [`sign/mldsa/mldsa44/internal/sample.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa44/internal/sample.go#L113)
- [`sign/mldsa/mldsa65/internal/sample.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa65/internal/sample.go#L113)
- [`sign/mldsa/mldsa87/internal/sample.go:113`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/mldsa/mldsa87/internal/sample.go#L113)
- [`xof/xof.go:49`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/xof/xof.go#L49)

</details>

<details><summary><code>SHAKE256</code> (extendable-output function): 81 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`dh/sidh/sike.go:58`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/dh/sidh/sike.go#L58)
- [`hpke/genericnoauthkem.go:23`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/genericnoauthkem.go#L23)
- [`internal/sha3/shake.go:98`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/internal/sha3/shake.go#L98)
- [`kem/hybrid/hybrid.go:241`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L241)
- [`kem/hybrid/hybrid.go:280`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L280)
- [`kem/hybrid/xkem.go:118`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L118)
- [`kem/kyber/kyber1024/kyber.go:148`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L148)
- [`kem/kyber/kyber1024/kyber.go:195`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber1024/kyber.go#L195)
- [`kem/kyber/kyber512/kyber.go:148`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L148)
- [`kem/kyber/kyber512/kyber.go:195`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber512/kyber.go#L195)
- [`kem/kyber/kyber768/kyber.go:148`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L148)
- [`kem/kyber/kyber768/kyber.go:195`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/kyber/kyber768/kyber.go#L195)
- [`kem/mlkem/mlkem1024/kyber.go:171`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem1024/kyber.go#L171)
- [`kem/mlkem/mlkem512/kyber.go:171`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem512/kyber.go#L171)
- [`kem/mlkem/mlkem768/kyber.go:171`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/mlkem/mlkem768/kyber.go#L171)
- [`kem/sike/sikep434/sike.go:120`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L120)
- [`kem/sike/sikep434/sike.go:152`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L152)
- [`kem/sike/sikep503/sike.go:120`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L120)
- [`kem/sike/sikep503/sike.go:152`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L152)
- [`kem/sike/sikep751/sike.go:120`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L120)
- [`kem/sike/sikep751/sike.go:152`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L152)
- [`kem/xwing/xwing.go:118`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L118)
- [`pke/kyber/internal/common/sample.go:33`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/internal/common/sample.go#L33)
- [`pke/kyber/internal/common/sample.go:69`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/pke/kyber/internal/common/sample.go#L69)
- [`sign/dilithium/mode2/internal/dilithium.go:123`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/dilithium.go#L123)
- [`sign/dilithium/mode2/internal/dilithium.go:190`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/dilithium.go#L190)
- [`sign/dilithium/mode2/internal/dilithium.go:271`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/dilithium.go#L271)
- [`sign/dilithium/mode2/internal/dilithium.go:330`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/dilithium.go#L330)
- [`sign/dilithium/mode2/internal/dilithium.go:366`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/dilithium.go#L366)
- [`sign/dilithium/mode2/internal/sample.go:169`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/sample.go#L169)
- [`sign/dilithium/mode2/internal/sample.go:201`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/sample.go#L201)
- [`sign/dilithium/mode2/internal/sample.go:302`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode2/internal/sample.go#L302)
- [`sign/dilithium/mode3/internal/dilithium.go:121`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/dilithium.go#L121)
- [`sign/dilithium/mode3/internal/dilithium.go:188`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/dilithium.go#L188)
- [`sign/dilithium/mode3/internal/dilithium.go:269`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/dilithium.go#L269)
- [`sign/dilithium/mode3/internal/dilithium.go:328`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/dilithium.go#L328)
- [`sign/dilithium/mode3/internal/dilithium.go:364`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/dilithium.go#L364)
- [`sign/dilithium/mode3/internal/sample.go:167`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/sample.go#L167)
- [`sign/dilithium/mode3/internal/sample.go:199`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/sample.go#L199)
- [`sign/dilithium/mode3/internal/sample.go:300`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode3/internal/sample.go#L300)
- [`sign/dilithium/mode5/internal/dilithium.go:123`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/dilithium.go#L123)
- [`sign/dilithium/mode5/internal/dilithium.go:190`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/dilithium.go#L190)
- [`sign/dilithium/mode5/internal/dilithium.go:271`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/dilithium.go#L271)
- [`sign/dilithium/mode5/internal/dilithium.go:330`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/dilithium.go#L330)
- [`sign/dilithium/mode5/internal/dilithium.go:366`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/dilithium.go#L366)
- [`sign/dilithium/mode5/internal/sample.go:169`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/sample.go#L169)
- [`sign/dilithium/mode5/internal/sample.go:201`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/sample.go#L201)
- [`sign/dilithium/mode5/internal/sample.go:302`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/dilithium/mode5/internal/sample.go#L302)
- [`sign/ed448/ed448.go:197`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed448/ed448.go#L197)
- [`sign/ed448/ed448.go:212`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/ed448/ed448.go#L212)
- and 31 more in `cbom.cdx.json`

</details>

## PQC findings

Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`. The rules cite NIST IR 8547, whose dates NIST replaced on 30 December 2026; the dates that now apply to each algorithm are in the inventory above.

### Key exchange: 13 (high severity)

Two sides agree on a secret key with Diffie-Hellman or an elliptic curve. **What to do:** Move to a hybrid exchange that adds ML-KEM.

- Replacement: FIPS 203 (ML-KEM), hybrid per RFC 10024 / SP 800-227
- Rule references: NIST IR 8547, IR 8547 Table 4 · CNSA 2.0: ML-KEM-1024
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.2); PCI DSS 4.0.1 (12.3.3, 4.2.1); NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (PR.DS-02); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`hpke/shortkem.go:50`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/shortkem.go#L50) · `go_pqc_key_agreement`
- [`hpke/xkem.go:35`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L35) · `go_pqc_key_agreement`
- [`hpke/xkem.go:43`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L43) · `go_pqc_key_agreement`
- [`kem/hybrid/ckem.go:176`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/ckem.go#L176) · `go_pqc_key_agreement`
- [`kem/hybrid/xkem.go:144`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L144) · `go_pqc_key_agreement`
- [`kem/hybrid/xkem.go:152`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L152) · `go_pqc_key_agreement`
- [`kem/schemes/schemes.go:36`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L36) · `go_pqc_key_agreement`
- [`kem/schemes/schemes.go:37`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L37) · `go_pqc_key_agreement`
- [`kem/schemes/schemes.go:38`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L38) · `go_pqc_key_agreement`
- [`kem/schemes/schemes.go:39`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L39) · `go_pqc_key_agreement`
- [`kem/schemes/schemes.go:40`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L40) · `go_pqc_key_agreement`
- [`kem/xwing/xwing.go:258`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L258) · `go_pqc_key_agreement`
- [`kem/xwing/xwing.go:292`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L292) · `go_pqc_key_agreement`

</details>

### Signature: 4 (medium severity)

Data is signed or verified with RSA, DSA, ECDSA or EdDSA. **What to do:** Plan a move to ML-DSA together with whoever verifies the signature.

- Replacement: FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- Rule references: NIST IR 8547, IR 8547 Table 2 · CNSA 2.0: ML-DSA-87 (LMS/XMSS for firmware)
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3); NIST SP 800-53 Rev. 5 (SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`sign/eddilithium2/eddilithium.go:88`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L88) · `go_pqc_signature`
- [`sign/eddilithium2/eddilithium.go:107`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L107) · `go_pqc_signature`
- [`sign/eddilithium3/eddilithium.go:81`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L81) · `go_pqc_signature`
- [`sign/eddilithium3/eddilithium.go:101`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L101) · `go_pqc_signature`

</details>

### Key generation: 10 (medium severity)

A new RSA or elliptic-curve key pair is created. **What to do:** Record what the key is for; use ML-KEM or ML-DSA in new code.

- Replacement: FIPS 203, FIPS 204, FIPS 205
- Rule references: NIST IR 8547, IR 8547 Tables 2 and 4 · CNSA 2.0: ML-KEM-1024, ML-DSA-87
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.1.2, 11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3, 3.7); NIST SP 800-53 Rev. 5 (SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`hpke/xkem.go:153`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L153) · `go_pqc_key_generation`
- [`hpke/xkem.go:158`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/xkem.go#L158) · `go_pqc_key_generation`
- [`kem/hybrid/xkem.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L74) · `go_pqc_key_generation`
- [`kem/hybrid/xkem.go:79`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/xkem.go#L79) · `go_pqc_key_generation`
- [`kem/xwing/xwing.go:127`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L127) · `go_pqc_key_generation`
- [`kem/xwing/xwing.go:254`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/xwing/xwing.go#L254) · `go_pqc_key_generation`
- [`sign/eddilithium2/eddilithium.go:75`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L75) · `go_pqc_key_generation`
- [`sign/eddilithium2/eddilithium.go:131`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L131) · `go_pqc_key_generation`
- [`sign/eddilithium3/eddilithium.go:68`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L68) · `go_pqc_key_generation`
- [`sign/eddilithium3/eddilithium.go:126`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L126) · `go_pqc_key_generation`

</details>

### Pre-standard post-quantum algorithm: 55 (medium severity)

An early version of a post-quantum algorithm (Kyber, Dilithium and others) is used. **What to do:** Move to the final version (ML-KEM, ML-DSA, SLH-DSA).

- Replacement: FIPS 203, FIPS 204, FIPS 205 final parameter sets
- Rule references: NIST IR 8547, IR 8547 Tables 3 and 5 · CNSA 2.0: ML-KEM-1024, ML-DSA-87
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.1, 11.6.2); PCI DSS 4.0.1 (12.3.3); NIST SP 800-53 Rev. 5 (SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`hpke/algs.go:283`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/hpke/algs.go#L283) · `go_pqc_prestandard_algorithm`
- [`kem/hybrid/hybrid.go:68`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L68) · `go_pqc_prestandard_algorithm`
- [`kem/hybrid/hybrid.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L74) · `go_pqc_prestandard_algorithm`
- [`kem/hybrid/hybrid.go:80`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L80) · `go_pqc_prestandard_algorithm`
- [`kem/hybrid/hybrid.go:86`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L86) · `go_pqc_prestandard_algorithm`
- [`kem/hybrid/hybrid.go:92`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/hybrid/hybrid.go#L92) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:41`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L41) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:42`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L42) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:43`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L43) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:44`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L44) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:48`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L48) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:49`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L49) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:50`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L50) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:51`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L51) · `go_pqc_prestandard_algorithm`
- [`kem/schemes/schemes.go:52`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/schemes/schemes.go#L52) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L77) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L102) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L154) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L172) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L177) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L189) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L200) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep434/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep434/sike.go#L208) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L77) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L102) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L154) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L172) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L177) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L189) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L200) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep503/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep503/sike.go#L208) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:77`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L77) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:102`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L102) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:154`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L154) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:172`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L172) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L177) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:189`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L189) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:200`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L200) · `go_pqc_prestandard_algorithm`
- [`kem/sike/sikep751/sike.go:208`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/sikep751/sike.go#L208) · `go_pqc_prestandard_algorithm`
- [`kem/sike/templates/pkg.templ.go:82`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L82) · `go_pqc_prestandard_algorithm`
- [`kem/sike/templates/pkg.templ.go:107`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L107) · `go_pqc_prestandard_algorithm`
- [`kem/sike/templates/pkg.templ.go:177`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L177) · `go_pqc_prestandard_algorithm`
- [`kem/sike/templates/pkg.templ.go:194`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L194) · `go_pqc_prestandard_algorithm`
- [`kem/sike/templates/pkg.templ.go:205`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/kem/sike/templates/pkg.templ.go#L205) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium2/eddilithium.go:74`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L74) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium2/eddilithium.go:83`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L83) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium2/eddilithium.go:100`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium2/eddilithium.go#L100) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium3/eddilithium.go:67`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L67) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium3/eddilithium.go:76`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L76) · `go_pqc_prestandard_algorithm`
- [`sign/eddilithium3/eddilithium.go:94`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/eddilithium3/eddilithium.go#L94) · `go_pqc_prestandard_algorithm`
- [`sign/schemes/schemes.go:34`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L34) · `go_pqc_prestandard_algorithm`
- [`sign/schemes/schemes.go:35`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L35) · `go_pqc_prestandard_algorithm`
- [`sign/schemes/schemes.go:36`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L36) · `go_pqc_prestandard_algorithm`
- [`sign/schemes/schemes.go:37`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L37) · `go_pqc_prestandard_algorithm`
- [`sign/schemes/schemes.go:38`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/sign/schemes/schemes.go#L38) · `go_pqc_prestandard_algorithm`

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
