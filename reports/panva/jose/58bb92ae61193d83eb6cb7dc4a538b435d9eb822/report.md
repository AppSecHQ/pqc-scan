# PQC scan report: `panva/jose`

| | |
|---|---|
| Repository | [`panva/jose`](https://github.com/panva/jose) |
| Commit | [`58bb92ae6119`](https://github.com/panva/jose/tree/58bb92ae61193d83eb6cb7dc4a538b435d9eb822) (`main`) |
| Scanned | 2026-12-31 18:43:39 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/8 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 49** (2 high, 47 medium)

| Finding | Severity | Count | In plain words |
|---|---|---:|---|
| RSA encryption | high | 2 | Data or a key is encrypted with RSA. |
| JWT algorithm | medium | 47 | Tokens are signed or encrypted with RS256, ES256, RSA-OAEP or similar. |

**Cryptographic inventory: 14 assets** (13 algorithms, 1 keys and other material)

| Risk class | Assets | Meaning |
|---|---:|---|
| Quantum-vulnerable | 13 | Public-key cryptography that a large quantum computer breaks. NIST stops allowing it between now and the end of 2032, depending on the algorithm. |
| Needs review | 1 | Acceptable or not depending on parameters or context the scan could not determine. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |
|---|---:|---|
| Disallowed after 2027 | 3 | Elliptic curves smaller than 384 bits, such as P-256 and Ed25519. Deprecated now, disallowed after 31 December 2027. |
| Disallowed after 2032 | 7 | RSA of 2048 bits or more, P-384 and larger curves, safe-prime Diffie-Hellman of 2048 bits or more. Deprecated after 31 December 2028, disallowed after 31 December 2032. |
| Date not determined | 3 | The scan saw the algorithm but not the curve, group or key size that decides its date, or NIST's tables do not list it. |

Dates are from [NIST Cryptographic Algorithm Transitions, updated 30 December 2026](https://csrc.nist.gov/projects/crypto-transitions). They replace the 2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying existing signatures stays permitted.

### What matters most

1. 2 places establish or encrypt keys with quantum-vulnerable algorithms: rsa encryption (2). Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists.
2. 3 assets use elliptic curves smaller than 384 bits, which NIST disallows for new use after 31 December 2027: ECDSA-P256-SHA-256, EC-secp256r1, Ed25519.
3. 13 private key files are committed to the repository. Check whether any is used outside tests.
4. 47 places sign or verify with quantum-vulnerable algorithms: jwt algorithm (47). Every verifier has to change before the signer does.

## Coverage

The PQC rules read **99.3%** of this repository's code; the source-level inventory scanner reads **0.0%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| TypeScript | 82.6% | scanned | rule-derived only |
| JavaScript | 16.7% | scanned | rule-derived only |
| Shell | 0.7% | **not covered** | **not covered** |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 4.3s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 4.6s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | not needed (no Java, Python or Go source) | 0.0s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 1.0s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `Classical JWT algorithm (unspecified)` | signature |  | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 7 |
| `EC-secp256r1` | public-key |  | Quantum-vulnerable (disallowed after 2027) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 3 |
| `ECDH-ES` | key agreement |  | Quantum-vulnerable (date not determined) | ML-KEM (FIPS 203), alone or as a hybrid with a classical exchange. NIST keeps allowing the hybrid after the classical part is disallowed | bearer-pqc-rules | 4 |
| `ECDSA-P256-SHA-256` | signature |  | Quantum-vulnerable (disallowed after 2027) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 8 |
| `ECDSA-P521-SHA-512` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 2 |
| `Ed25519` | signature |  | Quantum-vulnerable (disallowed after 2027) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 1 |
| `EdDSA` | signature |  | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 2 |
| `RSA` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 3 |
| `RSA` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 2 |
| `RSA-OAEP` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | bearer-pqc-rules | 4 |
| `RSA-PKCS1-1.5-SHA-256` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 6 |
| `RSASSA-PSS-SHA-256` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 9 |
| `RSASSA-PSS-SHA-384` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | bearer-pqc-rules | 2 |
| `private-key` | private key file |  | Needs review |  | cbomkit-theia | 13 |

### Where each asset is used

<details><summary><code>Classical JWT algorithm (unspecified)</code> (signature): 7 occurrences</summary>

> Reported by pqc-rules: JWT algorithm.

- [`src/jwks/remote.ts:469`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/jwks/remote.ts#L469)
- [`src/jwks/remote.ts:489`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/jwks/remote.ts#L489)
- [`tap/jwks.ts:134`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L134)
- [`test-d/api.ts:146`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L146)
- [`test-d/api.ts:147`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L147)
- [`test-d/api.ts:202`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L202)
- [`test-d/api.ts:216`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L216)

</details>

<details><summary><code>EC-secp256r1</code> (public-key): 3 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: JWT algorithm.

- [`test-d/api.ts:132`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L132)
- [`test-d/api.ts:136`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L136)
- [`test-d/api.ts:290`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L290)

</details>

<details><summary><code>ECDH-ES</code> (key agreement): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jwe.mjs:125`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L125)
- [`cookbook/jwe.mjs:155`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L155)
- [`cookbook/jwe.mjs:197`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L197)
- [`cookbook/jwe.mjs:227`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L227)

</details>

<details><summary><code>ECDSA-P256-SHA-256</code> (signature): 8 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: JWT algorithm.

- [`tap/general.ts:50`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/general.ts#L50)
- [`tap/jwks.ts:233`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L233)
- [`test-d/api.ts:109`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L109)
- [`test-d/api.ts:132`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L132)
- [`test-d/api.ts:136`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L136)
- [`test-d/api.ts:290`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L290)
- [`test-d/api.ts:291`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L291)
- [`test-d/api.ts:292`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L292)

</details>

<details><summary><code>ECDSA-P521-SHA-512</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve of 384 bits or more. NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jws.mjs:145`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L145)
- [`cookbook/jws.mjs:161`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L161)

</details>

<details><summary><code>Ed25519</code> (signature): 1 occurrence</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jws.mjs:56`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L56)

</details>

<details><summary><code>EdDSA</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jws.mjs:56`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L56)
- [`cookbook/jws.mjs:68`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L68)

</details>

<details><summary><code>RSA</code> (signature): 3 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jwe.mjs:8`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L8)
- [`tap/jwks.ts:113`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L113)
- [`tap/jwks.ts:127`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L127)

</details>

<details><summary><code>RSA</code> (public-key): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: RSA encryption.

- [`src/lib/key_management.ts:317`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/lib/key_management.ts#L317)
- [`src/lib/key_management.ts:444`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/lib/key_management.ts#L444)

</details>

<details><summary><code>RSA-OAEP</code> (public-key): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jwe.mjs:5`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L5)
- [`cookbook/jwe.mjs:32`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L32)
- [`tap/general.ts:26`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/general.ts#L26)
- [`test-d/api.ts:120`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L120)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-256</code> (signature): 6 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jws.mjs:5`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L5)
- [`cookbook/jws.mjs:25`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L25)
- [`tap/jwks.ts:83`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L83)
- [`tap/jwks.ts:200`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L200)
- [`tap/jwks.ts:205`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L205)
- [`tap/jwks.ts:214`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L214)

</details>

<details><summary><code>RSASSA-PSS-SHA-256</code> (signature): 9 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: JWT algorithm.

- [`tap/jwks.ts:154`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L154)
- [`tap/jwks.ts:156`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L156)
- [`tap/jwks.ts:165`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L165)
- [`tap/jwks.ts:167`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L167)
- [`tap/jwks.ts:176`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L176)
- [`tap/jwks.ts:178`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L178)
- [`tap/jwks.ts:188`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L188)
- [`tap/jwks.ts:191`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L191)
- [`tap/jwks.ts:228`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L228)

</details>

<details><summary><code>RSASSA-PSS-SHA-384</code> (signature): 2 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Reported by pqc-rules: JWT algorithm.

- [`cookbook/jws.mjs:95`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L95)
- [`cookbook/jws.mjs:115`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L115)

</details>

<details><summary><code>private-key</code> (private key file): 13 occurrences</summary>

> Private key file committed to the repository.

- [`docs/key/import/functions/importPKCS8.md:32`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/docs/key/import/functions/importPKCS8.md#L32)
- [`src/key/import.ts:248`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/key/import.ts#L248)
- [`tap/fixtures.ts:9`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L9)
- [`tap/fixtures.ts:38`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L38)
- [`tap/fixtures.ts:67`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L67)
- [`tap/fixtures.ts:99`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L99)
- [`tap/fixtures.ts:140`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L140)
- [`tap/fixtures.ts:204`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L204)
- [`tap/fixtures.ts:220`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L220)
- [`tap/fixtures.ts:263`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L263)
- [`tap/fixtures.ts:320`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/fixtures.ts#L320)
- [`tap/pem.ts:90`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/pem.ts#L90)
- [`tap/pem.ts:111`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/pem.ts#L111)

</details>

## PQC findings

Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`. The rules cite NIST IR 8547, whose dates NIST replaced on 30 December 2026; the dates that now apply to each algorithm are in the inventory above.

### RSA encryption: 2 (high severity)

Data or a key is encrypted with RSA. **What to do:** Replace with ML-KEM.

- Replacement: FIPS 203 (ML-KEM) per SP 800-227
- Rule references: NIST IR 8547, IR 8547 Table 4 · CNSA 2.0: ML-KEM-1024
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.2); PCI DSS 4.0.1 (12.3.3, 4.2.1); NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (PR.DS-02); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`src/lib/key_management.ts:317`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/lib/key_management.ts#L317) · `javascript_pqc_rsa_encryption`
- [`src/lib/key_management.ts:444`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/lib/key_management.ts#L444) · `javascript_pqc_rsa_encryption`

</details>

### JWT algorithm: 47 (medium severity)

Tokens are signed or encrypted with RS256, ES256, RSA-OAEP or similar. **What to do:** Make the algorithm configurable and plan the change with your identity provider.

- Replacement: FIPS 204 (ML-DSA) via RFC 9964
- Rule references: NIST IR 8547, IR 8547 Table 2 · CNSA 2.0: ML-DSA-87
- Also supports: OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 (11.2.2, 11.6.1); PCI DSS 4.0.1 (12.3.3); NIST SP 800-53 Rev. 5 (SC-13); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 (ID.AM-08); NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2

<details><summary>Locations</summary>

- [`cookbook/jwe.mjs:5`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L5) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:8`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L8) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:32`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L32) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:125`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L125) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:155`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L155) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:197`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L197) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jwe.mjs:227`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jwe.mjs#L227) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:5`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L5) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:25`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L25) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:56`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L56) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:68`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L68) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:95`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L95) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:115`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L115) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:145`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L145) · `javascript_pqc_jwt_algorithm`
- [`cookbook/jws.mjs:161`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/cookbook/jws.mjs#L161) · `javascript_pqc_jwt_algorithm`
- [`src/jwks/remote.ts:469`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/jwks/remote.ts#L469) · `javascript_pqc_jwt_algorithm`
- [`src/jwks/remote.ts:489`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/src/jwks/remote.ts#L489) · `javascript_pqc_jwt_algorithm`
- [`tap/general.ts:26`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/general.ts#L26) · `javascript_pqc_jwt_algorithm`
- [`tap/general.ts:50`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/general.ts#L50) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:83`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L83) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:113`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L113) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:127`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L127) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:134`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L134) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:154`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L154) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:156`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L156) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:165`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L165) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:167`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L167) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:176`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L176) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:178`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L178) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:188`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L188) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:191`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L191) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:200`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L200) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:205`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L205) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:214`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L214) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:228`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L228) · `javascript_pqc_jwt_algorithm`
- [`tap/jwks.ts:233`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/tap/jwks.ts#L233) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:109`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L109) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:120`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L120) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:132`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L132) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:136`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L136) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:146`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L146) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:147`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L147) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:202`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L202) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:216`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L216) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:290`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L290) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:291`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L291) · `javascript_pqc_jwt_algorithm`
- [`test-d/api.ts:292`](https://github.com/panva/jose/blob/58bb92ae61193d83eb6cb7dc4a538b435d9eb822/test-d/api.ts#L292) · `javascript_pqc_jwt_algorithm`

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
