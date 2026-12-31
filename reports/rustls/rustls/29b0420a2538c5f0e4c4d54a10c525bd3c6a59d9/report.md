# PQC scan report: `rustls/rustls`

| | |
|---|---|
| Repository | [`rustls/rustls`](https://github.com/rustls/rustls) |
| Commit | [`29b0420a2538`](https://github.com/rustls/rustls/tree/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9) (`main`) |
| Scanned | 2026-12-31 18:44:33 UTC |
| Request | https://github.com/AppSecHQ/pqc-scan/issues/6 |
| Tools | pqc-scan `0.1.0` · bearer `2.1.3` · bearer-rules `v0.48.4` · cbomkit-action `edge@7dfc905` · cbomkit-theia `1.1.2` · pqc-rules `a714adde37af` |

> Findings in this report are migration items: code that depends on cryptography with an end date. They are not vulnerabilities that can be exploited today, and the report is not a security audit.

## Summary

**PQC findings: 0**

**Cryptographic inventory: 79 assets** (15 algorithms, 50 certificates, 14 keys and other material)

| Risk class | Assets | Meaning |
|---|---:|---|
| Classically weak or deprecated | 35 | Broken or deprecated today, regardless of quantum computers. |
| Quantum-vulnerable | 75 | Public-key cryptography that a large quantum computer breaks. NIST stops allowing it between now and the end of 2032, depending on the algorithm. |
| Needs review | 18 | Acceptable or not depending on parameters or context the scan could not determine. |
| No known issue | 3 | Considered adequate against classical and quantum attack at current parameter sizes. |

An asset can fall into more than one class, for example a 1024-bit RSA key.

| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |
|---|---:|---|
| Disallowed now | 33 | NIST already disallows these for new signatures and key establishment. They include what the US government asks to be mitigated immediately (DSA, deprecated Diffie-Hellman groups, pairing-based cryptography). |
| Disallowed after 2027 | 1 | Elliptic curves smaller than 384 bits, such as P-256 and Ed25519. Deprecated now, disallowed after 31 December 2027. |
| Disallowed after 2032 | 12 | RSA of 2048 bits or more, P-384 and larger curves, safe-prime Diffie-Hellman of 2048 bits or more. Deprecated after 31 December 2028, disallowed after 31 December 2032. |
| Date not determined | 29 | The scan saw the algorithm but not the curve, group or key size that decides its date, or NIST's tables do not list it. |

Dates are from [NIST Cryptographic Algorithm Transitions, updated 30 December 2026](https://csrc.nist.gov/projects/crypto-transitions). They replace the 2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying existing signatures stays permitted.

### What matters most

1. 35 assets are classically weak or deprecated today: RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, ponytown RSA 2048 CA, ponytown RSA 2048 level 2 intermediate, ponytown RSA 3072 CA and 22 more.
2. 1 asset uses an elliptic curve smaller than 384 bits, which NIST disallows for new use after 31 December 2027: Ed25519.
3. 33 private key files are committed to the repository. Check whether any is used outside tests.
4. Only 0.1% of the code is in a language the PQC rules read. A short findings list here does not mean the repository is free of quantum-vulnerable cryptography.

## Coverage

The PQC rules read **0.1%** of this repository's code; the source-level inventory scanner reads **0.1%**. Code in other languages was not analysed.

| Language | Share of code | PQC findings | Source inventory |
|---|---:|---|---|
| Rust | 99.9% | **not covered** | **not covered** |
| Python | 0.1% | scanned | scanned |

| Scanner | Result | Time |
|---|---|---:|
| Bearer CLI + pqc-rules (PQC findings) | completed | 5.7s |
| Bearer CLI weak-cryptography rules (inventory input) | completed | 5.4s |
| CBOMkit sonar-cryptography (source inventory: Java, Python, Go) | completed | 1.5s |
| CBOMkit-theia (certificates, key files, configuration) | completed | 2.2s |

- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.
- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.
- "Rule-derived only" means the inventory for that language comes from Bearer rule matches, which name the algorithm family but not parameters such as key size or mode.

## Cryptographic inventory

The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).

| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |
|---|---|---|---|---|---|---:|
| `ECDSA-SHA-1` | signature | parameter set: `160` | Classically weak or deprecated<br>Quantum-vulnerable (date not determined) | SHA-256 or stronger (SHA-2 or SHA-3)<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 2 |
| `RSA-PKCS1-1.5-SHA-1` | signature | parameter set: `160`<br>padding: `pkcs1v15` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | SHA-256 or stronger (SHA-2 or SHA-3)<br>ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `RSA-PKCS1-1.5-SHA-256` | signature | parameter set: `256`<br>padding: `pkcs1v15` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 33 |
| `RSA-PKCS1-1.5-SHA-384` | signature | parameter set: `384`<br>padding: `pkcs1v15` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 12 |
| `RSA-PKCS1-1.5-SHA-512` | signature | parameter set: `512`<br>padding: `pkcs1v15` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 12 |
| `SHA-1` | hash | parameter set: `1` | Classically weak or deprecated | SHA-256 or stronger (SHA-2 or SHA-3) | cbomkit-theia | 3 |
| `*.arstechnica.com` | certificate | issuer: `Amazon RSA 2048 M03`<br>valid until: `2026-08-23`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `*.duckduckgo.com` | certificate | issuer: `DigiCert Global G2 TLS RSA SHA256 2020 CA1`<br>valid until: `2026-12-20`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `*.reddit.com` | certificate | issuer: `DigiCert Global G2 TLS RSA SHA256 2020 CA1`<br>valid until: `2026-05-22`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `Amazon Root CA 1` | certificate | issuer: `Starfield Services Root Certificate Authority - G2`<br>valid until: `2037-12-31`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `Amazon RSA 2048 M03` | certificate | issuer: `Amazon Root CA 1`<br>valid until: `2030-08-23`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `DigiCert Global G2 TLS RSA SHA256 2020 CA1` | certificate | issuer: `DigiCert Global Root G2`<br>valid until: `2031-03-29`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 2 |
| `DigiCert Global Root G2` | certificate | issuer: `DigiCert Global Root G2`<br>valid until: `2038-01-15`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `E8` | certificate | issuer: `ISRG Root X1`<br>valid until: `2027-03-12`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `GTS Root R1` | certificate | issuer: `GlobalSign Root CA`<br>valid until: `2028-01-28`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `GTS Root R4` | certificate | issuer: `GlobalSign Root CA`<br>valid until: `2028-01-28`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `ponytown client` | certificate | issuer: `ponytown RSA 2048 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown client` | certificate | issuer: `ponytown RSA 3072 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-384` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown client` | certificate | issuer: `ponytown RSA 4096 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-512` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown RSA 2048 CA` | certificate | issuer: `ponytown RSA 2048 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown RSA 2048 level 2 intermediate` | certificate | issuer: `ponytown RSA 2048 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown RSA 3072 CA` | certificate | issuer: `ponytown RSA 3072 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-384` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown RSA 3072 level 2 intermediate` | certificate | issuer: `ponytown RSA 3072 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-384` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown RSA 4096 CA` | certificate | issuer: `ponytown RSA 4096 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-512` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown RSA 4096 level 2 intermediate` | certificate | issuer: `ponytown RSA 4096 CA`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-512` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `R12` | certificate | issuer: `ISRG Root X1`<br>valid until: `2027-03-12`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `R13` | certificate | issuer: `ISRG Root X1`<br>valid until: `2027-03-12`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `rust-lang.org` | certificate | issuer: `R12`<br>valid until: `2026-04-24`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `testserver.com` | certificate | issuer: `ponytown RSA 2048 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `testserver.com` | certificate | issuer: `ponytown RSA 3072 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-384` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `testserver.com` | certificate | issuer: `ponytown RSA 4096 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `RSA-PKCS1-1.5-SHA-512` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `WR2` | certificate | issuer: `GTS Root R1`<br>valid until: `2029-02-20`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `www.google.com` | certificate | issuer: `WR2`<br>valid until: `2026-04-06`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `x.com` | certificate | issuer: `R13`<br>valid until: `2026-04-23`<br>signed with: `RSA-PKCS1-1.5-SHA-256` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures<br>ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `RSA-1024` | private key file | size: `1024 bits` | Classically weak or deprecated<br>Quantum-vulnerable (disallowed now)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `ECDSA` | signature |  | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 54 |
| `ECDSA-SHA-256` | signature | parameter set: `256` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 14 |
| `ECDSA-SHA-384` | signature | parameter set: `384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 21 |
| `ECDSA-SHA-512` | signature | parameter set: `512` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 12 |
| `RSA` | public-key |  | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 32 |
| `RSA` | signature |  | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 58 |
| `*.wikipedia.org` | certificate | issuer: `E8`<br>valid until: `2026-03-08`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `Entrust OV TLS Issuing ECC CA 2` | certificate | issuer: `Sectigo Public Server Authentication Root E46`<br>valid until: `2027-12-10`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `github.com` | certificate | issuer: `Sectigo Public Server Authentication CA DV E36`<br>valid until: `2026-04-05`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `news.ycombinator.com` | certificate | issuer: `E8`<br>valid until: `2026-04-11`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `ponytown client` | certificate | issuer: `ponytown ECDSA p256 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown client` | certificate | issuer: `ponytown ECDSA p384 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown client` | certificate | issuer: `ponytown ECDSA p521 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-512` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `ponytown ECDSA p256 CA` | certificate | issuer: `ponytown ECDSA p256 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown ECDSA p256 level 2 intermediate` | certificate | issuer: `ponytown ECDSA p256 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown ECDSA p384 CA` | certificate | issuer: `ponytown ECDSA p384 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown ECDSA p384 level 2 intermediate` | certificate | issuer: `ponytown ECDSA p384 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown ECDSA p521 CA` | certificate | issuer: `ponytown ECDSA p521 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-512` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `ponytown ECDSA p521 level 2 intermediate` | certificate | issuer: `ponytown ECDSA p521 CA`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-512` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `Sectigo Public Server Authentication CA DV E36` | certificate | issuer: `Sectigo Public Server Authentication Root E46`<br>valid until: `2036-03-21`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `Sectigo Public Server Authentication Root E46` | certificate | issuer: `USERTrust ECC Certification Authority`<br>valid until: `2038-01-18`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 2 |
| `servo.org` | certificate | issuer: `WE1`<br>valid until: `2026-04-24`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `stackoverflow.com` | certificate | issuer: `E8`<br>valid until: `2026-03-22`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `testserver.com` | certificate | issuer: `ponytown ECDSA p256 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-256` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `testserver.com` | certificate | issuer: `ponytown ECDSA p384 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `testserver.com` | certificate | issuer: `ponytown ECDSA p521 level 2 intermediate`<br>valid until: `4096-01-01`<br>signed with: `ECDSA-SHA-512` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 3 |
| `WE1` | certificate | issuer: `GTS Root R4`<br>valid until: `2029-02-20`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `www.washingtonpost.com` | certificate | issuer: `Entrust OV TLS Issuing ECC CA 2`<br>valid until: `2026-10-05`<br>signed with: `ECDSA-SHA-384` | Quantum-vulnerable (date not determined)<br>Needs review | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 1 |
| `ECDSA` | public key file | algorithm: `ECDSA` | Quantum-vulnerable (date not determined) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 54 |
| `ECDSA` | private key file |  | Quantum-vulnerable (date not determined)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 14 |
| `Ed25519` | private key file |  | Quantum-vulnerable (disallowed after 2027)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 4 |
| `RSA-1024` | public key file | size: `1024 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 1 |
| `RSA-2048` | public key file | size: `2048 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 15 |
| `RSA-2048` | public key file | size: `2048 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 14 |
| `RSA-2048` | private key file | size: `2048 bits` | Quantum-vulnerable (disallowed after 2032)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 6 |
| `RSA-3072` | public key file | size: `3072 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 8 |
| `RSA-3072` | public key file | size: `3072 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 6 |
| `RSA-3072` | private key file | size: `3072 bits` | Quantum-vulnerable (disallowed after 2032)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 4 |
| `RSA-4096` | public key file | size: `4096 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) | cbomkit-theia | 7 |
| `RSA-4096` | public key file | size: `4096 bits`<br>algorithm: `RSA` | Quantum-vulnerable (disallowed after 2032) | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 8 |
| `RSA-4096` | private key file | size: `4096 bits` | Quantum-vulnerable (disallowed after 2032)<br>Needs review | ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures | cbomkit-theia | 4 |
| `SHA-256` | hash | parameter set: `256` | No known issue |  | cbomkit-theia | 47 |
| `SHA-384` | hash | parameter set: `384` | No known issue |  | cbomkit-theia | 33 |
| `SHA-512` | hash | parameter set: `512` | No known issue |  | cbomkit-theia | 24 |

### Where each asset is used

<details><summary><code>ECDSA-SHA-1</code> (signature): 2 occurrences</summary>

> SHA-1 collisions have been demonstrated. NIST disallows it for signatures now and for every other new use after 31 December 2030.
> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`bogo/keys/ecdsa_p256_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p256_cert.pem)
- [`bogo/keys/ecdsa_p384_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p384_cert.pem)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-1</code> (signature): 1 occurrence</summary>

> SHA-1 collisions have been demonstrated. NIST disallows it for signatures now and for every other new use after 31 December 2030.
> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.

- [`bogo/keys/rsa_1024_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_cert.pem)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-256</code> (signature): 33 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.

- [`bogo/keys/cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/cert.pem)
- [`bogo/keys/rsa_chain_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_cert.pem)
- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)
- [`rustls-test/benches/data/cert-arstechnica.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.1.der)
- [`rustls-test/benches/data/cert-arstechnica.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.2.der)
- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)
- [`rustls-test/benches/data/cert-duckduckgo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.1.der)
- [`rustls-test/benches/data/cert-duckduckgo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.2.der)
- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)
- [`rustls-test/benches/data/cert-google.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.1.der)
- [`rustls-test/benches/data/cert-google.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.2.der)
- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)
- [`rustls-test/benches/data/cert-reddit.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.1.der)
- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)
- [`rustls-test/benches/data/cert-rustlang.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.1.der)
- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)
- [`rustls-test/benches/data/cert-twitter.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.1.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)
- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.cert)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.der)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.cert)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.der)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-384</code> (signature): 12 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.

- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.cert)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.der)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.cert)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.der)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)

</details>

<details><summary><code>RSA-PKCS1-1.5-SHA-512</code> (signature): 12 occurrences</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.

- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.cert)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.der)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.cert)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.der)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)
- [`test-ca/rsa-4096/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.cert)
- [`test-ca/rsa-4096/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.der)

</details>

<details><summary><code>SHA-1</code> (hash): 3 occurrences</summary>

> SHA-1 collisions have been demonstrated. NIST disallows it for signatures now and for every other new use after 31 December 2030.

- [`bogo/keys/ecdsa_p256_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p256_cert.pem)
- [`bogo/keys/ecdsa_p384_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p384_cert.pem)
- [`bogo/keys/rsa_1024_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_cert.pem)

</details>

<details><summary><code>*.arstechnica.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Expired on 2026-08-23.

- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)

</details>

<details><summary><code>*.duckduckgo.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Expired on 2026-12-20.

- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)

</details>

<details><summary><code>*.reddit.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Expired on 2026-05-22.

- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)

</details>

<details><summary><code>Amazon Root CA 1</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-arstechnica.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.2.der)

</details>

<details><summary><code>Amazon RSA 2048 M03</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-arstechnica.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.1.der)

</details>

<details><summary><code>DigiCert Global G2 TLS RSA SHA256 2020 CA1</code> (certificate): 2 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-duckduckgo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.1.der)
- [`rustls-test/benches/data/cert-reddit.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.1.der)

</details>

<details><summary><code>DigiCert Global Root G2</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-duckduckgo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.2.der)

</details>

<details><summary><code>E8</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)

</details>

<details><summary><code>GTS Root R1</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-4096: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-4096: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-google.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.2.der)

</details>

<details><summary><code>GTS Root R4</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-2048/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.cert)
- [`test-ca/rsa-2048/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.der)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-3072: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-3072: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.cert)
- [`test-ca/rsa-3072/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.der)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-4096: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-4096: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-4096/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.cert)
- [`test-ca/rsa-4096/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.der)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)

</details>

<details><summary><code>ponytown RSA 2048 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)

</details>

<details><summary><code>ponytown RSA 2048 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)

</details>

<details><summary><code>ponytown RSA 3072 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-3072: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-3072: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)

</details>

<details><summary><code>ponytown RSA 3072 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-3072: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-3072: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)

</details>

<details><summary><code>ponytown RSA 4096 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-4096: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-4096: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)

</details>

<details><summary><code>ponytown RSA 4096 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-4096: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-4096: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)
- [`test-ca/rsa-4096/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.cert)
- [`test-ca/rsa-4096/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.der)

</details>

<details><summary><code>R12</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-rustlang.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.1.der)

</details>

<details><summary><code>R13</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-twitter.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.1.der)

</details>

<details><summary><code>rust-lang.org</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Expired on 2026-04-24.

- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-2048/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.cert)
- [`test-ca/rsa-2048/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.der)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-384: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-3072: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-3072: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.cert)
- [`test-ca/rsa-3072/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.der)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-512: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-4096: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-4096: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-4096/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.cert)
- [`test-ca/rsa-4096/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.der)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)

</details>

<details><summary><code>WR2</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-google.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.1.der)

</details>

<details><summary><code>www.google.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-04-06.

- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)

</details>

<details><summary><code>x.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits; below the minimum NIST allows.
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm RSA-PKCS1-1.5-SHA-256: Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Public key RSA-2048: Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key RSA-2048: Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Expired on 2026-04-23.

- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)

</details>

<details><summary><code>RSA-1024</code> (private key file): 1 occurrence</summary>

> Key shorter than 2048 bits; below the minimum NIST allows.
> Breakable by a large quantum computer (Shor's algorithm).
> Key shorter than 2048 bits. NIST disallows RSA and finite-field Diffie-Hellman below 2048 bits for new use.
> Private key file committed to the repository.

- [`bogo/keys/rsa_1024_key.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_key.pem)

</details>

<details><summary><code>ECDSA</code> (signature): 54 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`bogo/keys/ecdsa_p256_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p256_cert.pem)
- [`bogo/keys/ecdsa_p384_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p384_cert.pem)
- [`rustls-test/benches/data/cert-github.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.0.der)
- [`rustls-test/benches/data/cert-github.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.1.der)
- [`rustls-test/benches/data/cert-github.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.2.der)
- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)
- [`rustls-test/benches/data/cert-hn.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.0.der)
- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-servo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.0.der)
- [`rustls-test/benches/data/cert-servo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.1.der)
- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)
- [`rustls-test/benches/data/cert-stackoverflow.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.0.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-wapo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.0.der)
- [`rustls-test/benches/data/cert-wapo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.1.der)
- [`rustls-test/benches/data/cert-wapo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.2.der)
- [`rustls-test/benches/data/cert-wikipedia.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.0.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)
- [`test-ca/ecdsa-p256/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.cert)
- [`test-ca/ecdsa-p256/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.der)
- [`test-ca/ecdsa-p256/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.cert)
- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.der)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.cert)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.der)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)
- [`test-ca/ecdsa-p256/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.cert)
- [`test-ca/ecdsa-p256/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.der)
- [`test-ca/ecdsa-p384/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.cert)
- [`test-ca/ecdsa-p384/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.der)
- [`test-ca/ecdsa-p384/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.cert)
- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.der)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.cert)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.der)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)
- [`test-ca/ecdsa-p384/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.cert)
- [`test-ca/ecdsa-p384/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.der)
- [`test-ca/ecdsa-p521/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.cert)
- [`test-ca/ecdsa-p521/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.der)
- [`test-ca/ecdsa-p521/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.cert)
- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.der)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.cert)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- and 4 more in `cbom.cdx.json`

</details>

<details><summary><code>ECDSA-SHA-256</code> (signature): 14 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-github.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.0.der)
- [`rustls-test/benches/data/cert-servo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.0.der)
- [`test-ca/ecdsa-p256/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.cert)
- [`test-ca/ecdsa-p256/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.der)
- [`test-ca/ecdsa-p256/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.cert)
- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.der)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.cert)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.der)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)
- [`test-ca/ecdsa-p256/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.cert)
- [`test-ca/ecdsa-p256/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.der)

</details>

<details><summary><code>ECDSA-SHA-384</code> (signature): 21 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-github.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.1.der)
- [`rustls-test/benches/data/cert-github.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.2.der)
- [`rustls-test/benches/data/cert-hn.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.0.der)
- [`rustls-test/benches/data/cert-servo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.1.der)
- [`rustls-test/benches/data/cert-stackoverflow.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.0.der)
- [`rustls-test/benches/data/cert-wapo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.0.der)
- [`rustls-test/benches/data/cert-wapo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.1.der)
- [`rustls-test/benches/data/cert-wapo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.2.der)
- [`rustls-test/benches/data/cert-wikipedia.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.0.der)
- [`test-ca/ecdsa-p384/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.cert)
- [`test-ca/ecdsa-p384/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.der)
- [`test-ca/ecdsa-p384/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.cert)
- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.der)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.cert)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.der)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)
- [`test-ca/ecdsa-p384/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.cert)
- [`test-ca/ecdsa-p384/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.der)

</details>

<details><summary><code>ECDSA-SHA-512</code> (signature): 12 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p521/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.cert)
- [`test-ca/ecdsa-p521/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.der)
- [`test-ca/ecdsa-p521/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.cert)
- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.der)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.cert)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- [`test-ca/ecdsa-p521/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.der)
- [`test-ca/ecdsa-p521/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.fullchain)
- [`test-ca/ecdsa-p521/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.cert)
- [`test-ca/ecdsa-p521/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.der)

</details>

<details><summary><code>RSA</code> (public-key): 32 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`bogo/keys/cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/cert.pem)
- [`bogo/keys/rsa_1024_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_cert.pem)
- [`bogo/keys/rsa_chain_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_cert.pem)
- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)
- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)
- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)
- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)
- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)
- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)
- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)
- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)
- [`test-ca/rsa-4096/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.cert)
- [`test-ca/rsa-4096/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.der)

</details>

<details><summary><code>RSA</code> (signature): 58 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`bogo/keys/cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/cert.pem)
- [`bogo/keys/rsa_1024_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_cert.pem)
- [`bogo/keys/rsa_chain_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_cert.pem)
- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)
- [`rustls-test/benches/data/cert-arstechnica.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.1.der)
- [`rustls-test/benches/data/cert-arstechnica.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.2.der)
- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)
- [`rustls-test/benches/data/cert-duckduckgo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.1.der)
- [`rustls-test/benches/data/cert-duckduckgo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.2.der)
- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)
- [`rustls-test/benches/data/cert-google.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.1.der)
- [`rustls-test/benches/data/cert-google.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.2.der)
- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)
- [`rustls-test/benches/data/cert-reddit.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.1.der)
- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)
- [`rustls-test/benches/data/cert-rustlang.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.1.der)
- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)
- [`rustls-test/benches/data/cert-twitter.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.1.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)
- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.cert)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.der)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.cert)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.der)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)
- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.cert)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.der)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.cert)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.der)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)
- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.cert)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- and 8 more in `cbom.cdx.json`

</details>

<details><summary><code>*.wikipedia.org</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-03-08.

- [`rustls-test/benches/data/cert-wikipedia.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.0.der)

</details>

<details><summary><code>Entrust OV TLS Issuing ECC CA 2</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-wapo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.1.der)

</details>

<details><summary><code>github.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-04-05.

- [`rustls-test/benches/data/cert-github.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.0.der)

</details>

<details><summary><code>news.ycombinator.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-04-11.

- [`rustls-test/benches/data/cert-hn.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.0.der)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p256/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.cert)
- [`test-ca/ecdsa-p256/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.der)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p384/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.cert)
- [`test-ca/ecdsa-p384/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.der)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)

</details>

<details><summary><code>ponytown client</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-512: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p521/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.cert)
- [`test-ca/ecdsa-p521/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.der)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)

</details>

<details><summary><code>ponytown ECDSA p256 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p256/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.cert)
- [`test-ca/ecdsa-p256/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.der)
- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)

</details>

<details><summary><code>ponytown ECDSA p256 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)
- [`test-ca/ecdsa-p256/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.cert)
- [`test-ca/ecdsa-p256/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.der)

</details>

<details><summary><code>ponytown ECDSA p384 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p384/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.cert)
- [`test-ca/ecdsa-p384/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.der)
- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)

</details>

<details><summary><code>ponytown ECDSA p384 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)
- [`test-ca/ecdsa-p384/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.cert)
- [`test-ca/ecdsa-p384/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.der)

</details>

<details><summary><code>ponytown ECDSA p521 CA</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-512: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p521/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.cert)
- [`test-ca/ecdsa-p521/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.der)
- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- [`test-ca/ecdsa-p521/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.fullchain)

</details>

<details><summary><code>ponytown ECDSA p521 level 2 intermediate</code> (certificate): 6 occurrences</summary>

> Signature algorithm ECDSA-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-512: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- [`test-ca/ecdsa-p521/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.fullchain)
- [`test-ca/ecdsa-p521/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.cert)
- [`test-ca/ecdsa-p521/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.der)

</details>

<details><summary><code>Sectigo Public Server Authentication CA DV E36</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-github.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.1.der)

</details>

<details><summary><code>Sectigo Public Server Authentication Root E46</code> (certificate): 2 occurrences</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-github.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.2.der)
- [`rustls-test/benches/data/cert-wapo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.2.der)

</details>

<details><summary><code>servo.org</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-04-24.

- [`rustls-test/benches/data/cert-servo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.0.der)

</details>

<details><summary><code>stackoverflow.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-03-22.

- [`rustls-test/benches/data/cert-stackoverflow.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.0.der)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-256: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-256: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p256/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.cert)
- [`test-ca/ecdsa-p256/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.der)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p384/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.cert)
- [`test-ca/ecdsa-p384/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.der)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)

</details>

<details><summary><code>testserver.com</code> (certificate): 3 occurrences</summary>

> Signature algorithm ECDSA-SHA-512: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-512: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`test-ca/ecdsa-p521/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.cert)
- [`test-ca/ecdsa-p521/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.der)
- [`test-ca/ecdsa-p521/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.fullchain)

</details>

<details><summary><code>WE1</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`rustls-test/benches/data/cert-servo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.1.der)

</details>

<details><summary><code>www.washingtonpost.com</code> (certificate): 1 occurrence</summary>

> Signature algorithm ECDSA-SHA-384: Breakable by a large quantum computer (Shor's algorithm).
> Signature algorithm ECDSA-SHA-384: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Public key ECDSA: Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Public key ECDSA: Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Expired on 2026-10-05.

- [`rustls-test/benches/data/cert-wapo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.0.der)

</details>

<details><summary><code>ECDSA</code> (public key file): 54 occurrences</summary>

> Algorithm ECDSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm ECDSA: Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.

- [`bogo/keys/ecdsa_p256_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p256_cert.pem)
- [`bogo/keys/ecdsa_p384_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p384_cert.pem)
- [`rustls-test/benches/data/cert-github.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.0.der)
- [`rustls-test/benches/data/cert-github.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.1.der)
- [`rustls-test/benches/data/cert-github.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.2.der)
- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)
- [`rustls-test/benches/data/cert-hn.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.0.der)
- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-servo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.0.der)
- [`rustls-test/benches/data/cert-servo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.1.der)
- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)
- [`rustls-test/benches/data/cert-stackoverflow.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.0.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-wapo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.0.der)
- [`rustls-test/benches/data/cert-wapo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.1.der)
- [`rustls-test/benches/data/cert-wapo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.2.der)
- [`rustls-test/benches/data/cert-wikipedia.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.0.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)
- [`test-ca/ecdsa-p256/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.cert)
- [`test-ca/ecdsa-p256/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.der)
- [`test-ca/ecdsa-p256/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.cert)
- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.der)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.cert)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.der)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)
- [`test-ca/ecdsa-p256/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.cert)
- [`test-ca/ecdsa-p256/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.der)
- [`test-ca/ecdsa-p384/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.cert)
- [`test-ca/ecdsa-p384/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.der)
- [`test-ca/ecdsa-p384/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.cert)
- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.der)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.cert)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.der)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)
- [`test-ca/ecdsa-p384/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.cert)
- [`test-ca/ecdsa-p384/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.der)
- [`test-ca/ecdsa-p521/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.cert)
- [`test-ca/ecdsa-p521/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.der)
- [`test-ca/ecdsa-p521/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.cert)
- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.der)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.cert)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- and 4 more in `cbom.cdx.json`

</details>

<details><summary><code>ECDSA</code> (private key file): 14 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic-curve algorithm whose curve the scan could not see. NIST disallows curves smaller than 384 bits (P-256, Ed25519) for new use after 31 December 2027, and larger curves after 31 December 2032.
> Private key file committed to the repository.

- [`bogo/keys/ecdsa_p256_key.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p256_key.pem)
- [`bogo/keys/ecdsa_p384_key.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/ecdsa_p384_key.pem)
- [`test-ca/ecdsa-p256/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.key)
- [`test-ca/ecdsa-p256/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.key)
- [`test-ca/ecdsa-p256/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.key)
- [`test-ca/ecdsa-p256/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.key)
- [`test-ca/ecdsa-p384/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.key)
- [`test-ca/ecdsa-p384/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.key)
- [`test-ca/ecdsa-p384/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.key)
- [`test-ca/ecdsa-p384/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.key)
- [`test-ca/ecdsa-p521/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.key)
- [`test-ca/ecdsa-p521/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.key)
- [`test-ca/ecdsa-p521/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.key)
- [`test-ca/ecdsa-p521/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.key)

</details>

<details><summary><code>Ed25519</code> (private key file): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> Elliptic curve smaller than 384 bits. NIST has deprecated it and disallows it for new signatures and key establishment after 31 December 2027.
> Private key file committed to the repository.

- [`test-ca/eddsa/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/eddsa/ca.key)
- [`test-ca/eddsa/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/eddsa/client.key)
- [`test-ca/eddsa/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/eddsa/end.key)
- [`test-ca/eddsa/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/eddsa/inter.key)

</details>

<details><summary><code>RSA-1024</code> (public key file): 1 occurrence</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`bogo/keys/rsa_1024_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_1024_cert.pem)

</details>

<details><summary><code>RSA-2048</code> (public key file): 15 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`bogo/keys/cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/cert.pem)
- [`bogo/keys/rsa_chain_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_cert.pem)
- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)
- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)
- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)
- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)
- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)
- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)

</details>

<details><summary><code>RSA-2048</code> (public key file): 14 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-arstechnica.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.1.der)
- [`rustls-test/benches/data/cert-arstechnica.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.2.der)
- [`rustls-test/benches/data/cert-duckduckgo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.1.der)
- [`rustls-test/benches/data/cert-duckduckgo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.2.der)
- [`rustls-test/benches/data/cert-google.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.1.der)
- [`rustls-test/benches/data/cert-reddit.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.1.der)
- [`rustls-test/benches/data/cert-rustlang.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.1.der)
- [`rustls-test/benches/data/cert-twitter.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.1.der)
- [`test-ca/rsa-2048/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.cert)
- [`test-ca/rsa-2048/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.der)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.cert)
- [`test-ca/rsa-2048/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.der)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)

</details>

<details><summary><code>RSA-2048</code> (private key file): 6 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Private key file committed to the repository.

- [`bogo/keys/key.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/key.pem)
- [`bogo/keys/rsa_chain_key.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_key.pem)
- [`test-ca/rsa-2048/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.key)
- [`test-ca/rsa-2048/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.key)
- [`test-ca/rsa-2048/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.key)
- [`test-ca/rsa-2048/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.key)

</details>

<details><summary><code>RSA-3072</code> (public key file): 8 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)

</details>

<details><summary><code>RSA-3072</code> (public key file): 6 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-3072/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.cert)
- [`test-ca/rsa-3072/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.der)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.cert)
- [`test-ca/rsa-3072/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.der)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)

</details>

<details><summary><code>RSA-3072</code> (private key file): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Private key file committed to the repository.

- [`test-ca/rsa-3072/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.key)
- [`test-ca/rsa-3072/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.key)
- [`test-ca/rsa-3072/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.key)
- [`test-ca/rsa-3072/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.key)

</details>

<details><summary><code>RSA-4096</code> (public key file): 7 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`rustls-test/benches/data/cert-google.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.2.der)
- [`test-ca/rsa-4096/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.cert)
- [`test-ca/rsa-4096/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.der)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.cert)
- [`test-ca/rsa-4096/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.der)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)

</details>

<details><summary><code>RSA-4096</code> (public key file): 8 occurrences</summary>

> Algorithm RSA: Breakable by a large quantum computer (Shor's algorithm).
> Algorithm RSA: RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.

- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)
- [`test-ca/rsa-4096/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.cert)
- [`test-ca/rsa-4096/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.der)

</details>

<details><summary><code>RSA-4096</code> (private key file): 4 occurrences</summary>

> Breakable by a large quantum computer (Shor's algorithm).
> RSA. With a modulus of 2048 bits or more, NIST keeps it acceptable through 2028, deprecates it after 31 December 2028 and disallows it for new use after 31 December 2032. Smaller moduli are disallowed now.
> Private key file committed to the repository.

- [`test-ca/rsa-4096/ca.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.key)
- [`test-ca/rsa-4096/client.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.key)
- [`test-ca/rsa-4096/end.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.key)
- [`test-ca/rsa-4096/inter.key`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.key)

</details>

<details><summary><code>SHA-256</code> (hash): 47 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`bogo/keys/cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/cert.pem)
- [`bogo/keys/rsa_chain_cert.pem`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/bogo/keys/rsa_chain_cert.pem)
- [`rustls-test/benches/data/cert-arstechnica.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.0.der)
- [`rustls-test/benches/data/cert-arstechnica.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.1.der)
- [`rustls-test/benches/data/cert-arstechnica.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-arstechnica.2.der)
- [`rustls-test/benches/data/cert-duckduckgo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.0.der)
- [`rustls-test/benches/data/cert-duckduckgo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.1.der)
- [`rustls-test/benches/data/cert-duckduckgo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-duckduckgo.2.der)
- [`rustls-test/benches/data/cert-github.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.0.der)
- [`rustls-test/benches/data/cert-google.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.0.der)
- [`rustls-test/benches/data/cert-google.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.1.der)
- [`rustls-test/benches/data/cert-google.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-google.2.der)
- [`rustls-test/benches/data/cert-hn.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.1.der)
- [`rustls-test/benches/data/cert-reddit.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.0.der)
- [`rustls-test/benches/data/cert-reddit.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-reddit.1.der)
- [`rustls-test/benches/data/cert-rustlang.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.0.der)
- [`rustls-test/benches/data/cert-rustlang.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-rustlang.1.der)
- [`rustls-test/benches/data/cert-servo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.0.der)
- [`rustls-test/benches/data/cert-servo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.2.der)
- [`rustls-test/benches/data/cert-stackoverflow.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.1.der)
- [`rustls-test/benches/data/cert-twitter.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.0.der)
- [`rustls-test/benches/data/cert-twitter.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-twitter.1.der)
- [`rustls-test/benches/data/cert-wikipedia.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.1.der)
- [`test-ca/ecdsa-p256/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.cert)
- [`test-ca/ecdsa-p256/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/ca.der)
- [`test-ca/ecdsa-p256/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.cert)
- [`test-ca/ecdsa-p256/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.chain)
- [`test-ca/ecdsa-p256/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.der)
- [`test-ca/ecdsa-p256/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/client.fullchain)
- [`test-ca/ecdsa-p256/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.cert)
- [`test-ca/ecdsa-p256/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.chain)
- [`test-ca/ecdsa-p256/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.der)
- [`test-ca/ecdsa-p256/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/end.fullchain)
- [`test-ca/ecdsa-p256/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.cert)
- [`test-ca/ecdsa-p256/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p256/inter.der)
- [`test-ca/rsa-2048/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.cert)
- [`test-ca/rsa-2048/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/ca.der)
- [`test-ca/rsa-2048/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.cert)
- [`test-ca/rsa-2048/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.chain)
- [`test-ca/rsa-2048/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.der)
- [`test-ca/rsa-2048/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/client.fullchain)
- [`test-ca/rsa-2048/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.cert)
- [`test-ca/rsa-2048/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.chain)
- [`test-ca/rsa-2048/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.der)
- [`test-ca/rsa-2048/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/end.fullchain)
- [`test-ca/rsa-2048/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.cert)
- [`test-ca/rsa-2048/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-2048/inter.der)

</details>

<details><summary><code>SHA-384</code> (hash): 33 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`rustls-test/benches/data/cert-github.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.1.der)
- [`rustls-test/benches/data/cert-github.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-github.2.der)
- [`rustls-test/benches/data/cert-hn.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-hn.0.der)
- [`rustls-test/benches/data/cert-servo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-servo.1.der)
- [`rustls-test/benches/data/cert-stackoverflow.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-stackoverflow.0.der)
- [`rustls-test/benches/data/cert-wapo.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.0.der)
- [`rustls-test/benches/data/cert-wapo.1.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.1.der)
- [`rustls-test/benches/data/cert-wapo.2.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wapo.2.der)
- [`rustls-test/benches/data/cert-wikipedia.0.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/rustls-test/benches/data/cert-wikipedia.0.der)
- [`test-ca/ecdsa-p384/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.cert)
- [`test-ca/ecdsa-p384/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/ca.der)
- [`test-ca/ecdsa-p384/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.cert)
- [`test-ca/ecdsa-p384/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.chain)
- [`test-ca/ecdsa-p384/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.der)
- [`test-ca/ecdsa-p384/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/client.fullchain)
- [`test-ca/ecdsa-p384/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.cert)
- [`test-ca/ecdsa-p384/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.chain)
- [`test-ca/ecdsa-p384/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.der)
- [`test-ca/ecdsa-p384/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/end.fullchain)
- [`test-ca/ecdsa-p384/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.cert)
- [`test-ca/ecdsa-p384/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p384/inter.der)
- [`test-ca/rsa-3072/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.cert)
- [`test-ca/rsa-3072/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/ca.der)
- [`test-ca/rsa-3072/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.cert)
- [`test-ca/rsa-3072/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.chain)
- [`test-ca/rsa-3072/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.der)
- [`test-ca/rsa-3072/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/client.fullchain)
- [`test-ca/rsa-3072/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.cert)
- [`test-ca/rsa-3072/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.chain)
- [`test-ca/rsa-3072/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.der)
- [`test-ca/rsa-3072/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/end.fullchain)
- [`test-ca/rsa-3072/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.cert)
- [`test-ca/rsa-3072/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-3072/inter.der)

</details>

<details><summary><code>SHA-512</code> (hash): 24 occurrences</summary>

> Considered adequate against classical and quantum attack. NIST's transition tables keep it acceptable with no end date.

- [`test-ca/ecdsa-p521/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.cert)
- [`test-ca/ecdsa-p521/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/ca.der)
- [`test-ca/ecdsa-p521/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.cert)
- [`test-ca/ecdsa-p521/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.chain)
- [`test-ca/ecdsa-p521/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.der)
- [`test-ca/ecdsa-p521/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/client.fullchain)
- [`test-ca/ecdsa-p521/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.cert)
- [`test-ca/ecdsa-p521/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.chain)
- [`test-ca/ecdsa-p521/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.der)
- [`test-ca/ecdsa-p521/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/end.fullchain)
- [`test-ca/ecdsa-p521/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.cert)
- [`test-ca/ecdsa-p521/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/ecdsa-p521/inter.der)
- [`test-ca/rsa-4096/ca.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.cert)
- [`test-ca/rsa-4096/ca.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/ca.der)
- [`test-ca/rsa-4096/client.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.cert)
- [`test-ca/rsa-4096/client.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.chain)
- [`test-ca/rsa-4096/client.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.der)
- [`test-ca/rsa-4096/client.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/client.fullchain)
- [`test-ca/rsa-4096/end.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.cert)
- [`test-ca/rsa-4096/end.chain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.chain)
- [`test-ca/rsa-4096/end.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.der)
- [`test-ca/rsa-4096/end.fullchain`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/end.fullchain)
- [`test-ca/rsa-4096/inter.cert`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.cert)
- [`test-ca/rsa-4096/inter.der`](https://github.com/rustls/rustls/blob/29b0420a2538c5f0e4c4d54a10c525bd3c6a59d9/test-ca/rsa-4096/inter.der)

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
- **Risk classes and dates** follow NIST's Cryptographic Algorithm Transitions tables of 30 December 2026 (which replace the dates in SP 800-131A and NIST IR 8547), the US government joint statement on post-quantum cryptography of the same day, and FIPS 203/204/205. They are applied by the versioned policy in `pqcscan/data/crypto-risk.yml`. A date is given only where the scan could see the curve, group or key size that decides it.

Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.
