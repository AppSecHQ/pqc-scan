# pqc-scan

[![Repositories scanned](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FAppSecHQ%2Fpqc-scan%2Freports%2Findex.json&query=%24.count&label=repositories%20scanned&color=blue)](https://github.com/AppSecHQ/pqc-scan/tree/reports#readme)

Find the cryptography in a codebase that a quantum computer will break, and get an inventory of all the
cryptography it uses.

pqc-scan produces two things for a source repository:

1. **A Cryptography Bill of Materials (CBOM)** in [CycloneDX](https://cyclonedx.org/capabilities/cbom/) 1.6
   format: every algorithm, protocol, certificate and key file found, where it is used, and a risk class for each.
2. **A post-quantum readiness report**: every place the code depends on quantum-vulnerable cryptography (RSA,
   Diffie-Hellman, elliptic curves), with the NIST replacement for each, found by
   [Bearer CLI](https://github.com/Bearer/bearer) running [Bearer/pqc-rules](https://github.com/Bearer/pqc-rules).

You can request a scan of any public GitHub repository by opening an issue here, or run the same engine on your
own code with one Docker command.

## Completed scans

- [Browse the reports](https://github.com/AppSecHQ/pqc-scan/tree/reports#readme): every repository scanned so
  far, with its latest report and CBOM. The list lives on the `reports` branch.
- [Completed scan requests](https://github.com/AppSecHQ/pqc-scan/issues?q=is%3Aissue+label%3Ascan-completed):
  the issues behind them, each with a summary of its report.

## Request a scan

1. [Open a scan request](https://github.com/AppSecHQ/pqc-scan/issues/new?template=scan-request.yml) and give the
   repository URL.
2. A bot replies with what would be scanned (the exact commit) and how much of the code the scanners can read.
3. A maintainer approves the request. Nothing is scanned before that.
4. The report is posted on your issue, published under
   [`reports/`](https://github.com/AppSecHQ/pqc-scan/tree/reports/reports) on the `reports` branch, and added to
   the [list of completed scans](https://github.com/AppSecHQ/pqc-scan/tree/reports#readme).

Reports are public. They contain file and line references, never source code or key material. If a report about
your repository should come down, [ask for its removal](https://github.com/AppSecHQ/pqc-scan/issues/new?template=report-removal.yml).

## What a report contains

| File | What it is |
|---|---|
| `report.md` | Summary, coverage statement, inventory, findings, method and limits |
| `cbom.cdx.json` | The CBOM, CycloneDX 1.6, schema-validated |
| `pqc.sarif` | PQC findings in SARIF 2.1.0, for GitHub code scanning and other tools |
| `pqc-findings.json` | PQC findings as plain JSON |
| `summary.json` | Counts and metadata, for dashboards |
| `scan-meta.json` | The scanned commit, tool versions, and how each scanner fared |

Findings are migration items, not vulnerabilities that can be exploited today. Each one marks code that depends
on an algorithm with an end date. Since 30 December 2026 those dates come from
[NIST's Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions), which replaced
the 2030 and 2035 dates of NIST IR 8547.

### Risk classes

Every inventory entry gets one or more classes from a versioned policy,
[`pqcscan/data/crypto-risk.yml`](pqcscan/data/crypto-risk.yml):

| Class | Examples |
|---|---|
| Classically weak or deprecated | MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA below 2048 bits, TLS 1.0 and 1.1 |
| Quantum-vulnerable | RSA, DH, ECDH, ECDSA, EdDSA, X25519 |
| Pre-standard post-quantum | Kyber, Dilithium, SPHINCS+ (superseded by FIPS 203, 204, 205); Falcon and HQC (selected by NIST, standard not final) |
| Post-quantum, not a NIST standard | FrodoKEM, Classic McEliece, NTRU, sntrup761 |
| Needs review | AES-128, HMAC-SHA-1, anything the policy does not recognise |
| No known issue | AES-256, SHA-2, SHA-3, HMAC, ChaCha20-Poly1305 |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, hybrids such as X25519MLKEM768 and X-Wing |

Post-quantum algorithms are found by name. pqc-scan reads source and configuration files in any language for
names such as `ML-KEM-768`, `mldsa65` or `X25519MLKEM768`, leaving out comments, tests and vendored code. That
shows where a name is written, not how the algorithm is used.

In languages no other scanner reads (C, C++, Rust, C#, Swift, Kotlin and others), classical algorithms are found
the same way: `RSA`, `ECDSA`, `X25519`, `SHA-1`, `AES` and about forty more names. The report marks those
languages "names only". A name is an inventory entry, never a finding, because a constant for a protocol value
looks the same to the search as a call. Ambiguous words such as `dh`, `dsa` and `des` count only next to a word
that makes them cryptography (`DH_generate_key`, `DsaSign`, `DES_CBC`), and `NO_MD4` is read as switched off.

Classical key exchange that is one half of a hybrid with a post-quantum KEM is reported at low severity, not
high, because NIST keeps allowing it. pqc-scan decides this from names: the line names a hybrid KEM, or the file
is in a directory or file called `hybrid`, `xwing` or `composite` and code in that directory names one. The
report marks each such location so you can check it.

A quantum-vulnerable entry also gets the date after which NIST stops allowing it for new signatures and new key
establishment:

| When NIST stops allowing it | Examples |
|---|---|
| Disallowed now | DSA, RSA and Diffie-Hellman below 2048 bits, curves under 224 bits, pairing-based cryptography |
| Disallowed after 2027 | Curves smaller than 384 bits: P-256, Ed25519, X25519, secp256k1 |
| Disallowed after 2032 | RSA of 2048 bits or more, P-384, P-521, Ed448, safe-prime Diffie-Hellman of 2048 bits or more |
| Date not determined | The scan saw ECDSA, ECDH or DH but not the curve or group that decides the date |

What NIST disallows today is also listed as classically weak. X25519, secp256k1 and the brainpool curves are not
in NIST's tables; the policy dates them by key size, which is NIST's rule for unlisted curves. A copy of NIST's
table ships with the policy (`pqcscan/data/nist-crypto-status.csv`), and the tests check the policy against it.

### Coverage

Every report states which languages the repository is written in and which of them the scanners read. A short
findings list on a repository that is mostly Rust or C means the rules could not read it, not that it is clean:
for those languages the report has an inventory of the algorithms named in the code, and no findings.

| Scanner | Reads | Contributes |
|---|---|---|
| Bearer CLI + pqc-rules | Go, Java, JavaScript, TypeScript, PHP, Python, Ruby | PQC findings; inventory entries where no other scanner reads the code |
| CBOMkit sonar-cryptography | Java, Python, Go | Source-level inventory with parameters (key size, mode, padding) |
| CBOMkit-theia | Any repository | Certificates, key files, OpenSSL and `java.security` configuration |
| Bearer CLI weak-cryptography rules | Same languages as Bearer | Classically weak algorithms, as inventory entries |
| pqc-scan name search | Every language, and configuration files | Post-quantum algorithms by name; classical algorithms by name in languages none of the above reads |

## Run it on your own code

Build the image once, then scan any directory. The scan needs no network, and nothing in the directory is built
or executed.

```bash
git clone https://github.com/AppSecHQ/pqc-scan && cd pqc-scan
scripts/build-image.sh

docker run --rm --network none \
  -v /path/to/your/code:/src:ro -v "$PWD/pqc-report:/out" \
  --user "$(id -u):$(id -g)" \
  pqc-scan:local run /src --out /out
```

The report is written to `./pqc-report`. Add `--slug owner/repo --sha <commit>` to get GitHub permalinks in it.

## How it works

```
issue opened ──> triage ──> /approve by a repo admin ──> scan ──> report ──> comment + reports branch
                 (API only)   (permission checked live)   (no network,   (scanner output treated
                                                           no token)      as untrusted input)
```

The pipeline takes input from anonymous users and scans repositories they choose, so it is built to distrust
both. The details are in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). In short:

- Issue and comment text never reaches a shell. A request is reduced to `owner/repo` and a commit SHA, validated
  and confirmed through the GitHub API.
- What is scanned is the commit the triage comment showed. Approval is refused if the issue changed afterwards.
- The target is cloned without hooks, submodules or LFS, and is never built or run.
- Scanners run in a container with no network, a read-only filesystem, no capabilities, and no credentials.
- Every tool, ruleset, action and Python dependency is pinned by commit, digest or checksum in
  [`pqcscan/data/tools.lock.json`](pqcscan/data/tools.lock.json).

## What it does not see

Static analysis of source code at one commit cannot see keys and settings inside HSMs, cloud KMS or certificate
authorities; TLS handled by load balancers, ingress, CDNs or service meshes; most configuration files;
cryptography inside third-party dependencies and binaries; or what a live connection actually negotiates. The
PQC rules match algorithm names written in code, so an algorithm chosen through configuration or a variable is
not reported.

Bearer leaves test and example code out of the findings: it skips directories named `test`, `tests`, `spec`,
`__tests__`, `fixtures`, `examples`, `mocks` and `node_modules`. Cryptography there can still appear in the
inventory, because the other scanners read those files.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt -e .
.venv/bin/python -m pytest             # unit tests
scripts/build-image.sh                 # build the image with the pinned scanners
.venv/bin/python -m pytest -m integration   # real scanners against tests/fixtures/sample-app
.venv/bin/ruff check . && .venv/bin/zizmor --offline .github/workflows
```

| Path | Contents |
|---|---|
| `pqcscan/` | The engine: `scan.py` runs the scanners, `report.py` builds the report, `pipeline.py` handles issues, `index.py` lists the published reports |
| `pqcscan/cbom/` | Deriving, merging, classifying and validating the CBOM |
| `pqcscan/data/` | Tool pins, risk policy, rule metadata, CycloneDX schema |
| `.github/workflows/` | `triage.yml`, `scan.yml`, `ci.yml` |
| `docs/` | [Security model](docs/SECURITY-MODEL.md), [maintainer guide](docs/MAINTAINERS.md) |
| `PRD.md` | The product requirements this was built from |

## License

pqc-scan is licensed under the [Elastic License 2.0](LICENSE). That is a source-available license, not an
OSI-approved open source license: you may use, copy and modify the software, but you may not offer it to others
as a hosted or managed service.

It runs Bearer CLI and Bearer/pqc-rules (Elastic License 2.0) and the CBOMkit tools (Apache-2.0), and includes
data from pqc-rules and the CycloneDX specification. See [NOTICE](NOTICE).
