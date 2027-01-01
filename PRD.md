# pqc-scan: Product Requirements Document

| | |
|---|---|
| Status | Approved 2026-12-06; M0 to M4 built and live (see section 13) |
| Date | 2026-12-05 |
| Repository | [AppSecHQ/pqc-scan](https://github.com/AppSecHQ/pqc-scan) |
| License (this project) | Elastic License 2.0 |
| Built on | [Bearer CLI](https://github.com/Bearer/bearer) v2.1.x, [Bearer/pqc-rules](https://github.com/Bearer/pqc-rules) |
| Reference pipeline | [AppSecHQ/skill-scanner-test](https://github.com/AppSecHQ/skill-scanner-test) |

## 1. Summary

pqc-scan is a public, request-driven scanning service that runs entirely in GitHub Actions. Anyone opens a GitHub
issue naming a public source repository. After a repo admin approves the request, the pipeline scans that
repository and publishes a report with two parts:

1. **Cryptography Bill of Materials (CBOM)**: an inventory of the cryptography the application uses, in CycloneDX
   CBOM format, with a top-level summary, supporting detail, and known risks highlighted.
2. **Post-quantum readiness scan**: every place the code depends on quantum-vulnerable cryptography, found by
   Bearer CLI running the pqc-rules ruleset, with the NIST replacement for each finding.

The same engine is a CLI that anyone can run locally against their own code.

## 2. Background

- NIST IR 8547 (the guidance when this was written) deprecated RSA, DH, ECDH, ECDSA and EdDSA after 2030 and
  disallowed them after 2035. On 30 December 2026 NIST replaced those dates: curves under 384 bits are disallowed
  after 2027 and the rest after 2032 (see 7.3 and risk policy v2). Data encrypted
  today can be recorded now and decrypted later.
- Every migration guide starts with the same step: find out where the cryptography is. Most teams have no
  inventory.
- Bearer published pqc-rules (66 rules, 11 finding families, 6 language directories covering Go, Java,
  JavaScript/TypeScript, PHP, Python, Ruby). It finds quantum-vulnerable public-key usage but, by design, does not
  report symmetric ciphers, hashes, or already-migrated code, so it is not an inventory by itself.
- CycloneDX CBOM (CycloneDX 1.6 and later, ratified as ECMA-424) is the standard machine-readable format for a
  cryptographic inventory, and open source generators exist.

pqc-scan joins the two: a standards-based inventory and a prioritized PQC findings list, with zero setup for the
person asking.

## 3. Goals and non-goals

### Goals

- G1. A person with only a GitHub account can request a scan of any public GitHub repository and receive a report.
- G2. No scan runs without explicit approval from a repo admin of the pqc-scan repository.
- G3. The report contains a schema-valid CycloneDX CBOM and a PQC findings report (human-readable and SARIF).
- G4. The report says honestly what was and was not covered, so a short findings list is never mistaken for a
  clean bill of health.
- G5. The pipeline is safe to operate against hostile input: untrusted issue text and untrusted repository
  content.
- G6. Every report is reproducible: it records the scanned commit and the exact version of every tool and ruleset.
- G7. The engine runs locally with one command, producing the same artifacts as the hosted pipeline.

### Non-goals (v1)

- Private repositories, or hosts other than github.com.
- Building, installing, or executing the target's code. All analysis is static, on source as checked out.
- Runtime, network, or infrastructure discovery (live TLS negotiation, HSM and KMS contents, load balancers).
- Cryptography inside third-party dependencies and binaries. Crypto libraries are listed; their internals are not
  analyzed.
- Automatic remediation or pull requests against the scanned repository.
- A letter grade or single readiness score. v1 reports counts and categories only.
- Secret scanning. Key material is never extracted or printed (see 9.4).

## 4. Users

| User | Wants | Gets |
|---|---|---|
| Requester (anyone) | To know the PQC exposure of a repo they use, maintain, or depend on | A report linked from their issue |
| Approver (repo admin) | To control what gets scanned and keep the pipeline from being abused | A triage summary and a one-comment approve or reject |
| Report reader (engineer, security, GRC) | An inventory and a prioritized worklist they can import into other tools | Markdown summary, CBOM JSON, SARIF |
| Local user | To scan their own code, including private code, without the hosted flow | A CLI and a container image |

## 5. Request flow

### 5.1 Steps

1. **Request.** The requester opens an issue with the *Scan request* form. Fields: repository URL (required),
   git ref (optional, defaults to the default branch), notes (optional), and a required acknowledgement that the
   repository is public and the report will be public. Blank issues are disabled.
2. **Triage (automatic, no approval needed, no target code fetched).** A workflow validates the URL, calls the
   GitHub API for the repository, and comments with: canonical `owner/repo`, the resolved commit SHA, size,
   detected languages with how much of the code each scanner covers, archived/fork status, and whether an existing
   report already covers this commit. Invalid requests (not found, private, over size limit) are labeled
   `scan-rejected` with the reason. Valid ones are labeled `awaiting-approval`.
3. **Approval.** A repo admin comments `/approve` (optionally `/approve max-mb=N` to raise the size limit for that scan) or `/reject <reason>`. The workflow checks the commenter's
   permission on the pqc-scan repository through the GitHub API and requires `admin`. Anything else gets a polite
   refusal comment and no scan.
4. **Scan.** The pipeline checks out the exact commit SHA from triage, runs the scanners, and builds the report.
5. **Report.** The workflow posts a summary comment on the issue with links to the full report and artifacts,
   labels the issue `scan-completed`, and closes it. On failure it comments with the reason and a link to the run,
   and labels the issue `scan-failed`. An admin can comment `/rescan` to retry.

### 5.2 Label state machine

`scan-request` → `awaiting-approval` → `scanning` → `scan-completed` | `scan-failed`

`scan-request` → `scan-rejected` (failed validation or `/reject`)

### 5.3 Approval integrity

- The scan targets the repository and SHA resolved at triage, not whatever the issue body says later.
- If the issue body was edited after the triage comment (GraphQL `lastEditedAt` later than the triage comment),
  `/approve` is refused and triage reruns. The approver always approves exactly what the triage comment shows.
- Authorization is a live permission check, not a list of usernames in the workflow file.

## 6. Report specification

### 6.1 Artifacts

Each scan produces one directory:

| File | Purpose |
|---|---|
| `report.md` | The human-readable report: summary, inventory, findings, coverage, method |
| `summary.json` | Machine-readable summary with a versioned schema, the source for site pages and badges later |
| `cbom.cdx.json` | CycloneDX CBOM, validated against the CycloneDX JSON schema |
| `pqc.sarif` | PQC findings in SARIF 2.1.0, importable into GitHub code scanning and other tools |
| `pqc-findings.json` | PQC findings as plain JSON: rule, file, line, severity. No code extracts |
| `scan-meta.json` | Target repo, commit SHA, timestamps, tool and ruleset versions, limits hit, per-tool exit status |

### 6.2 `report.md` structure

1. **Header.** Repository, commit (permalink), scan date, tool versions, link to the request issue.
2. **Summary.**
   - PQC findings by severity and by family (key exchange, RSA encryption, signature, TLS, SSH, JWT, KMS, etc.).
   - Inventory totals by asset type (algorithm, protocol, certificate, key material, crypto library).
   - Risk tally by class (see 7.3): quantum-vulnerable, classically weak or deprecated, pre-standard PQC, needs
     review, no known issue, already post-quantum.
   - The three to five items that matter most, in plain words, ordered by harvest-now-decrypt-later exposure.
3. **Coverage statement.** Language breakdown of the repository against what each scanner supports, for example
   "62% Go (covered), 30% Rust (not covered), 8% shell (not covered)". Files skipped, limits hit, scanners that
   failed. This section is mandatory and appears above the detail.
4. **Cryptographic inventory.** One row per asset: name, primitive, parameter set or key size, mode and padding
   where known, occurrence count, risk class, recommended replacement, detecting tool. Each row expands to its
   occurrences as permalinks to the scanned commit (`/blob/<sha>/path#L10`).
5. **PQC findings.** Grouped by severity then family. Each finding: rule, file and line permalink, what it means
   in plain words, the replacement (FIPS 203/204/205), and the standards mapping from pqc-rules `mapping.csv`
   (NIST IR 8547 table, CNSA 2.0, PCI DSS 12.3.3, etc.).
6. **Where to start.** The triage order from pqc-rules: high severity first, then TLS and SSH configuration, then
   signatures and JWT, then the rest as inventory.
7. **Method and limits.** What static source analysis cannot see, taken from the pqc-rules "Not covered" list,
   plus the per-tool limits. A statement that findings are migration items, not exploitable vulnerabilities.

### 6.3 Issue comment

A short version of sections 1 to 3 and the top of section 5, under GitHub's 65,536-character comment limit, with
links to the full report. Source code from the target is never embedded in the comment; findings link to
permalinks instead (see 9.3).

### 6.4 Where reports live

- Full report directory committed to a dedicated `reports` branch at `reports/<owner>/<repo>/<sha>/`, giving
  durable public links without a pull request per scan or noise on `main`.
- The same files uploaded as a workflow artifact.
- The `reports` branch carries its own index: a `README.md` table and an `index.json`, rebuilt on every publish,
  listing the latest scan of each repository. The main README and the new-issue page link to it, and triage
  points to a repository's latest report when one exists.
- A browsable index site (GitHub Pages, in the manner of skillscan.io) is a later milestone that reads
  `summary.json` files from the `reports` branch.

## 7. CBOM approach

### 7.1 Format

CycloneDX CBOM, JSON, using `cryptographic-asset` components with `cryptoProperties`, `evidence.occurrences` for
file and line locations, and `nistQuantumSecurityLevel` on algorithms. v1 targets **CycloneDX 1.6**, the version
the CBOMkit tools read and write. The current spec is 1.7.2; moving to 1.7 is revisited once the merge step is
stable. Every CBOM is schema-validated before publication; an invalid CBOM fails the scan.

### 7.2 Generators

Bearer does not emit a CBOM, and pqc-rules deliberately leaves out symmetric ciphers and hashes, so Bearer alone
cannot produce the inventory. Tools assessed on 2026-12-05:

| Tool | License | What it finds | Assessment |
|---|---|---|---|
| CBOMkit sonar-cryptography, via `cbomkit-action` image (PQCA, ex-IBM) | Apache-2.0 | Source-level crypto in Java (JCA, BouncyCastle), Python (pyca/cryptography), Go (std `crypto`, part of `x/crypto`). Resolves algorithm, mode, padding, key size. Emits CycloneDX CBOM natively. C# in development. | **Primary source generator.** The reference CBOM implementation. Java precision drops without a build; we run source-only (`CBOMKIT_JAVA_REQUIRE_BUILD=false`) because we never build untrusted code. |
| CBOMkit-theia `dir` mode | Apache-2.0 | X.509 certificates, key files, `java.security`, OpenSSL configuration in a directory. Reads and enriches CycloneDX 1.6. | **Use.** Covers the non-code assets no source scanner sees. Secrets plugin disabled. |
| Bearer CLI + pqc-rules (and Bearer's default weak-crypto rules) | ELv2 | Quantum-vulnerable public-key usage in 7 languages; classically weak algorithms via default rules | **Use as a CBOM input** for the languages CBOMkit lacks (JavaScript/TypeScript, PHP, Ruby) and to attach PQC findings to inventory entries. Lower fidelity: asset identity is derived from rule family and matched code. |
| cdxgen `cbom` | Apache-2.0 | JS/TS source algorithms by AST, certificates and keys, crypto libraries from manifests; built-in CBOM audit rules. Defaults to CycloneDX 1.7. | **Rejected for v1 in the M0 bake-off.** It ran offline, but the image is 16.5 GB, one 2 MB repository took 7 minutes, and one result failed its own schema validation. It did find hashes and ciphers in JS/TS that the Bearer rules do not; revisit if a slim build appears. |
| SCANOSS crypto-finder | GPL-2.0 | 10 languages with reachability | **Rejected.** Detection rules are fetched from the SCANOSS API and need an API key; the ruleset is not open. |
| OmniTrust cbom-lens | Apache-2.0 | Filesystems, containers, network ports | Not needed; overlaps theia, aimed at hosts. |

**v1 stack (confirmed in M0):** sonar-cryptography (Java, Python, Go source) + theia (certificates, keys,
config) + Bearer-derived entries, merged into one CBOM. Bearer-derived entries come from pqc-rules matches and
from the cryptography subset of Bearer's default rules (MD5, SHA-1, DES, RC4 and similar), which run offline from
a pinned copy.

**Added 2026-12-31: name search.** None of the generators above reports a post-quantum algorithm that is
already in use, so the first scan of a post-quantum library (cloudflare/circl) showed no ML-KEM, ML-DSA or
SLH-DSA. pqc-scan now runs its own search (`pqcscan/pqnames.py`) for the names of post-quantum algorithms and
hybrid KEMs in source and configuration files of any language. It runs in the scan container with the other
scanners and writes only names from a fixed list, paths and line numbers. The same search tells the report stage
which directories contain a hybrid KEM. Classical key exchange in a directory named for a hybrid scheme that
also names a hybrid KEM is reported at low severity (`mark_hybrid` in `pqcscan/findings.py`).

**Added 2027-01-01: classical names where nothing else reads.** Bearer's rules and CBOMkit cover seven languages
between them, so a repository written in Rust or C (rustls, wolfSSL) had an inventory of its certificates and
little else. In every language with no source scanner, the name search now also looks for the names of
classical public-key algorithms, weak algorithms and the common symmetric ones. These are inventory entries
marked "pqc-scan name search"; they never become PQC findings, because a name does not show use. The coverage
table calls such a language "names only". A name found this way joins the asset another scanner reported under
the same name, so the inventory has one RSA row, not two.

Known gap: in JavaScript, TypeScript, PHP and Ruby, a hash or symmetric cipher that is neither quantum-vulnerable
nor on Bearer's weak list (SHA-256, AES-GCM) is not inventoried. The coverage statement marks these languages
"rule-derived only".

### 7.3 Merge and risk classification

The orchestrator merges generator outputs into one CBOM:

- Deduplicate assets by type, normalized algorithm name, parameter set and OID; union their occurrences.
- Record the detecting tools on every asset as CycloneDX properties (`pqcscan:detector`).
- A Bearer-derived entry is dropped when CBOMkit already describes the same file and line, since CBOMkit knows
  the parameters and a rule match does not.
- Tool components are rebuilt from an allow-list of fields and schema-checked one by one. API keys, tokens and
  passwords reported by theia are dropped, and key values are stripped.

Each asset gets one or more risk classes from a versioned, data-driven policy file
(`pqcscan/data/crypto-risk.yml`), recorded as properties and used for the report tallies. An asset can be in two
classes at once (RSA-1024 is both weak and quantum-vulnerable):

| Class | Examples | Basis |
|---|---|---|
| Quantum-vulnerable | RSA, DH, ECDH, ECDSA, EdDSA, DSA, ElGamal | NIST Cryptographic Algorithm Transitions (30 December 2026), which replaced the IR 8547 dates. Each asset also gets a transition tier: disallowed now, after 2027 (curves under 384 bits), after 2032 (RSA 2048+, P-384+), or not determined (policy v2, 2026-12-31) |
| Classically weak or deprecated | MD5, SHA-1, DES, 3DES, RC4, RSA below 2048 bits, ECB mode, SSLv3, TLS 1.0/1.1 | NIST SP 800-131A and current practice |
| Pre-standard PQC | Kyber, Dilithium, SPHINCS+ round submissions; Falcon, HQC | Superseded by FIPS 203/204/205 final parameter sets, or selected by NIST with no final standard yet (policy v3, 2026-12-31) |
| Post-quantum, not a NIST standard | FrodoKEM, Classic McEliece, NTRU, sntrup761, BIKE | Not in NIST's table of approved algorithms; FrodoKEM and Classic McEliece are recommended by BSI TR-02102-1 (policy v3, 2026-12-31) |
| Needs review | AES-128, unknown key size, algorithm chosen at runtime | Context-dependent; stated as such, not as a defect |
| No known issue | AES-256, SHA-256/384/512, SHA-3, HMAC, ChaCha20-Poly1305 | NIST considers these adequate against quantum attack |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, hybrid groups such as X25519MLKEM768 | FIPS 203/204/205 |

Certificates add expiry and signature-algorithm checks. Committed private key files are reported by path and key
type only.

## 8. Architecture

### 8.1 Components

```
.github/
  ISSUE_TEMPLATE/       scan-request.yml, report-removal.yml, config.yml
  workflows/
    triage.yml          # issues: opened/edited/reopened. Validate, resolve SHA, comment. No target code.
    scan.yml            # issue_comment: /approve, /reject, /rescan
    ci.yml              # unit tests, ruff, zizmor; image build and a real scan of the sample app
pqcscan/                # Python package, the engine and CLI
  cli.py                # pqc-scan run | scan | report | clone | triage | authorize | notify
  target.py             # URL and form parsing, hardened clone
  pipeline.py           # triage, authorization, result posting
  scanners.py, scan.py  # scan stage: one adapter per tool, raw output
  pqnames.py, tokens.py # name search for algorithm names (scan stage), and its output check (report stage)
  findings.py           # validation of Bearer output against shipped rule metadata
  cbom/                 # derive.py, merge.py, classify.py, validate.py
  report.py, summary.py, render.py, sarif.py, sanitize.py   # report stage
  data/                 # tools.lock.json, crypto-risk.yml, families.yml, rule mapping, CycloneDX schema
scripts/                # build-image.sh, fetch_tools.py, publish-report.sh
tests/                  # unit tests, hostile-input tests, sample app fixture, integration test
docs/                   # SECURITY-MODEL.md, MAINTAINERS.md
Dockerfile              # engine + pinned tools in one image, used by the pipeline and by local users
```

Python matches the reference pipeline and keeps the engine easy to test. Scanners are invoked as pinned binaries
or containers through adapters, so adding or replacing a tool does not touch the workflow.

### 8.2 `scan.yml` jobs

| Job | Permissions | Secrets | Does |
|---|---|---|---|
| `authorize` | `issues: write` | none | Verifies the command, the commenter's admin permission, the triage record and edit check. Outputs repo and SHA. |
| `scan` | `contents: read` (this public repository) | none | Clones the target at the SHA, runs all scanners in one network-less container, uploads raw outputs as an artifact. This is the only job that touches target content. |
| `report` | `issues: write`, `contents: write` | none | Downloads the artifact, treats it as untrusted data, builds and sanitizes the report, pushes to the `reports` branch, comments, labels. |

No personal access token is needed: the built-in `GITHUB_TOKEN` can comment and push to the `reports` branch.

### 8.3 Local use

```bash
scripts/build-image.sh
docker run --rm --network none -v "$PWD:/src:ro" -v "$PWD/pqc-report:/out" pqc-scan:local run /src --out /out
```

Same engine, same artifacts, no GitHub involvement. This is also how private code gets scanned.

## 9. Security requirements

The pipeline accepts input from anonymous users and processes repositories chosen by them. These are requirements,
not suggestions.

### 9.1 Untrusted issue input

- No `${{ github.event.* }}` expression is ever interpolated into a `run:` script. Event data reaches scripts
  through environment variables or `actions/github-script` only.
- The repository URL must match `^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$` exactly, taken from the
  form field, then confirmed and canonicalized through the GitHub API. The ref is resolved to a full commit SHA
  through the API; only the SHA is passed onward.
- Workflows trigger on `issues` and `issue_comment` only. No `pull_request_target`, no checkout of pull request
  code with privileges.

### 9.2 Untrusted repository content

- Target code is never built, installed, imported, or executed. No package manager runs against it.
- Clone is shallow, single-commit, without submodules or LFS, with hooks disabled and `protocol.file.allow=never`.
- Scanners run in containers with `--network none`, the target mounted read-only, a non-root user, and CPU,
  memory, and time limits. Anything a scanner needs from the network (for example Bearer's default rules) is
  fetched and pinned at image build time.
- The job that handles target content has no token permissions and no secrets.

### 9.3 Untrusted output

- Scanner output is data. The `report` job parses it with size caps and never evaluates it.
- Text that originates in the target (paths, identifiers, matched code) is escaped before entering Markdown:
  `@mentions`, HTML, links, and code-fence breakouts are neutralized. The issue comment carries no target source
  code at all, only permalinks.

### 9.4 Sensitive findings

- Key material and secret values are never printed. A committed private key is reported as path and key type.
- Reports state that findings are migration items. A removal-request issue form lets a repository owner ask for
  a report to be taken down; `SECURITY.md` describes the process.

### 9.5 Supply chain and abuse

- Every GitHub Action is pinned by commit SHA. Bearer is installed from a pinned release with checksum
  verification, not `curl | sh` from a branch. pqc-rules has no releases, so it is pinned by commit SHA.
  Container images are pinned by digest (the upstream `cbomkit-action` uses a floating `edge` tag). Dependabot
  keeps pins current.
- CI runs `actionlint`, `zizmor` and `ruff`, and a test that fails if a workflow interpolates an expression into a script or uses an unpinned action.
- One scan per issue at a time; scans of different issues may run in parallel. Limits in section 11. Admin
  approval is the main abuse control; a per-requester cap on open requests backs it up.
- zizmor reports the `issue_comment` trigger as dangerous in general. It is the approval mechanism (D3), so that
  one finding is suppressed in `scan.yml` with the reasons recorded in `docs/SECURITY-MODEL.md`.

## 10. Licensing and policy

- **This project:** Elastic License 2.0, with a `NOTICE` listing third-party tools and their licenses. ELv2 is
  source-available, not OSI open source; the README says so plainly.
- **Bearer CLI and pqc-rules are also ELv2**, whose first limitation reads: "You may not provide the software to
  third parties as a hosted or managed service, where the service provides users with access to any substantial
  set of the features or functionality of the software." A public pipeline that runs Bearer on request for third
  parties is close to that line. Decision D1 records how this is addressed: the project is run by a Cycode
  employee (Cycode owns Bearer), and no scan runs without a maintainer's approval, so the pipeline is not an
  open self-service offering of Bearer. This is a record of the owner's position, not legal advice.
- CBOMkit tools are Apache-2.0 and are invoked as separate programs.
- Scanned repositories are public; reports include file paths and line references, not copies of the code.

## 11. Limits (initial values, configurable)

| Limit | Value |
|---|---|
| Checkout size (the files of the one scanned commit) | 500 MB, enforced after cloning. Triage shows GitHub's history-inclusive size and warns above 500 MB; it does not refuse (changed 2026-12-09 after a 939 MB repository was refused on history size alone). An admin can raise the limit for one scan with `/approve max-mb=N` or `/rescan max-mb=N`, up to 2000 MB |
| Scan job timeout | 45 minutes for the job, 35 for the scanners, per-tool timeouts inside that |
| Concurrent scans | 1 per issue; different issues in parallel |
| Open requests per requester | 3 |
| Occurrences listed per asset in `report.md` | 50, full list in the CBOM |
| Workflow artifact retention | 90 days (the `reports` branch is the durable copy) |

Partial results are reported, not discarded: if one scanner fails or times out, the report is published with that
scanner marked failed in the coverage statement.

## 12. Success criteria

- A request for a supported-language repository under 200 MB goes from `/approve` to a posted report in under
  15 minutes, 9 times out of 10.
- 100% of published CBOMs validate against the CycloneDX schema.
- Every pqc-rules test fixture under `tests/` produces the expected finding through the pipeline, and golden
  report tests pass for a fixture repository per language.
- `zizmor` reports no findings on the workflows beyond the documented suppression; an injection test suite (hostile issue
  titles, bodies, file names, and file contents) produces no code execution and no malformed comment.
- Every report carries a coverage statement and complete tool version metadata.

## 13. Milestones

| | Milestone | Status |
|---|---|---|
| M0 | Bake-off spike | **Done 2026-12-06.** Seven public repositories across all six language families. Every chosen tool runs source-only and offline in 1 to 75 seconds. Stack confirmed, cdxgen rejected, D5 confirmed (section 7.2). |
| M1 | Engine core | **Done.** Hardened clone, Bearer adapters, findings validation, report, summary, SARIF, CLI. |
| M2 | CBOM | **Done.** CBOMkit and theia adapters, Bearer-derived assets, merge, risk policy, schema validation. |
| M3 | GitHub pipeline | **Built, not yet run on GitHub.** Issue forms, `triage.yml`, `scan.yml`, `reports` branch publishing, sanitization, limits. Verified locally: 249 unit tests including hostile-input cases, 6 integration tests in the locked-down container, a dry run of clone, scan and report against a real repository, and a linux/amd64 image build. The workflows themselves first run when the repository is pushed. |
| M4 | Launch | **Done 2026-12-07.** Pushed to AppSecHQ/pqc-scan; labels and settings created; CI green; first live request (issue #1, this repository scanned) ran triage, `/approve`, scan and report publication. Not yet set: branch protection on `main` (docs/MAINTAINERS.md). |
| M5 | Later | **Done 2026-12-31:** an index of completed scans on the `reports` branch, with links to it from the main README and the new-issue page (section 6.4). Still to come: the reports index site on Pages, rescans and diffs between commits, badges, CycloneDX 1.7, a published container image, JS/TS symmetric and hash inventory. |

## 14. Decisions

| | Decision | Outcome |
|---|---|---|
| D1 | Bearer's ELv2 hosted-service clause (section 10) | **Addressed by the owner, 2026-12-07.** The project owner is a Cycode employee, and every scan is gated on admin approval. Worth keeping a written note from Cycode on file if the service becomes widely used. |
| D2 | CBOM stack | **Decided 2026-12-06:** sonar-cryptography + theia + Bearer-derived entries. cdxgen rejected in M0 (section 7.2). |
| D3 | Approval mechanism | **Decided 2026-12-06:** `/approve` comment with a live admin-permission check (5.1). |
| D4 | Where reports live | **Decided 2026-12-06:** `reports` branch plus issue comment for v1; Pages site in M5. |
| D5 | Bearer's default weak-crypto rules | **Confirmed in M0:** included as a CBOM input, run offline from a pinned, cryptography-only subset. |
| D6 | CycloneDX version | **Decided 2026-12-06:** 1.6 for v1. |
| D7 | Repository home and name | **Decided 2026-12-06:** `AppSecHQ/pqc-scan`. |

## 15. Risks

| Risk | Mitigation |
|---|---|
| ELv2 hosted-service limitation blocks the public service | D1; the local CLI and container remain usable regardless |
| A thin report on an unsupported language reads as "no crypto found" | Mandatory coverage statement above the detail (6.2); triage comment warns before approval |
| Java CBOM precision without a build | State it in the coverage section; never build untrusted code to improve it |
| Bearer-derived CBOM entries are lower fidelity than CBOMkit's | Mark the detector on every asset; prefer CBOMkit data when both see the same asset |
| Upstream tool changes break the pipeline | Everything pinned in `pqcscan/data/tools.lock.json`; the integration test gates pin updates |
| Repository owners object to a public report | Removal-request flow; reports contain no code and no secret values; neutral wording |
| pqc-rules matches names in code only, so configuration-driven algorithm choices are missed | Documented in method and limits; theia covers some configuration files |
