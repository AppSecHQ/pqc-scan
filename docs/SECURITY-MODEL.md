# Security model

pqc-scan accepts requests from anyone with a GitHub account and processes repositories they choose. This page
says what is trusted, what is not, and what stops each kind of misuse. If you change the pipeline, keep these
properties; if you find one that does not hold, see [SECURITY.md](../SECURITY.md).

## Trust boundaries

| Input | Trusted? | Where it is handled |
|---|---|---|
| Issue title and body, comment text, GitHub usernames | No | `pqcscan/pipeline.py`, `pqcscan/target.py` |
| Content of the scanned repository: file names, file contents | No | The `scan` job only, inside the container |
| Output of the scanners (they parsed hostile input) | No | `pqcscan/report.py` and below |
| This repository's default branch: workflows, engine, policy, pins | Yes | |
| The pinned tools and images named in `tools.lock.json` | Yes, as pinned | `scripts/fetch_tools.py`, `Dockerfile` |

## The three jobs

`scan.yml` splits the work so that no job has both hostile input and useful privileges.

| Job | Token permissions | Handles | Cannot |
|---|---|---|---|
| `authorize` | `issues: write` | The comment event and API metadata | Touch target code |
| `scan` | `contents: read` on this public repository | The target's code and the scanners | Write anywhere on GitHub; reach the network from the scanners |
| `report` | `contents: write`, `issues: write` | The scan job's artifact, as data | Execute anything from the artifact |

No job uses a personal access token or any repository secret.

## Threats and controls

### Injection through issue or comment text

- Workflows never interpolate `github.event` fields into `run:` scripts. Python reads the event file itself.
  `tests/test_project.py` fails the build if a workflow puts an expression inside a script or references event
  text or usernames in one.
- The repository URL must match `https://github.com/<owner>/<repo>` exactly, is taken only from the form field,
  and is then confirmed and canonicalized through the GitHub API. A git ref is limited to
  `[A-Za-z0-9._/-]`, may not start with `-`, and is resolved to a commit SHA by the API.
- Only five values pass between jobs: `slug`, `sha`, `ref`, `issue`, `max_mb`. Each is validated when produced
  and again when consumed, and outputs containing a newline are refused.
- The one argument a command accepts, `max-mb=N` on `/approve` and `/rescan`, must be 1 to 6 ASCII digits and
  at most 2000. It is parsed to an integer, never echoed, and only an admin's comment gets that far.
- The triage comment never echoes the requester's text.

### Approving something other than what was reviewed

- Triage records `owner/repo` and the resolved commit SHA in its comment. The scan uses that record, not the
  issue body.
- Only a record in a comment authored by the workflow's own bot account counts. A user pasting a look-alike
  marker is ignored.
- `/approve` is refused if the issue body was edited after the triage comment. Editing triggers a new triage.
- The clone step verifies that the commit it fetched is the approved SHA.

### Who may approve

The commenter's permission on this repository is read from the API at the moment of the command and must be
`admin`. There is no list of usernames to keep in sync, and removing someone's admin access takes effect
immediately.

### Hostile repository content

- Nothing from the target is built, installed, imported or executed. No package manager runs.
- The clone is one commit, with hooks, submodule recursion, LFS smudging, credential helpers and the `file` and
  `ext` transports disabled, `transfer.fsckObjects` on, and symlinks written as plain files. `.git` is removed
  before scanning.
- The scanners run in a container with `--network none`, a read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, an unprivileged user, and memory, CPU, process and time limits. The target is mounted
  read-only.
- pqc-scan's own name search (`pqcscan/pqnames.py`) reads the target's files in the same container. It runs
  fixed patterns over capped lines and files, follows no symlinks, and writes only names from a fixed list,
  relative paths and line numbers. The report stage checks that output like any other scanner's and accepts
  no name outside the list, and no classical name on a file in a language another scanner reads.
- The image contains no `git`. Bearer asks git whether the directory is a repository; a stub answers no. A
  directory can be laid out so that real git executes commands from its configuration, so real git never runs
  inside a target.
- If a scanner is exploited by a crafted file, it finds itself with no network, no credentials, and one
  writable directory whose contents are treated as untrusted by the next job.

### Hostile scanner output

- The report job parses the artifact with size caps and treats every value as data. Tool components are rebuilt
  from an allow-list of fields and checked against the CycloneDX schema one by one; anything else is dropped.
- Titles, severities and remediation text come from rule metadata shipped in this repository, keyed by rule id.
  Only the rule id, location and fingerprint are taken from Bearer's output.
- Text that originates in the target (paths, asset names, certificate subjects) reaches Markdown only through
  `pqcscan/sanitize.py`: as a code span, or escaped with `@` and URLs defanged, or HTML-escaped inside raw HTML
  blocks. Links are built only from validated `owner/repo`, SHA and a percent-encoded path.
- The matched source line is used to recognise algorithm names and is never written to any output.
- The scanned target in the report is the approved `slug` and `sha`, never what the artifact claims.
- The list of completed scans (`README.md` and `index.json` on the `reports` branch) is rebuilt on every publish
  from the files already on that branch. They are read as data under the same rules: size caps, a repository
  name taken only from a validated directory name, a commit only from a validated `latest.json` that points
  into its own directory, and from `summary.json` only a date and integer counts. No text from a report is
  copied into the list, and nothing on that branch is imported or executed. The pipeline never writes to `main`.

### Secrets

- pqc-scan is not a secret scanner. theia's secrets plugin is used only to find key files; API keys, tokens and
  passwords it reports are dropped, and key values are stripped from what is kept.

### Supply chain

- GitHub Actions are pinned to commit SHAs. Bearer is downloaded by version with a SHA-256 check, pqc-rules is
  fetched by commit SHA, Bearer's rules by checksum, and container images by digest. Python dependencies are
  installed with `--require-hashes`.
- All pins live in `pqcscan/data/tools.lock.json` and `requirements*.txt`. `tests/test_project.py` checks that
  nothing is pinned by a mutable tag.
- CI audits the workflows with zizmor. The one suppressed finding is the `issue_comment` trigger itself, which
  is the approval mechanism; the reasons it is safe here are the controls above.

### Abuse

- Nothing is scanned without an admin's approval. Triage costs a few API calls and no clone.
- A requester may have three open requests at a time. A checkout over 500 MB is refused after cloning; triage
  shows GitHub's size figure, which includes history, and warns the approver when it is over 500 MB. An admin
  can raise the limit for one scan to at most 2000 MB with `/approve max-mb=N`. The clone fetch is limited to
  10 minutes and a scan to 45.
- Scans of different issues may run in parallel; two scans of the same issue cannot.

## Known limits

- The `scan` job's container shares the runner's kernel. A container escape would reach a runner VM that holds a
  read-only token for a public repository and is discarded after the job.
- Anyone can cause the bot to post a triage comment on their own issue, and a non-admin who comments `/approve`
  gets a refusal comment. Both are rate-limited only by GitHub.
- A requester can name any public repository, including one whose owner would rather not be scanned. The
  removal process in [SECURITY.md](../SECURITY.md) is the remedy.
