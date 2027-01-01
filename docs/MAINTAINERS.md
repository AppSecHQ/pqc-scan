# Maintainer guide

## One-time repository setup

1. **Labels.** Create these labels (the workflows add and remove them, and `scan-request` must exist for the
   issue form to apply it):

   ```bash
   for label in scan-request awaiting-approval scanning scan-completed scan-failed scan-rejected report-removal; do
     gh label create "$label" --repo AppSecHQ/pqc-scan --force
   done
   ```

2. **Actions permissions.** Settings → Actions → General → Workflow permissions: leave the default at
   *Read repository contents*. Each workflow asks for what it needs.
3. **Private vulnerability reporting.** Settings → Code security → enable *Private vulnerability reporting*, so
   the link in `SECURITY.md` works.
4. **Branch protection for `main`.** Require pull requests and the *CI* checks. The pipeline always runs the
   workflows and engine from the default branch, so whoever can push to `main` controls the pipeline.
5. **Leave the `reports` branch unprotected**, or allow `github-actions[bot]` to push to it. The Scan workflow
   creates it on the first report.

No secrets or personal access tokens are needed.

## Handling a request

1. The bot's triage comment shows the repository, the exact commit, the size, and the language coverage. Read it.
2. Comment `/approve` to scan, or `/reject <reason>` to decline. The command must be the first line of the
   comment. Only repository admins can use them.
3. If the requester edits the issue after triage, wait for the new triage comment before approving. The pipeline
   refuses an approval that predates an edit.
4. If a scan fails, the bot says so and links the run. Comment `/rescan` to try again.
   If triage refused a request and the reason no longer applies, run triage again by editing the issue (any
   change) or closing and reopening it. `/approve` works only after a triage comment that accepts the request.
5. The files of the scanned commit may come to 500 MB at most. To allow more for one scan, add `max-mb=N` to the
   command: `/approve max-mb=1500` or `/rescan max-mb=1500`. N is in megabytes and may be at most 2000. The
   triage comment shows GitHub's size for the repository, which includes history and is usually much larger
   than the one commit that is fetched.

Reasons to decline: the repository is not source code, the request is spam, the coverage table says the report
would be empty, or the owner has asked not to be scanned.

## Removing a report

Run this from a checkout of `main`. The `reports` branch is checked out beside it, because the list of completed
scans on that branch (`README.md` and `index.json`) has to be rebuilt by the code on `main` once the directory is
gone; otherwise the removed report stays listed until the next scan is published.

```bash
git fetch origin reports
git worktree add --detach ../pqc-scan-reports origin/reports
git -C ../pqc-scan-reports rm -r reports/<owner>/<repo>
python3 -m pqcscan.cli index ../pqc-scan-reports --repo AppSecHQ/pqc-scan
git -C ../pqc-scan-reports add README.md index.json
git -C ../pqc-scan-reports commit -m "Remove report for <owner>/<repo> at the owner's request"
git -C ../pqc-scan-reports push origin HEAD:reports
git worktree remove ../pqc-scan-reports
```

The `index` command needs nothing installed beyond Python. It prints how many repositories it listed, and names
on stderr any report directory it left out because its files were missing or malformed.

Then close the removal request and the original scan request. To remove it from history as well, rewrite the
`reports` branch; it holds only generated files.

## Updating a pinned tool

Everything external is pinned in `pqcscan/data/tools.lock.json`.

| To update | Change | Then |
|---|---|---|
| Bearer CLI | `bearer.version` and both `sha256` values, from the release's `checksums.txt` | |
| pqc-rules | `pqc_rules.commit`; copy the new `mapping.csv` to `pqcscan/data/pqc-rules-mapping.csv`; set `mapping_sha256` | If a finding family was added, describe it in `pqcscan/data/families.yml` |
| Bearer's default rules | `bearer_rules.version` and the six `sha256` values | |
| CBOMkit, theia, base image | The image reference with its new `@sha256:` digest, and `version` | |
| GitHub Actions | The commit SHA and the version comment in each workflow | |
| Python dependencies | Regenerate `requirements.txt` and `requirements-dev.txt` with `pip-compile --generate-hashes` | |

After any change: `scripts/build-image.sh`, then `python -m pytest` and `python -m pytest -m integration`. If the
tools now report something different for `tests/fixtures/sample-app`, the integration test says so; check the
difference is intended, then update the expectations and re-record `tests/fixtures/sample-raw` from a
`--keep-raw` run.

## Algorithm names and hybrids

`pqcscan/pqnames.py` holds the names the name search looks for: post-quantum algorithms and hybrid KEMs, in
every language, and classical algorithms, in the languages no other scanner reads.

- To add a name, add a pattern to `_TOKENS` and the name to `NAMES` (and to `HYBRID_KEMS` if it combines a
  classical exchange with a post-quantum KEM), then add a line to `test_names_in_a_line` in
  `tests/test_pqnames.py`. Give short or common words a distinguishing part (`falcon512`, not `falcon`):
  the search reads every language, so `bike` and `falcon` on their own match ordinary code.
- Every name needs a class in `crypto-risk.yml`. `test_every_reportable_name_has_a_post_quantum_class_and_no_other`
  fails if one is missing or comes out as quantum-vulnerable.
- Classical names are in `_CLASSICAL_TOKENS` and `CLASSICAL_NAMES`, tested by `test_classical_names_in_a_line`.
  Use the name `pqcscan/cbom/derive.py` uses for the same algorithm, so both ways of finding it give one asset.
  A word that is also an ordinary identifier (`dh`, `dsa`, `des`, `ecc`) must not match on its own: require a
  neighbouring word, as `_DH`, `_DSA` and `_DES` do, or leave it out. Add the ordinary use you are guarding
  against to the test as a line that finds nothing.
- The languages classical names are looked for in are the ones with no entry in `PQC_RULES_LANGUAGES` or
  `CBOMKIT_LANGUAGES` (`pqcscan/config.py`). When a scanner gains a language, add it there and the name search
  stops reporting classical names for it.
- A new name must also pass the search's first filter, `_HINT` or `_CLASSICAL_HINT`: a line matching neither is
  not looked at further. The tests call the search through the filter, so a missing hint fails them.
- A key-exchange finding is lowered to low severity when it is part of a hybrid; the rule is `mark_hybrid` in
  `pqcscan/findings.py`. It needs a directory or file named `hybrid`, `xwing` or `composite` and a hybrid KEM
  named in that directory, or a hybrid KEM named on the matched line. The directory name alone is not enough,
  because "hybrid" also means hybrid encryption (HPKE, ECIES).
- Falcon (FN-DSA) and HQC are classed as awaiting a NIST standard. When NIST adds them to its table,
  `test_nist_has_not_approved_the_algorithms_the_policy_calls_pending` fails after you refresh the CSV; move
  them to the post-quantum rule then.

## Changing the risk policy

`pqcscan/data/crypto-risk.yml` decides the risk class of every asset. Rules are tried in order. Add a case to
`test_classify_name` in `tests/test_cbom.py` for anything you change, and raise `version` so reports record
which policy classified them.

The same file gives each quantum-vulnerable asset a transition tier: the date after which NIST stops allowing
it. Those rules are under `transitions`; the first one that matches the asset's name and curve decides. Add a
case to `test_transition_tier` for any change.

### When NIST changes its dates

The dates come from [NIST's Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions).
NIST publishes the table as a file, and a copy is kept in `pqcscan/data/nist-crypto-status.csv` so the tests can
check the policy against it.

1. Download `crypto-status.csv` from the "Download the data" section of that page and replace the copy.
2. In `pqcscan/data/tools.lock.json`, update `nist_transitions`: `sha256`, `dataset_version`, `updated` and
   `retrieved`.
3. Run `python -m pytest tests/test_cbom.py`. `test_transition_tiers_agree_with_nists_published_table` fails
   for every algorithm whose date moved, or whose row NIST renamed.
4. Change the tiers and rules under `transitions` in `crypto-risk.yml` to match, update the wording in the
   README, and raise `version`.

Reports already published keep the dates of the policy that classified them; `risk_policy_version` in their
`summary.json` says which. Rescan a repository to bring its report up to date.
