#!/usr/bin/env bash
# Commit a report directory to the `reports` branch at reports/<owner>/<repo>/<sha>/.
#
#   GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/name scripts/publish-report.sh <report_dir> <owner/repo> <sha>
#
# The branch holds only reports. It is created on first use. Concurrent scans are handled by retrying.
set -euo pipefail

report_dir=$(cd "$1" && pwd)
slug=$2
sha=$3

[[ "$slug" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$ ]] || { echo "invalid repository name" >&2; exit 2; }
[[ "${slug#*/}" != "." && "${slug#*/}" != ".." ]] || { echo "invalid repository name" >&2; exit 2; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid commit SHA" >&2; exit 2; }
: "${GITHUB_TOKEN:?}" "${GITHUB_REPOSITORY:?}"

files=(report.md summary.json cbom.cdx.json pqc.sarif pqc-findings.json scan-meta.json)
for file in "${files[@]}"; do
  [[ -f "$report_dir/$file" ]] || { echo "missing $file" >&2; exit 2; }
done

server=${GITHUB_SERVER_URL:-https://github.com}
auth=$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 | tr -d '\n')
git_auth=(git -c "http.${server}/.extraheader=AUTHORIZATION: basic ${auth}")
identity=(-c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com")

for attempt in 1 2 3 4 5; do
  work=$(mktemp -d)
  cd "$work"
  git init --quiet
  git remote add origin "${server}/${GITHUB_REPOSITORY}.git"
  if "${git_auth[@]}" fetch --quiet --depth 1 origin reports 2>/dev/null; then
    git checkout --quiet -b reports FETCH_HEAD
  else
    git checkout --quiet --orphan reports
    printf '# pqc-scan reports\n\nPublished reports, one directory per scanned commit: `reports/<owner>/<repo>/<sha>/`.\nThis branch is written by the Scan workflow. See the main branch for the tool.\n' > README.md
  fi

  dest="reports/$slug/$sha"
  rm -rf "$dest"
  mkdir -p "$dest"
  for file in "${files[@]}"; do
    cp "$report_dir/$file" "$dest/$file"
  done
  printf '{"sha": "%s", "path": "%s"}\n' "$sha" "$dest" > "reports/$slug/latest.json"

  git add --all
  if git diff --cached --quiet; then
    echo "report already published, nothing to commit"
    exit 0
  fi
  git "${identity[@]}" commit --quiet -m "Report for $slug at ${sha:0:12}"
  if "${git_auth[@]}" push --quiet origin reports; then
    echo "published $dest"
    exit 0
  fi
  echo "push rejected (attempt $attempt), retrying" >&2
  cd /
  rm -rf "$work"
  sleep $((attempt * 4))
done

echo "could not publish the report" >&2
exit 1
