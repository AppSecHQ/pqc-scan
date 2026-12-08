# Security

## Reporting a vulnerability in pqc-scan

If you find a way to make the pipeline run code, leak a token, publish something it should not, or scan
something that was not approved, please report it privately through
[GitHub security advisories](https://github.com/AppSecHQ/pqc-scan/security/advisories/new). Do not open a public
issue.

The design and its assumptions are written down in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Reports that
show one of those assumptions to be wrong are especially welcome.

## Reports about scanned repositories

pqc-scan publishes reports about public repositories that someone asked to have scanned.

- A report lists cryptographic algorithms, protocols, certificates and key files, with file and line references
  to the public commit that was scanned. It contains no source code.
- Key material and secret values are never extracted or printed. A private key file committed to a repository is
  reported by its path and key type only.
- Findings are migration items: code that depends on cryptography with an end date. They are not reports of
  vulnerabilities that can be exploited today.

### Asking for a report to be removed

If you own or maintain a scanned repository and want its report taken down, open a
[report removal request](https://github.com/AppSecHQ/pqc-scan/issues/new?template=report-removal.yml). A
maintainer will delete the report directory from the `reports` branch and close the scan request issue. You do
not need to give a reason.

If a report shows something you consider sensitive and you would rather not discuss it in public, use the
private advisory link above instead.
