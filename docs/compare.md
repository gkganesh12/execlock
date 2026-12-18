# execlock, gitleaks and osv-scanner

execlock's job is the files AI coding agents and IDEs run on their own. Its
`secrets` and `deps` commands cover the two neighbouring questions people ask
about those agents (did someone commit a key for them, and is what they install
known to be bad), so one tool can gate a repository. gitleaks and osv-scanner
are the established tools for each; both were run on the same inputs as
execlock.

| | execlock | gitleaks 8.30.1 | osv-scanner 2.8.0 |
|---|---|---|---|
| Auto-run agent and IDE files (hooks, MCP servers, tasks), drift, signed approvals | yes | no | no |
| Secret rules | 17 | 222 | no |
| Planted secrets found, labelled corpus (28) | 25 | 26 | |
| False positives, labelled corpus | 0 | 1 | |
| Medium/high false positives, 1,100 real config files | 0 | (not classified) | |
| Lockfile formats | 11 | | many more (Maven, Gradle, NuGet, pub, mix, containers, ...) |
| Advisory IDs on the lockfile corpus (22 packages) | 319 | | 319, identical |
| Packages agents run from MCP configs | yes | | no |
| Offline advisory database | `deps update-db` | | `--offline-vulnerabilities` |
| SBOM | CycloneDX 1.6 | no | no (reads SBOMs) |

Where the others are the better choice:

- **gitleaks** knows far more services. On the corpus it found Hugging Face,
  SendGrid and Shopify tokens that execlock has no rule for. Use it if you need
  broad coverage of secret formats.
- **osv-scanner** reads many more ecosystems, scans container images, and has
  call analysis for Go and Rust (to tell whether vulnerable code is reached). Use it if your project is outside the
  eleven lockfile formats execlock reads.

Where execlock adds something: it checks the packages that agent configs
launch, not only lockfiles; its generic secret rule accepts symbols, so it
found generated keys gitleaks did not; and `audit` runs everything with one
score, one exit code and one SARIF file.

Method and every number: [evals/secrets/RESULTS.md](../evals/secrets/RESULTS.md),
[evals/deps/RESULTS.md](../evals/deps/RESULTS.md).
