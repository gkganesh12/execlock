# Secrets: execlock and gitleaks

Two measurements: a labelled corpus (how many planted secrets each tool finds,
and what else it reports), and the 1,100 real-world config files of
[`evals/realworld`](../realworld/README.md) (how often a rule fires on files
people actually commit).

## Labelled corpus

[`corpus/`](corpus) is 24 realistic files: `.env`, `.mcp.json`, Django settings,
`database.yml`, Kubernetes values, `.npmrc`, `.pypirc`, a CI script, GitLab CI,
an SSH key, a GCP service-account file, source files, a lockfile, HTML and docs.
Secrets are written as `{{secret:<rule>}}` markers. The test
[`tests/secrets_corpus.rs`](../../tests/secrets_corpus.rs) fills each with a
random value in that service's real format (GitHub, AWS, Stripe, OpenAI with its
`T3BlbkFJ` marker, Anthropic, Slack, npm, PyPI, JWT, PEM keys, and so on), so no
secret-shaped string is committed. One look-alike, an all-`X` Slack webhook, is
written with a `{{join}}` marker that the test removes, so that hosting push
protection accepts the file. Everything else in the corpus is a
look-alike that should not be reported: documented example keys
(`AKIAIOSFODNN7EXAMPLE`), `xxxx` and `your-key-here` placeholders, `sk_test_`
keys, `${{ secrets.X }}` and `process.env` references, integrity hashes, image
digests, commit SHAs, UUIDs, base64 config, a certificate and a public key.

28 secrets are planted: 24 of services execlock has a rule for (every rule at
least once; three generic secrets, one of them letters and digits only), and 4
of services it has no rule for (`other:` rows: Hugging Face, SendGrid, Shopify,
Databricks), to show what it misses. A finding counts as found if its line is
inside a planted secret's lines; any other finding is a false positive.

The test fails if execlock misses a secret it has a rule for or reports
anything else, and if the execlock block below no longer matches its output.
[`compare.sh`](compare.sh) runs gitleaks (default rules, `gitleaks dir`) on the
same filled-in files and writes its block with [`score.py`](score.py).

Bias to keep in mind: the corpus was written by execlock's author, who knows
its rules. The real-world check below is the less biased number.

### execlock

<!-- execlock:begin -->
| Rule (`other:` = no execlock rule) | Planted | Found | Right rule |
|---|---:|---:|---:|
| `anthropic-api-key` | 2 | 2 | 2 |
| `aws-access-key-id` | 2 | 2 | 2 |
| `aws-secret-access-key` | 2 | 2 | 2 |
| `azure-storage-key` | 1 | 1 | 1 |
| `gcp-service-account` | 1 | 1 | 1 |
| `generic-secret` | 3 | 3 | 3 |
| `github-fine-grained-pat` | 1 | 1 | 1 |
| `github-token` | 2 | 2 | 2 |
| `gitlab-pat` | 1 | 1 | 1 |
| `jwt` | 1 | 1 | 1 |
| `npm-token` | 1 | 1 | 1 |
| `openai-api-key` | 2 | 2 | 2 |
| `other:databricks` | 1 | 1 | 0 |
| `other:huggingface` | 1 | 0 | 0 |
| `other:sendgrid` | 1 | 0 | 0 |
| `other:shopify` | 1 | 0 | 0 |
| `private-key` | 1 | 1 | 1 |
| `pypi-token` | 1 | 1 | 1 |
| `slack-token` | 1 | 1 | 1 |
| `slack-webhook` | 1 | 1 | 1 |
| `stripe-live-key` | 1 | 1 | 1 |

execlock 0.5.0: 25/28 planted secrets found (recall 89.3%), 0 false positive(s) on 24 files (precision 100.0%).
<!-- execlock:end -->

### gitleaks

<!-- gitleaks:begin -->
| Rule (execlock's name) | Planted | Found |
|---|---:|---:|
| `anthropic-api-key` | 2 | 2 |
| `aws-access-key-id` | 2 | 2 |
| `aws-secret-access-key` | 2 | 2 |
| `azure-storage-key` | 1 | 1 |
| `gcp-service-account` | 1 | 1 |
| `generic-secret` | 3 | 1 |
| `github-fine-grained-pat` | 1 | 1 |
| `github-token` | 2 | 2 |
| `gitlab-pat` | 1 | 1 |
| `jwt` | 1 | 1 |
| `npm-token` | 1 | 1 |
| `openai-api-key` | 2 | 2 |
| `other:databricks` | 1 | 1 |
| `other:huggingface` | 1 | 1 |
| `other:sendgrid` | 1 | 1 |
| `other:shopify` | 1 | 1 |
| `private-key` | 1 | 1 |
| `pypi-token` | 1 | 1 |
| `slack-token` | 1 | 1 |
| `slack-webhook` | 1 | 1 |
| `stripe-live-key` | 1 | 1 |

gitleaks 8.30.1: 26/28 planted secrets found (recall 92.9%), 1 false positive(s) on 24 files (precision 96.3%).
- false positive: `app/.env.example:8 slack-webhook-url`
<!-- gitleaks:end -->

### Where each wins

- gitleaks found all four secrets of services execlock has no rule for
  (Hugging Face, SendGrid, Shopify, Databricks); execlock found Databricks only,
  through its generic rule, because the value was quoted after `TOKEN =`.
  gitleaks 8.30.1 ships 222 rules; execlock 17.
- execlock found all three generic secrets; gitleaks found one. gitleaks's
  generic rule accepts values made of letters, digits and `_.=-` only, and two
  of the three generated values contain other symbols, as generated keys such
  as Django's often do.
- gitleaks reported the `XXXXXXXX` placeholder Slack webhook in `.env.example`;
  execlock skips values with fewer than six distinct characters.

## Real-world files

`execlock secrets` on the 1,100 public config files of the real-world sample
(1,027 repositories), [`realworld.py`](realworld.py):

| Rule | Severity | Findings |
|---|---|---:|
| `generic-secret` | medium | 6 |
| `generic-secret` | low | 9 |
| `jwt` | low | 1 |

Each finding was read by hand by key name and value shape (length, character
classes, prefix), without printing values. All 6 medium findings are values in
a real vendor format under a matching key: Voyage AI (`pa-`), Appwrite
(`standard_`), Pinecone (`pcsk_`), Context7 (`ctx7`), a Google API key (`AIza`,
under an `ANTHROPIC_API_KEY` name) and a 44-character base64 JWT signing secret.
They look like real leaked credentials, so 0 of 1,100 files had a false positive
at medium or high (the limit for a rule is 1 in 200). Repositories and paths are
not listed here. The 10 low findings are short or low-entropy values (five
`test-…` client secrets, hex strings, a `local…` value) and one JWT; low does
not fail `--fail-on medium`, the default.

gitleaks on the same files reports 10 findings: 7 `generic-api-key` (four of
the six above, and three of execlock's low findings), the Google key, the JWT,
and one `github-pat` that execlock does not report. That value is a `ghp_`
string 46 characters long, where GitHub tokens are 40; gitleaks reports its
first 40 characters, and execlock's rule requires the token to end there. It is
not a well-formed token; whether it holds one is not known. gitleaks did not
report the Appwrite key (265 characters; its generic rule stops at 150).

Run on 2026-12-18 with gitleaks 8.30.1.
