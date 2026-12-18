#!/bin/sh
# Run gitleaks on the same filled-in corpus execlock is measured on, and put
# its numbers in RESULTS.md. Needs gitleaks on PATH.
#   sh evals/secrets/compare.sh
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
EXECLOCK_CORPUS_OUT="$out" cargo test -q --test secrets_corpus >/dev/null
version=$(gitleaks version)
# --no-git: plain files; the default rules; values redacted in the report.
gitleaks dir "$out/corpus" --report-format json --report-path "$out/gitleaks.json" \
  --redact --no-banner --exit-code 0 >/dev/null 2>&1
python3 -I evals/secrets/score.py "$out" "$out/gitleaks.json" "$version" > "$out/block.md"
python3 -I - "$out/block.md" evals/secrets/RESULTS.md <<'PY'
import sys
block, path = open(sys.argv[1]).read(), sys.argv[2]
doc = open(path).read()
b, e = "<!-- gitleaks:begin -->\n", "<!-- gitleaks:end -->"
if b in doc and e in doc:
    i, j = doc.index(b), doc.index(e)
    doc = doc[:i] + b + block + doc[j:]
else:
    doc += b + block + e + "\n"
open(path, "w").write(doc)
PY
cat "$out/block.md"
