#!/bin/sh
# Check the lockfile corpus with execlock and osv-scanner and compare the advisory
# IDs per package. Both query api.osv.dev with the corpus's public package names.
#   sh evals/deps/run.sh path/to/osv-scanner
set -eu
cd "$(dirname "$0")/../.."
osv=${1:?usage: run.sh path/to/osv-scanner}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cargo build -q --release
target/release/execlock deps --json evals/deps/corpus > "$out/execlock.json" || [ $? -eq 1 ]
"$osv" scan source -r --format json --output-file "$out/osv.json" evals/deps/corpus >/dev/null 2>&1 || [ $? -eq 1 ]
"$osv" --version | head -1
python3 -I evals/deps/compare.py "$out/execlock.json" "$out/osv.json"
