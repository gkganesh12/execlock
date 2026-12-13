#!/bin/sh
# Usage: scripts/render-formula.sh VERSION SHA256SUMS > execlock.rb
# VERSION without the leading "v", e.g. 0.1.0.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 VERSION SHA256SUMS" >&2; exit 2; }
version=$1
sums=$2
here=$(cd "$(dirname "$0")" && pwd)

sha() {
  awk -v f="$1" '$2 == f || $2 == "*"f { print $1 }' "$sums"
}

case "$version" in
  v*) echo "pass the version without the leading v" >&2; exit 2 ;;
esac

# Look up every checksum first: a failure inside $(...) would only exit a subshell.
mac=$(sha execlock-universal-apple-darwin.tar.gz)
x86=$(sha execlock-x86_64-unknown-linux-musl.tar.gz)
arm=$(sha execlock-aarch64-unknown-linux-musl.tar.gz)
for pair in "macOS:$mac" "linux-x86_64:$x86" "linux-aarch64:$arm"; do
  name=${pair%%:*}
  value=${pair#*:}
  case "$value" in
    *[!0-9a-f]* | "") echo "missing or bad checksum for $name in $sums" >&2; exit 1 ;;
  esac
  [ "${#value}" -eq 64 ] || { echo "bad checksum length for $name" >&2; exit 1; }
done

sed \
  -e "s/@VERSION@/$version/g" \
  -e "s/@SHA_MACOS@/$mac/" \
  -e "s/@SHA_LINUX_X86_64@/$x86/" \
  -e "s/@SHA_LINUX_AARCH64@/$arm/" \
  "$here/../packaging/homebrew/execlock.rb.in"
