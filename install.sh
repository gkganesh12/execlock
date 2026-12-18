#!/bin/sh
# Install execlock from a GitHub release, verifying its SHA-256 checksum.
#
#   curl -fsSL https://raw.githubusercontent.com/gkganesh12/execlock/main/install.sh | sh
#
# Environment:
#   EXECLOCK_VERSION      release tag to install, e.g. v0.4.0 (default: latest)
#   EXECLOCK_INSTALL_DIR  where to put the binary (default: $HOME/.local/bin)
#   EXECLOCK_BASE_URL     download from here instead of GitHub (used by CI tests)
set -eu

repo="gkganesh12/execlock"
version="${EXECLOCK_VERSION:-latest}"
install_dir="${EXECLOCK_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf 'execlock-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs '$1'"; }

need curl
need tar
need uname

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux)
    case "$arch" in
      x86_64 | amd64) target="x86_64-unknown-linux-musl" ;;
      aarch64 | arm64) target="aarch64-unknown-linux-musl" ;;
      *) die "no prebuilt binary for Linux $arch; build from source with cargo" ;;
    esac ;;
  Darwin) target="universal-apple-darwin" ;;
  *) die "no prebuilt binary for $os; on Windows download the .zip from the releases page" ;;
esac

if [ -n "${EXECLOCK_BASE_URL:-}" ]; then
  base="$EXECLOCK_BASE_URL"
elif [ "$version" = "latest" ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "needs sha256sum or shasum to verify the download"
fi

archive="execlock-$target.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading $archive ($version)"
curl -fsSL --proto '=https,file' -o "$tmp/$archive" "$base/$archive" || die "download failed: $base/$archive"
curl -fsSL --proto '=https,file' -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

expected=$(awk -v f="$archive" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "$archive is not listed in SHA256SUMS"
actual=$(sha256 "$tmp/$archive")
[ "$expected" = "$actual" ] || die "checksum mismatch for $archive (expected $expected, got $actual)"
say "checksum verified"

tar -xzf "$tmp/$archive" -C "$tmp" execlock
mkdir -p "$install_dir"
# Write next to the target, then rename, so a running copy is never half-written.
cp "$tmp/execlock" "$install_dir/.execlock.new"
chmod 0755 "$install_dir/.execlock.new"
mv -f "$install_dir/.execlock.new" "$install_dir/execlock"

say "installed $("$install_dir/execlock" --version) to $install_dir/execlock"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) say "note: $install_dir is not on your PATH" ;;
esac
