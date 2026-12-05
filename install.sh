#!/bin/sh
# agentweir installer: downloads the release binary for this machine, checks it
# against the published SHA-256 checksums, and installs it. Nothing is installed
# if the checksum does not match.
#
#   curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh
#
# Environment:
#   AGENTWEIR_VERSION  a tag such as v0.2.2 (default: the latest release)
#   PREFIX             install prefix, binary goes in $PREFIX/bin (default: /usr/local)
#
# This is an early prototype with no independent security review. Verifying the
# checksum proves the download matches the release; it does not make the tool
# safe to rely on for protecting anything valuable.
set -eu

REPO="fymunotbready-ctrl/agentweir"
VERSION="${AGENTWEIR_VERSION:-latest}"
PREFIX="${PREFIX:-/usr/local}"

say() { printf '%s\n' "$*" >&2; }
die() { say "agentweir install: $*"; exit 1; }

DEMO=0
for arg in "$@"; do
  case "$arg" in
    --demo) DEMO=1 ;;
    -h|--help)
      say "usage: install.sh [--demo]"
      say "  --demo  run the bundled demo agent after installing"
      say "environment: AGENTWEIR_VERSION (default: latest release), PREFIX (default: /usr/local)"
      exit 0
      ;;
    *) die "unknown argument '$arg' (supported: --demo)" ;;
  esac
done

for tool in curl tar; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) die "unsupported OS '$os'. On Windows use WSL2, or build from source." ;;
esac
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) die "unsupported CPU '$arch'; build from source instead (see README)." ;;
esac
if [ "$os" = macos ] && [ "$arch" = x86_64 ]; then
  die "no macOS x86_64 build is published yet; build from source instead: git clone https://github.com/$REPO && cd agentweir && make"
fi

if [ "$VERSION" = latest ]; then
  # Resolve the latest tag by following the redirect, without the GitHub API.
  tag=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's#.*/tag/##')
  if [ -z "$tag" ] || [ "$tag" = latest ]; then
    die "could not determine the latest release tag"
  fi
else
  case "$VERSION" in
    v*) tag="$VERSION" ;;
    *) tag="v$VERSION" ;;
  esac
fi

asset="agentweir-$tag-$os-$arch.tar.gz"
base="https://github.com/$REPO/releases/download/$tag"
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t agentweir)
trap 'rm -rf "$tmp"' EXIT

say "agentweir $tag for $os-$arch"
curl -fsSL -o "$tmp/$asset" "$base/$asset" || die "download failed: $base/$asset"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "could not download SHA256SUMS for $tag"

expected=$(awk -v f="$asset" '$2 == f { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "the release publishes no checksum for $asset; refusing to install"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$asset" | awk '{ print $1 }')
else
  command -v shasum >/dev/null 2>&1 || die "need sha256sum or shasum to verify the download"
  actual=$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')
fi
if [ "$actual" != "$expected" ]; then
  die "checksum mismatch for $asset (expected $expected, got $actual); nothing was installed"
fi
say "checksum OK ($expected)"

tar -xzf "$tmp/$asset" -C "$tmp" || die "could not extract $asset"
[ -f "$tmp/agentweir" ] || die "the archive did not contain the agentweir binary"

# Try the prefix directly first (a fresh PREFIX usually just needs creating),
# and only then fall back to sudo.
put() {
  install -m 0755 "$tmp/agentweir" "$1" 2>/dev/null && return 0
  cp "$tmp/agentweir" "$1" && chmod 0755 "$1"
}

dest="$PREFIX/bin"
if mkdir -p "$dest" 2>/dev/null && put "$dest/agentweir"; then
  :
elif command -v sudo >/dev/null 2>&1; then
  say "writing to $dest needs administrator rights"
  sudo mkdir -p "$dest" && sudo install -m 0755 "$tmp/agentweir" "$dest/agentweir" \
    || die "could not write to $dest; try PREFIX=\$HOME/.local"
else
  die "cannot write to $dest; try PREFIX=\$HOME/.local"
fi

say "installed $dest/agentweir"
"$dest/agentweir" version || die "the installed binary did not run"
say ""
# A non-sudo install usually lands in a directory the shell does not search yet.
case ":${PATH:-}:" in
  *":$dest:"*) : ;;
  *)
    say "note: $dest is not on your PATH yet. Add it with:"
    say "  export PATH=\"$dest:\$PATH\""
    say "  (put that line in your shell profile to keep it)"
    say ""
    ;;
esac
if [ "$DEMO" = 1 ]; then
  say "running: $dest/agentweir demo"
  "$dest/agentweir" demo ||
    die "installed $dest/agentweir, but the demo did not pass its checks (see the output above)"
else
  say "Next: agentweir demo   (a harmless local demo agent; it checks its own log)"
fi
say "Note: this is an early prototype, not a sandbox, and not security-reviewed. See the README limits."
