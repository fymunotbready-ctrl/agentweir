#!/bin/sh
# Renders packaging/homebrew/agentweir.rb.in for one tag, filling in the source
# archive URL and its SHA-256. Prints the formula on stdout.
#
#   ./scripts/render-homebrew-formula.sh v0.2.2 > agentweir.rb
#
# REPO overrides the GitHub repository (default: fymunotbready-ctrl/agentweir).
set -eu

tag=${1:?usage: render-homebrew-formula.sh vX.Y.Z}
repo=${REPO:-fymunotbready-ctrl/agentweir}
here=$(dirname "$0")

case "$tag" in
  v*) ;;
  *) tag="v$tag" ;;
esac

url="https://github.com/$repo/archive/refs/tags/$tag.tar.gz"
tmp=$(mktemp 2>/dev/null || mktemp -t agentweir-src)
trap 'rm -f "$tmp"' EXIT INT TERM
curl -fsSL -o "$tmp" "$url" || { echo "could not download $url" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  sha=$(sha256sum "$tmp" | awk '{print $1}')
else
  sha=$(shasum -a 256 "$tmp" | awk '{print $1}')
fi

sed -e "s|__URL__|$url|g" \
    -e "s|__SHA256__|$sha|g" \
    -e "s|__VERSION__|${tag#v}|g" \
    "$here/../packaging/homebrew/agentweir.rb.in"
