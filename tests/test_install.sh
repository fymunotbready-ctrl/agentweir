#!/bin/sh
# End-to-end test of install.sh, with no published release and no network.
#
# The release asset and SHA256SUMS are built here the way release.yml builds
# them, served over HTTP at the tag's release path, and the installer's GitHub
# URLs are rewritten to that server by a `curl` shim earlier on PATH. install.sh
# itself is not modified, so this covers the real download, checksum, extract,
# install and `--demo` path a user takes:
#
#   sh tests/test_install.sh ./agentweir
#
# Scenarios:
#   A  latest tag, --demo, temp PREFIX that is not on PATH
#   B  a tampered SHA256SUMS installs nothing and exits non-zero
#   C  a pinned AGENTWEIR_VERSION skips the latest lookup
#   D  the documented `sh -s -- --demo` pipe form
#   E  an unsupported OS/CPU is refused before any download (uname shimmed)
#   F  a SHA256SUMS with no entry for this asset installs nothing
#   G  an archive that checksums but does not contain the binary installs nothing
#   H  a binary whose version is fine but whose demo exits non-zero: the install
#      succeeds and is reported as such, but the installer exits non-zero
#   I  a bare AGENTWEIR_VERSION (no v prefix) is normalized to a tag
#   J  the cp fallback in put() when install(1) is unavailable
#   K  a release whose asset is missing fails the download
#   L  an archive that checksums but is not a tarball fails extraction
#
# Not covered: a real GitHub download (TLS, DNS, redirects), the sudo fallback
# and the default /usr/local prefix, and real macOS/Linux-arm64 asset selection
# (uname is faked only to exercise the platform refusals, never to pick a
# different asset).

set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-./agentweir}
INSTALLER="$ROOT/install.sh"

case "$BIN" in /*) : ;; *) BIN="$ROOT/$BIN" ;; esac

FAILS=0
CHECKS=0
verdict() { # name expected actual
  CHECKS=$((CHECKS + 1))
  if [ "$2" = "$3" ]; then
    printf 'PASS %s\n' "$1"
  else
    printf 'FAIL %s (expected %s, got %s)\n' "$1" "$2" "$3"
    FAILS=$((FAILS + 1))
  fi
}
step() { printf '\n== %s\n' "$*"; }
skip_all() {
  printf 'SKIP installer test: %s\n' "$*"
  exit 0
}

[ -x "$BIN" ] || { printf 'FAIL no executable binary at %s\n' "$BIN"; exit 1; }
[ -f "$INSTALLER" ] || { printf 'FAIL no install.sh at %s\n' "$INSTALLER"; exit 1; }
command -v python3 >/dev/null 2>&1 || skip_all "python3 is needed for the file server"
# The shim stands in for this curl, so it must be found before PATH is changed.
CURL=$(command -v curl) || skip_all "curl is needed for the file server probe"

# The installer derives the asset name from uname; do the same, and skip the
# platforms it deliberately refuses instead of failing on them.
os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) skip_all "install.sh does not support $os" ;;
esac
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) skip_all "install.sh does not support $arch" ;;
esac
[ "$os" = macos ] && [ "$arch" = x86_64 ] && skip_all "no macOS x86_64 build is published"

if command -v sha256sum >/dev/null 2>&1; then
  hash_file() { sha256sum "$1" | awk '{ print $1 }'; }
else
  command -v shasum >/dev/null 2>&1 || skip_all "need sha256sum or shasum"
  hash_file() { shasum -a 256 "$1" | awk '{ print $1 }'; }
fi

E=$(mktemp -d "${TMPDIR:-/tmp}/agentweir-install-test.XXXXXX") || exit 1
SRV=
cleanup() {
  if [ -n "$SRV" ]; then kill "$SRV" 2>/dev/null; fi
  rm -rf "$E"
}
trap cleanup EXIT HUP INT TERM

RELEASES="$E/releases"
PREFIXES="$E/prefix"
LOGS="$E/logs"
mkdir -p "$RELEASES" "$PREFIXES" "$LOGS" "$E/bin" "$E/fakebin" || exit 1
: > "$LOGS/server.log"

# The version the built binary reports is the version the release would carry,
# so the tag, asset name and expected output all follow it.
version=$("$BIN" version 2>/dev/null | awk '{ print $2 }') || version=
case "$version" in
  [0-9]*) : ;;
  *) printf 'FAIL could not read a version from %s version\n' "$BIN"; exit 1 ;;
esac
tag="v$version"
asset="agentweir-$tag-$os-$arch.tar.gz"
TAGDIR="$RELEASES/$tag"
mkdir -p "$TAGDIR"
export AW_E2E_TAG="$tag"

step "package the asset the way release.yml does"
# install.sh extracts `agentweir`, so the built binary is staged under that name
# even when the test was handed agentweir-asan.
mkdir -p "$E/payload"
cp "$BIN" "$E/payload/agentweir"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/policy.example.conf" "$E/payload/"
(cd "$E/payload" && tar -czf "$TAGDIR/$asset" agentweir README.md LICENSE policy.example.conf)
rm -rf "$E/payload"
(cd "$TAGDIR" && printf '%s  %s\n' "$(hash_file "$asset")" "$asset" > SHA256SUMS)
# Kept so a scenario that tampers with the sums can be undone without rebuilding.
cp "$TAGDIR/SHA256SUMS" "$E/SHA256SUMS.good"
cat "$TAGDIR/SHA256SUMS"
tar -tzf "$TAGDIR/$asset" | sort

step "shim curl: rewrite GitHub release URLs to the local server"
sed "s|@CURL@|$CURL|" > "$E/bin/curl" <<'SHIM'
#!/bin/sh
BASE_GH='https://github.com/fymunotbready-ctrl/agentweir'
LOCAL="http://127.0.0.1:${AW_E2E_PORT:?}"
TAG="${AW_E2E_TAG:?}"
effective=0
for a in "$@"; do
  case "$a" in *url_effective*) effective=1 ;; esac
done
: > "$AW_E2E_ARGS"
for a in "$@"; do
  case "$a" in
    "$BASE_GH/releases/latest")
      if [ "$effective" = 1 ]; then
        printf 'resolve %s -> %s\n' "$a" "$BASE_GH/releases/tag/$TAG" >> "$AW_E2E_LOG"
        printf '%s\n' "$BASE_GH/releases/tag/$TAG"
        exit 0
      fi
      printf '%s\n' "$BASE_GH/releases/tag/$TAG" >> "$AW_E2E_ARGS" ;;
    "$BASE_GH/releases/download/"*)
      rel=${a#"$BASE_GH/releases/download/"}
      printf 'fetch %s -> %s/%s\n' "$a" "$LOCAL" "$rel" >> "$AW_E2E_LOG"
      printf '%s\n' "$LOCAL/$rel" >> "$AW_E2E_ARGS" ;;
    *)
      printf '%s\n' "$a" >> "$AW_E2E_ARGS" ;;
  esac
done
set --
while IFS= read -r line; do set -- "$@" "$line"; done < "$AW_E2E_ARGS"
exec "@CURL@" "$@"
SHIM
chmod +x "$E/bin/curl"
export AW_E2E_ARGS="$E/args"
export AW_E2E_LOG="$LOGS/shim.log"
: > "$AW_E2E_LOG"

# Pick a free port for each server run, so parallel builds do not collide.
free_port() {
  python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()'
}

start_server() {
  port=$(free_port) || return 1
  export AW_E2E_PORT="$port"
  (cd "$RELEASES" && exec python3 -m http.server "$port" --bind 127.0.0.1) \
    >>"$LOGS/server.log" 2>&1 &
  SRV=$!
  i=0
  while [ "$i" -lt 80 ]; do
    if "$CURL" -fsS -o /dev/null \
         "http://127.0.0.1:$port/$tag/SHA256SUMS" 2>/dev/null; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

stop_server() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  SRV=
  # Let the port be released before the next scenario asks for another one.
  wait 2>/dev/null || true
}

step "A: latest tag, --demo, temp PREFIX that is not on PATH"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/a" sh "$INSTALLER" --demo >"$LOGS/a.log" 2>&1
A_RC=$?
stop_server
cat "$LOGS/a.log"
verdict "A installer exits 0" 0 "$A_RC"
# Byte-for-byte against the built binary covers checksum, extract and install in
# one assertion; a separate version or existence check would restate it.
verdict "A installed the built binary" yes \
  "$([ -x "$PREFIXES/a/bin/agentweir" ] && cmp -s "$BIN" "$PREFIXES/a/bin/agentweir" && echo yes || echo no)"
verdict "A demo ran and passed" yes \
  "$(grep -q 'DEMO OK: 6/6' "$LOGS/a.log" && echo yes || echo no)"
verdict "A prints the PATH hint" yes \
  "$(grep -q "export PATH=\"$PREFIXES/a/bin:" "$LOGS/a.log" && echo yes || echo no)"
verdict "A resolved and fetched every URL" 3 "$(grep -c -e '^resolve ' -e '^fetch ' "$AW_E2E_LOG")"
verdict "A sent no 404s" 0 "$(grep -c ' 404 ' "$LOGS/server.log")"
verdict "A asset holds the release files" "LICENSE README.md agentweir policy.example.conf" \
  "$(tar -tzf "$TAGDIR/$asset" | sort | tr '\n' ' ' | sed 's/ *$//')"

step "B: a tampered SHA256SUMS must install nothing"
printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  %s\n' \
  "$asset" > "$TAGDIR/SHA256SUMS"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/b" sh "$INSTALLER" --demo >"$LOGS/b.log" 2>&1
B_RC=$?
stop_server
cat "$LOGS/b.log"
verdict "B installer exits non-zero" yes "$([ "$B_RC" -ne 0 ] && echo yes || echo no)"
verdict "B message names the mismatch" yes \
  "$(grep -q 'checksum mismatch' "$LOGS/b.log" && echo yes || echo no)"
verdict "B nothing installed" no \
  "$([ -e "$PREFIXES/b/bin/agentweir" ] && echo yes || echo no)"

step "C: a pinned AGENTWEIR_VERSION skips the latest lookup"
cp "$E/SHA256SUMS.good" "$TAGDIR/SHA256SUMS"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/c" AGENTWEIR_VERSION="$tag" \
  sh "$INSTALLER" >"$LOGS/c.log" 2>&1
C_RC=$?
stop_server
cat "$LOGS/c.log"
verdict "C installer exits 0 without --demo" 0 "$C_RC"
verdict "C made no latest lookup" 0 "$(grep -c '^resolve ' "$AW_E2E_LOG")"
verdict "C suggests the demo next" yes \
  "$(grep -q 'Next: agentweir demo' "$LOGS/c.log" && echo yes || echo no)"
verdict "C binary installed" yes "$([ -x "$PREFIXES/c/bin/agentweir" ] && echo yes || echo no)"

step "D: the documented pipe form (script on stdin, --demo via sh -s --)"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/d" sh -s -- --demo <"$INSTALLER" >"$LOGS/d.log" 2>&1
D_RC=$?
stop_server
cat "$LOGS/d.log"
verdict "D piped installer exits 0" 0 "$D_RC"
verdict "D binary installed" yes "$([ -x "$PREFIXES/d/bin/agentweir" ] && echo yes || echo no)"
verdict "D demo ran and passed" yes \
  "$(grep -q 'DEMO OK: 6/6' "$LOGS/d.log" && echo yes || echo no)"

step "E: an unsupported platform is refused before any download"
# install.sh decides the platform from uname, so uname is shimmed here only. A
# fake platform is the only way to reach these branches on a supported host.
cat > "$E/fakebin/uname" <<'SHIM'
#!/bin/sh
case "$1" in
  -s) printf '%s\n' "${AW_E2E_UNAME_S:-Linux}" ;;
  -m) printf '%s\n' "${AW_E2E_UNAME_M:-x86_64}" ;;
  *) printf '%s\n' "${AW_E2E_UNAME_S:-Linux}" ;;
esac
SHIM
chmod +x "$E/fakebin/uname"
: > "$AW_E2E_LOG"
env PATH="$E/fakebin:$E/bin:$PATH" PREFIX="$PREFIXES/e" AW_E2E_UNAME_S="Windows_NT" \
  sh "$INSTALLER" >"$LOGS/e-os.log" 2>&1
E_OS_RC=$?
cat "$LOGS/e-os.log"
verdict "E an unsupported OS exits non-zero" yes "$([ "$E_OS_RC" -ne 0 ] && echo yes || echo no)"
verdict "E an unsupported OS is named" yes \
  "$(grep -q "unsupported OS 'Windows_NT'" "$LOGS/e-os.log" && echo yes || echo no)"
env PATH="$E/fakebin:$E/bin:$PATH" PREFIX="$PREFIXES/e" AW_E2E_UNAME_M="riscv64" \
  sh "$INSTALLER" >"$LOGS/e-cpu.log" 2>&1
E_CPU_RC=$?
cat "$LOGS/e-cpu.log"
verdict "E an unsupported CPU exits non-zero" yes "$([ "$E_CPU_RC" -ne 0 ] && echo yes || echo no)"
verdict "E an unsupported CPU is named" yes \
  "$(grep -q "unsupported CPU 'riscv64'" "$LOGS/e-cpu.log" && echo yes || echo no)"
verdict "E neither attempt downloaded anything" 0 \
  "$(grep -c -e '^resolve ' -e '^fetch ' "$AW_E2E_LOG")"
verdict "E nothing installed" no "$([ -e "$PREFIXES/e/bin/agentweir" ] && echo yes || echo no)"

step "F: a SHA256SUMS with no entry for this asset"
# A release that publishes a valid checksum, but only for another platform.
printf '%s  agentweir-%s-linux-arm64.tar.gz\n' "$(hash_file "$TAGDIR/$asset")" "$tag" \
  > "$TAGDIR/SHA256SUMS"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/f" sh "$INSTALLER" >"$LOGS/f.log" 2>&1
F_RC=$?
stop_server
cat "$LOGS/f.log"
verdict "F installer exits non-zero" yes "$([ "$F_RC" -ne 0 ] && echo yes || echo no)"
verdict "F message says the checksum is missing" yes \
  "$(grep -q 'publishes no checksum' "$LOGS/f.log" && echo yes || echo no)"
verdict "F nothing installed" no "$([ -e "$PREFIXES/f/bin/agentweir" ] && echo yes || echo no)"

step "G: an archive that checksums but has no binary"
mkdir -p "$E/badpayload"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$E/badpayload/"
(cd "$E/badpayload" && tar -czf "$TAGDIR/$asset" README.md LICENSE)
rm -rf "$E/badpayload"
(cd "$TAGDIR" && printf '%s  %s\n' "$(hash_file "$asset")" "$asset" > SHA256SUMS)
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/g" sh "$INSTALLER" >"$LOGS/g.log" 2>&1
G_RC=$?
stop_server
cat "$LOGS/g.log"
verdict "G installer exits non-zero" yes "$([ "$G_RC" -ne 0 ] && echo yes || echo no)"
# Proves the run reached the archive check, not the checksum one.
verdict "G the checksum still matched" yes \
  "$(grep -q 'checksum OK' "$LOGS/g.log" && echo yes || echo no)"
verdict "G message names the missing binary" yes \
  "$(grep -q 'did not contain the agentweir binary' "$LOGS/g.log" && echo yes || echo no)"
verdict "G nothing installed" no "$([ -e "$PREFIXES/g/bin/agentweir" ] && echo yes || echo no)"

step "H: a binary whose version works but whose demo fails"
# Rebuild the asset with a stub: its `version` exits 0 with the release's
# version (so the post-install version check passes and the install counts as
# successful), but its `demo` exits non-zero, exercising the installer's
# `--demo` failure branch without touching install.sh.
mkdir -p "$E/stub"
cat > "$E/stub/agentweir" <<STUB
#!/bin/sh
case "\$1" in
  version|--version) printf 'agentweir %s\\n' "$version"; exit 0 ;;
  demo) exit 1 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$E/stub/agentweir"
mkdir -p "$E/payload"
cp "$E/stub/agentweir" "$E/payload/agentweir"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/policy.example.conf" "$E/payload/"
(cd "$E/payload" && tar -czf "$TAGDIR/$asset" agentweir README.md LICENSE policy.example.conf)
rm -rf "$E/payload"
(cd "$TAGDIR" && printf '%s  %s\n' "$(hash_file "$asset")" "$asset" > SHA256SUMS)
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/h" sh "$INSTALLER" --demo >"$LOGS/h.log" 2>&1
H_RC=$?
stop_server
cat "$LOGS/h.log"
verdict "H installer exits non-zero" yes "$([ "$H_RC" -ne 0 ] && echo yes || echo no)"
verdict "H install succeeded" yes \
  "$(grep -q "installed $PREFIXES/h/bin/agentweir" "$LOGS/h.log" && echo yes || echo no)"
verdict "H demo failed" yes \
  "$(grep -q 'did not pass its checks' "$LOGS/h.log" && echo yes || echo no)"
verdict "H binary installed" yes "$([ -x "$PREFIXES/h/bin/agentweir" ] && echo yes || echo no)"

step "I: a bare AGENTWEIR_VERSION (no v prefix) normalizes to a tag"
# Rebuild a clean release asset, since earlier scenarios overwrote it.
mkdir -p "$E/payload"
cp "$BIN" "$E/payload/agentweir"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/policy.example.conf" "$E/payload/"
(cd "$E/payload" && tar -czf "$TAGDIR/$asset" agentweir README.md LICENSE policy.example.conf)
rm -rf "$E/payload"
(cd "$TAGDIR" && printf '%s  %s\n' "$(hash_file "$asset")" "$asset" > SHA256SUMS)
cp "$TAGDIR/SHA256SUMS" "$E/SHA256SUMS.good"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/i" AGENTWEIR_VERSION="$version" \
  sh "$INSTALLER" >"$LOGS/i.log" 2>&1
I_RC=$?
stop_server
cat "$LOGS/i.log"
verdict "I bare version normalizes and installs" yes \
  "$([ "$I_RC" -eq 0 ] && [ -x "$PREFIXES/i/bin/agentweir" ] && cmp -s "$BIN" "$PREFIXES/i/bin/agentweir" && [ "$(grep -c '^resolve ' "$AW_E2E_LOG")" -eq 0 ] && echo yes || echo no)"

step "J: the cp fallback when install(1) is unavailable"
# install(1) is shadowed by a shim that fails, so put() falls through to cp.
cat > "$E/fakebin/install" <<'SHIM'
#!/bin/sh
printf 'invoked\n' >> "${AW_J_INSTALL_LOG:?}"
exit 1
SHIM
chmod +x "$E/fakebin/install"
: > "$LOGS/j-install.log"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/fakebin:$E/bin:$PATH" PREFIX="$PREFIXES/j" AW_J_INSTALL_LOG="$LOGS/j-install.log" \
  sh "$INSTALLER" >"$LOGS/j.log" 2>&1
J_RC=$?
stop_server
cat "$LOGS/j.log"
verdict "J cp fallback installs when install is missing" yes \
  "$([ "$J_RC" -eq 0 ] && [ -x "$PREFIXES/j/bin/agentweir" ] && cmp -s "$BIN" "$PREFIXES/j/bin/agentweir" && [ -s "$LOGS/j-install.log" ] && echo yes || echo no)"

step "K: a missing release asset fails the download"
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/k" AGENTWEIR_VERSION="999.999.999" \
  sh "$INSTALLER" >"$LOGS/k.log" 2>&1
K_RC=$?
stop_server
cat "$LOGS/k.log"
verdict "K a missing asset fails the download" yes \
  "$([ "$K_RC" -ne 0 ] && grep -q 'download failed' "$LOGS/k.log" && [ ! -e "$PREFIXES/k/bin/agentweir" ] && echo yes || echo no)"

step "L: an archive that is not a tarball fails extraction"
# Overwrite the asset with non-archive bytes but a matching checksum.
printf 'this is not a tarball\n' > "$TAGDIR/$asset"
(cd "$TAGDIR" && printf '%s  %s\n' "$(hash_file "$asset")" "$asset" > SHA256SUMS)
start_server || { printf 'FAIL the file server did not start\n'; exit 1; }
: > "$AW_E2E_LOG"
env PATH="$E/bin:$PATH" PREFIX="$PREFIXES/l" \
  sh "$INSTALLER" >"$LOGS/l.log" 2>&1
L_RC=$?
stop_server
cat "$LOGS/l.log"
verdict "L a non-archive asset fails extraction" yes \
  "$([ "$L_RC" -ne 0 ] && grep -q 'checksum OK' "$LOGS/l.log" && grep -q 'could not extract' "$LOGS/l.log" && [ ! -e "$PREFIXES/l/bin/agentweir" ] && echo yes || echo no)"

printf '\n%d/%d checks passed\n' "$((CHECKS - FAILS))" "$CHECKS"
[ "$FAILS" -eq 0 ]
