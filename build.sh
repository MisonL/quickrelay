#!/usr/bin/env bash
# Cross-compile every QuickRelay artifact and write SHA256SUMS.
# Reproducible: -trimpath, fixed module graph, no cgo.
#
# Usage:
#   ./build.sh [--server-url https://relay.example.com] [--deploytag demo]
#
# --server-url is baked into the host binaries through -ldflags. Release
# builds must pass it; without it the host refuses to start until rebuilt.
# --deploytag is appended to every artifact name so a deployment can pin the
# exact build it ships.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${VERSION:-0.0.1}"
OUT="${OUT:-dist}"
SERVER_URL="${QUICKRELAY_SERVER_URL:-}"
DEPLOYTAG="${QUICKRELAY_DEPLOYTAG:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --deploytag) DEPLOYTAG="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$SERVER_URL" ]; then
  echo "warning: no --server-url baked; the host binary will refuse to start" >&2
fi

export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
export PATH="$(go env GOPATH)/bin:$PATH"

GOVERSIONINFO_VERSION=v1.4.0
rm -rf "$OUT"
mkdir -p "$OUT"

SYSO="cmd/host/versioninfo_windows_amd64.syso"
VERSIONINFO_TMP="$(mktemp "${TMPDIR:-/tmp}/quickrelay-versioninfo.XXXXXX.json")"
trap 'rm -f "$SYSO" "$VERSIONINFO_TMP"' EXIT

# The Windows version resource is generated from VERSION (a git tag or
# --version value) instead of the fixed numbers in build/versioninfo.json, so
# the exe metadata matches the -ldflags Version. The checked-in file stays the
# template; the generated copy is temporary and never committed.
VERSIONINFO_CHECK=""
if command -v goversioninfo >/dev/null 2>&1 || go install "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION}"; then
  VERSIONINFO_CHECK="$(python3 - "$VERSION" build/versioninfo.json "$VERSIONINFO_TMP" <<'PY'
import json, re, sys
version, template, out = sys.argv[1], sys.argv[2], sys.argv[3]
raw = version[1:] if version.startswith("v") else version
m = re.match(r"^(\d+)\.(\d+)\.(\d+)", raw)
if not m:
    raise SystemExit(f"version must start with MAJOR.MINOR.PATCH: {version!r}")
major, minor, patch = (int(part) for part in m.groups())
fixed = {"Major": major, "Minor": minor, "Patch": patch, "Build": 0}
with open(template, encoding="utf-8") as f:
    data = json.load(f)
data["FixedFileInfo"]["FileVersion"] = fixed
data["FixedFileInfo"]["ProductVersion"] = dict(fixed)
data["StringFileInfo"]["FileVersion"] = raw
data["StringFileInfo"]["ProductVersion"] = raw
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f, indent="\t")
    f.write("\n")
print(raw)
PY
)"
  echo "versioninfo: ${VERSIONINFO_CHECK}"
  goversioninfo -64 -o "$SYSO" -manifest build/windows-manifest.xml "$VERSIONINFO_TMP"
else
  echo "warning: goversioninfo unavailable; skipping the Windows version resource" >&2
fi

LDFLAGS="-s -w -X github.com/MisonL/quickrelay/internal/host.Version=${VERSION}"
if [ -n "$SERVER_URL" ]; then
  LDFLAGS="$LDFLAGS -X github.com/MisonL/quickrelay/internal/host.DefaultServerURL=${SERVER_URL}"
fi

suffix=""
if [ -n "$DEPLOYTAG" ]; then
  suffix="-${DEPLOYTAG}"
fi

build() {
  local goos="$1" goarch="$2" pkg="$3" name="$4"
  echo "building ${name} (${goos}/${goarch})"
  GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "${OUT}/${name}" "$pkg"
}

build windows amd64 ./cmd/host  "host_windows_amd64${suffix}.exe"
build darwin  arm64 ./cmd/host  "host_darwin_arm64${suffix}"
build darwin  amd64 ./cmd/host  "host_darwin_amd64${suffix}"
build linux   amd64 ./cmd/host  "host_linux_amd64${suffix}"
build linux   arm64 ./cmd/host  "host_linux_arm64${suffix}"

build windows amd64 ./cmd/agent "agent_windows_amd64${suffix}.exe"
build darwin  arm64 ./cmd/agent "agent_darwin_arm64${suffix}"
build darwin  amd64 ./cmd/agent "agent_darwin_amd64${suffix}"
build linux   amd64 ./cmd/agent "agent_linux_amd64${suffix}"
build linux   arm64 ./cmd/agent "agent_linux_arm64${suffix}"

build linux amd64 ./cmd/server "server_linux_amd64${suffix}"

# Verify the Windows UAC manifest with a UTF-16LE aware scan. Plain
# "strings | grep" misses the resource because it is stored as UTF-16LE. When
# the version resource was generated above, also verify the exe carries the
# same VERSION string.
WINDOWS_HOST="${OUT}/host_windows_amd64${suffix}.exe"
if [ -f "$WINDOWS_HOST" ]; then
  python3 - "$WINDOWS_HOST" "$VERSIONINFO_CHECK" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()
needles = ["requireAdministrator"]
for needle in needles:
    utf16 = needle.encode("utf-16le")
    if utf16 not in raw and needle.encode() not in raw:
        raise SystemExit(f"manifest check failed: {needle} not found in {sys.argv[1]}")
if len(sys.argv) > 2 and sys.argv[2]:
    version = sys.argv[2]
    # The resource stores StringFileInfo as UTF-16LE. Do not accept an ASCII
    # match: -ldflags already embeds the same version string in the Go binary,
    # so an ASCII hit would pass even when the resource still has 0.0.1.
    if version.encode("utf-16le") not in raw:
        raise SystemExit(f"version check failed: {version} not found as UTF-16LE in {sys.argv[1]}")
PY
fi

if [ -n "$SERVER_URL" ]; then
  # A native host binary can prove the ldflags baking right now; the linux
  # artifact cannot run on this machine, so only check when the host platform
  # matches one of the artifacts.
  native_goos="$(go env GOOS)"
  native_goarch="$(go env GOARCH)"
  native_host="${OUT}/host_${native_goos}_${native_goarch}${suffix}"
  if [ -x "$native_host" ]; then
    printed="$("$native_host" --print-server)"
    if [ "$printed" != "$SERVER_URL" ]; then
      echo "server URL baking failed: got '$printed', want '$SERVER_URL'" >&2
      exit 1
    fi
  fi
fi

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT" && sha256sum ./* > SHA256SUMS)
else
  (cd "$OUT" && shasum -a 256 ./* > SHA256SUMS)
fi

echo "artifacts in ${OUT}/:"
ls -1 "$OUT"
