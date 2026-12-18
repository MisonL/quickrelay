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
#
# OUT overrides the output directory (default dist). It is resolved and
# validated before any deletion: an empty value, /, $HOME, the repo root, .git
# or any path outside the tree is refused, and an existing in-repo directory is
# only accepted when its name is a dedicated artifact directory (dist*, out*,
# artifacts*, release*) that holds no files tracked by git. A path that does
# not exist yet is created fresh and needs no name check.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${VERSION:-0.0.1}"
# OUT is kept exactly as given so an explicitly empty OUT is rejected below
# instead of silently falling back to dist.
OUT="${OUT-dist}"
SERVER_URL="${QUICKRELAY_SERVER_URL:-}"
DEPLOYTAG="${QUICKRELAY_DEPLOYTAG:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --deploytag) DEPLOYTAG="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "build.sh: python3 is required (OUT path validation, version resource and manifest check)" >&2
  exit 1
fi

# OUT comes from the environment, so it is resolved and validated before the
# rm -rf below: it must stay inside this repository and may not be the repo
# root, HOME, the filesystem root or the .git directory (symlinks are resolved
# first, so a link inside the repo cannot smuggle OUT out of the tree).
REPO_ROOT="$(pwd -P)"
refuse_out() {
  echo "build.sh: refusing OUT=${OUT}: $1" >&2
  exit 1
}
resolve_out_dir() {
  OUT_RAW="$1" REPO="$2" python3 - <<'PY'
import os
raw = os.environ["OUT_RAW"]
repo = os.environ["REPO"]
# os.path.join returns raw unchanged when it is absolute.
print(os.path.realpath(os.path.join(repo, raw)))
PY
}
HOME_ABS="$(python3 -c 'import os; print(os.path.realpath(os.path.expanduser("~")))')"
[ -n "$OUT" ] || refuse_out "OUT must not be empty"
OUT_ABS="$(resolve_out_dir "$OUT" "$REPO_ROOT")"
[ "$OUT_ABS" != "$HOME_ABS" ] || refuse_out "resolves to the home directory (${HOME_ABS})"
case "$OUT_ABS" in
  /) refuse_out "resolves to the filesystem root" ;;
  "$REPO_ROOT") refuse_out "resolves to the repository root" ;;
  "$REPO_ROOT"/.git|"$REPO_ROOT"/.git/*) refuse_out "resolves into the repository's .git directory" ;;
  "$REPO_ROOT"/*) ;;
  *) refuse_out "resolves outside the repository (${OUT_ABS}); OUT must stay inside ${REPO_ROOT}" ;;
esac
OUT="$OUT_ABS"

# An OUT that already exists is deleted by the rm -rf below, so an existing
# directory must be a dedicated artifact directory: a dist*/out*/artifacts*/
# release* name that holds no files tracked by git. Otherwise OUT=cmd or
# OUT=internal would wipe real source trees inside the repository. A path that
# does not exist yet is created fresh and needs no name check.
if [ -e "$OUT" ]; then
  case "${OUT##*/}" in
    dist | dist-* | out | out-* | artifacts | artifacts-* | release | release-*) ;;
    *)
      refuse_out "${OUT} already exists but is not a dedicated artifact directory (dist*, out*, artifacts*, release*); OUT may not name a source tree"
      ;;
  esac
  if command -v git >/dev/null 2>&1 && git rev-parse --git-dir >/dev/null 2>&1; then
    if [ -n "$(git ls-files -- "$OUT")" ]; then
      refuse_out "${OUT} contains files tracked by git; refusing to delete checked-in content"
    fi
  fi
fi

if [ -z "$SERVER_URL" ]; then
  echo "warning: no --server-url baked; the host binary will refuse to start" >&2
fi

export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
export PATH="$(go env GOPATH)/bin:$PATH"

GOVERSIONINFO_VERSION=v1.4.0
rm -rf -- "$OUT"
mkdir -p -- "$OUT"

# RAW_VERSION is the version without a leading "v" (git tags are vX.Y.Z). The
# Windows version resource and the -ldflags host.Version both use it so the
# exe metadata and the reported version agree. release.yml already strips the
# tag prefix; this also normalizes a direct `--version v1.2.3`.
RAW_VERSION="${VERSION#v}"

SYSO="cmd/host/versioninfo_windows_amd64.syso"
# Keep the X's at the end: BSD/macOS mktemp does not randomize a template with
# a suffix after XXXXXX, so a second run (or a concurrent one) would hit the
# same literal path and fail with "File exists".
VERSIONINFO_TMP="$(mktemp "${TMPDIR:-/tmp}/quickrelay-versioninfo.XXXXXX")"
trap 'rm -f "$SYSO" "$VERSIONINFO_TMP"' EXIT

# The Windows manifest and version resource are required for the Windows host
# artifact; goversioninfo cannot be skipped, so a missing or uninstallable
# tool fails here with the real cause instead of a later manifest check.
if ! command -v goversioninfo >/dev/null 2>&1; then
  if ! go install "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION}"; then
    echo "build.sh: goversioninfo is required to generate the Windows manifest and version resource; install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION} and retry" >&2
    exit 1
  fi
fi

# The version resource is generated from RAW_VERSION instead of the fixed
# numbers in build/versioninfo.json. The checked-in file stays the template;
# the generated copy is temporary and never committed.
VERSIONINFO_CHECK="$(python3 - "$RAW_VERSION" build/versioninfo.json "$VERSIONINFO_TMP" <<'PY'
import json, re, sys
raw, template, out = sys.argv[1], sys.argv[2], sys.argv[3]
m = re.match(r"^(\d+)\.(\d+)\.(\d+)", raw)
if not m:
    raise SystemExit(f"version must start with MAJOR.MINOR.PATCH (no leading v): {raw!r}")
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

LDFLAGS="-s -w -X github.com/MisonL/quickrelay/internal/host.Version=${RAW_VERSION}"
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

# Verify the Windows UAC manifest and version resource. The manifest is checked
# by walking the PE resource directory (build/check_manifest.py) and parsing
# each embedded RT_MANIFEST as XML: the requestedExecutionLevel must be exactly
# requireAdministrator with uiAccess="false" and no asInvoker may be declared.
# A substring scan is not enough: "requireAdministrator" anywhere in the binary
# (or an asInvoker manifest next to it) would pass it. The version check
# requires the exact RAW_VERSION string in UTF-16LE (an ASCII hit would only
# prove -ldflags, not the resource).
WINDOWS_HOST="${OUT}/host_windows_amd64${suffix}.exe"
if [ -f "$WINDOWS_HOST" ]; then
  python3 build/check_manifest.py "$WINDOWS_HOST"
  python3 - "$WINDOWS_HOST" "$VERSIONINFO_CHECK" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()
if len(sys.argv) < 3 or not sys.argv[2]:
    raise SystemExit(f"version check failed: no expected version for {sys.argv[1]}")
version = sys.argv[2]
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
