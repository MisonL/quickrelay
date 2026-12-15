#!/usr/bin/env bash
# Cross-compile every QuickRelay artifact and write SHA256SUMS.
# Reproducible: -trimpath, fixed module graph, no cgo.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${VERSION:-0.0.1}"
OUT="${OUT:-dist}"
export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
export PATH="$(go env GOPATH)/bin:$PATH"

GOVERSIONINFO_VERSION=v1.4.0
if ! command -v goversioninfo >/dev/null 2>&1; then
  go install "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION}"
fi

rm -rf "$OUT"
mkdir -p "$OUT"

SYSO="cmd/host/versioninfo_windows_amd64.syso"
trap 'rm -f "$SYSO"' EXIT

goversioninfo -64 -o "$SYSO" -manifest build/windows-manifest.xml build/versioninfo_windows.json

LDFLAGS="-s -w -X github.com/MisonL/quickrelay/internal/host.Version=${VERSION}"

build() {
  local goos="$1" goarch="$2" pkg="$3" name="$4"
  echo "building ${name} (${goos}/${goarch})"
  GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "${OUT}/${name}" "$pkg"
}

build windows amd64 ./cmd/host  host_windows_amd64.exe
build darwin  arm64 ./cmd/host  host_darwin_arm64
build darwin  amd64 ./cmd/host  host_darwin_amd64
build linux   amd64 ./cmd/host  host_linux_amd64
build linux   arm64 ./cmd/host  host_linux_arm64

build windows amd64 ./cmd/agent agent_windows_amd64.exe
build darwin  arm64 ./cmd/agent agent_darwin_arm64
build darwin  amd64 ./cmd/agent agent_darwin_amd64
build linux   amd64 ./cmd/agent agent_linux_amd64
build linux   arm64 ./cmd/agent agent_linux_arm64

build linux amd64 ./cmd/server server_linux_amd64

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT" && sha256sum * > SHA256SUMS)
else
  (cd "$OUT" && shasum -a 256 * > SHA256SUMS)
fi

echo "artifacts in ${OUT}/:"
ls -1 "$OUT"
