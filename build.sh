#!/usr/bin/env bash
# 交叉编译全部 QuickRelay 产物并写出 SHA256SUMS。
# 可复现构建：-trimpath、固定模块依赖、无 cgo。
#
# 用法:
#   ./build.sh [--server-url https://relay.example.com] [--deploytag demo]
#
# --server-url 通过 -ldflags 烧录进 host 二进制。发布构建必须传；
# 不传时 host 启动会拒绝运行，直到用地址重新构建。
# --deploytag 追加到每个产物文件名，便于部署钉住具体构建。
#
# OUT 覆盖输出目录（默认 dist）。删除任何东西之前先解析并校验：空值、
# /、$HOME、仓库根、.git 或仓库外路径一律拒绝；仓库内已存在的目录只接受
# 专用产物目录名（dist*、out*、artifacts*、release*）且其中不得含 git
# 跟踪的文件。尚不存在的路径直接新建，不需要名称检查。
# 示例：
#   OUT=dist ./build.sh --server-url https://relay.example.com --deploytag demo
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
      sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d'
      exit 0
      ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "build.sh: 需要 python3（用于 OUT 路径校验、版本资源与 manifest 校验）" >&2
  exit 1
fi

# OUT comes from the environment, so it is resolved and validated before the
# rm -rf below: it must stay inside this repository and may not be the repo
# root, HOME, the filesystem root or the .git directory (symlinks are resolved
# first, so a link inside the repo cannot smuggle OUT out of the tree).
REPO_ROOT="$(pwd -P)"
refuse_out() {
  echo "build.sh: 拒绝 OUT=${OUT}：$1" >&2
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
[ -n "$OUT" ] || refuse_out "OUT 不能为空"
OUT_ABS="$(resolve_out_dir "$OUT" "$REPO_ROOT")"
[ "$OUT_ABS" != "$HOME_ABS" ] || refuse_out "解析到主目录（${HOME_ABS}）"
case "$OUT_ABS" in
  /) refuse_out "解析到文件系统根目录" ;;
  "$REPO_ROOT") refuse_out "解析到仓库根目录" ;;
  "$REPO_ROOT"/.git|"$REPO_ROOT"/.git/*) refuse_out "解析到仓库的 .git 目录内" ;;
  "$REPO_ROOT"/*) ;;
  *) refuse_out "解析到仓库之外（${OUT_ABS}）；OUT 必须位于 ${REPO_ROOT} 内" ;;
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
      refuse_out "${OUT} 已存在但不是专用产物目录（dist*、out*、artifacts*、release*）；OUT 不能指向源码树"
      ;;
  esac
  if command -v git >/dev/null 2>&1 && git rev-parse --git-dir >/dev/null 2>&1; then
    if [ -n "$(git ls-files -- "$OUT")" ]; then
      refuse_out "${OUT} 含有 git 跟踪的文件，拒绝删除已入库内容"
    fi
  fi
fi

if [ -z "$SERVER_URL" ]; then
  echo "警告：未烧录 --server-url，host 二进制会拒绝启动" >&2
fi

export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
# 内嵌的 python 会打印中文；Windows 管道默认 ANSI 代码页，统一按 UTF-8 输出。
export PYTHONIOENCODING=utf-8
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
    echo "build.sh: 需要 goversioninfo 生成 Windows manifest 与版本资源；请安装 github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION} 后重试" >&2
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
    raise SystemExit(f"版本号必须以 MAJOR.MINOR.PATCH 开头（不带前缀 v）：{raw!r}")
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
echo "版本信息：${VERSIONINFO_CHECK}"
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
  echo "构建 ${name}（${goos}/${goarch}）"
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
# (build/check_version.py) parses the VS_VERSION_INFO tree inside the
# RT_VERSION resource and requires the FileVersion and ProductVersion string
# entries to equal RAW_VERSION: a whole-file UTF-16LE scan would also accept a
# decoy copy in another resource or a string literal.
WINDOWS_HOST="${OUT}/host_windows_amd64${suffix}.exe"
if [ -f "$WINDOWS_HOST" ]; then
  python3 build/check_manifest.py "$WINDOWS_HOST"
  python3 build/check_version.py "$WINDOWS_HOST" "$VERSIONINFO_CHECK"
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
      echo "服务端地址烧录校验失败：得到 '$printed'，期望 '$SERVER_URL'" >&2
      exit 1
    fi
  fi
fi

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT" && sha256sum ./* > SHA256SUMS)
else
  (cd "$OUT" && shasum -a 256 ./* > SHA256SUMS)
fi

echo "产物目录 ${OUT}/："
ls -1 "$OUT"
