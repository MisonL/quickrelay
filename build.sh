#!/usr/bin/env bash
# 交叉编译全部 QuickRelay 产物并写出 SHA256SUMS 与属性清单
# ARTIFACT_PROPERTIES.json（Windows 产物版本资源字段，从产物本体读回）。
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
# /、$HOME、仓库根、.git 或仓库外路径一律拒绝；已存在的 OUT 必须是目录，
# 指向普通文件时直接拒绝（不删那个文件，也不建同名目录）；仓库内已存在的
# 目录只接受专用产物目录名（dist*、out*、artifacts*、release*）且其中不得
# 含 git 跟踪的文件。尚不存在的路径直接新建，不需要名称检查。
#
# 并发锁：同一工作区的构建串行执行，锁文件在
# $HOME/.cache/quickrelay-build/quickrelay-build-<uid>-<仓库真实路径摘要>.lock。
# HOME 是 build.sh 的硬前置，并由 bash 在任何 python3 调用之前判定：必须是
# 非空的绝对路径、是已存在且进得去的目录，解析后不得是文件系统根目录、不得
# 落在工作区之内。（解释器不能当这个证人：Apple 命令行工具里的 python3 会在
# 启动时把缺失的 HOME 建出来，先问它就是自己造证据。）
# 锁目录链上任一已存在组件不得是符号链接。已存在的锁目录还要求属主是当前用户，
# 且不带同组或其他用户的可写位（makedirs 不会改写已存在目录的权限）；新建出来的
# 目录不得宽于 0700。加锁时沿链逐级以拒绝符号链接的方式打开目录，锁文件只在那
# 个目录里创建，链上某一级在加锁时不是可打开的目录同样拒绝。
# 任一条不满足就报「并发锁锚点不可用」或「无法打开并发锁文件」并以非 0 退出，
# 既不退回临时目录，也不在无锁状态下构建。
# 锁按 HOME 定位：同一用户、同一 HOME 下争同一把锁，HOME 被改写成别的目录时
# 锁也跟着换；能改写 HOME 内容的进程仍可能把锁搬到别处，见
# docs/known-limitations.md。
# 示例：
#   OUT=dist ./build.sh --server-url https://relay.example.com --deploytag demo
set -euo pipefail
# Resolve the script to an absolute path before changing directory: build.sh
# may be invoked through a relative path from another directory (`bash
# repo/build.sh`, `bash ../build.sh`), and both --help and the lock re-exec
# need a path that still resolves after the cd below.
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
cd "$(dirname "$SCRIPT_PATH")"

VERSION="${VERSION:-0.0.1}"
# Keep the original arguments for the lock re-exec below: the parsing loop
# shifts the positional parameters away.
ORIGINAL_ARGS=("$@")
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
      sed -n '2,/^set -euo pipefail/p' "$SCRIPT_PATH" | sed '$d'
      exit 0
      ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "build.sh: 需要 python3（用于 OUT 路径校验、版本资源与 manifest 校验）" >&2
  exit 1
fi
# The embedded python prints Chinese for every refusal below it, and a Windows
# console outside a UTF-8 code page turns that into \uXXXX escapes: the encoding
# has to be fixed before the first python3 call, because the OUT check, the HOME
# check and the lock refusal all run earlier than the build phase.
export PYTHONIOENCODING=utf-8

# OUT comes from the environment, so it is resolved and validated before the
# rm -rf below: it must stay inside this repository and may not be the repo
# root, HOME, the filesystem root or the .git directory (symlinks are resolved
# first, so a link inside the repo cannot smuggle OUT out of the tree).
REPO_ROOT="$(pwd -P)"

# The anchor refusal wording lives here once, exported for the python blocks: the
# bash pre-check below and every python refuse() call read the same two variables,
# so a reworded prefix cannot land on one side only (same rule as LOCK_FCTL_MSG).
export LOCK_ANCHOR_PREFIX='build.sh: 并发锁锚点不可用：'
export LOCK_ANCHOR_SUFFIX='；不退回临时目录、也不在无锁状态下继续构建'
refuse_anchor() {
  printf '%s%s%s\n' "$LOCK_ANCHOR_PREFIX" "$1" "$LOCK_ANCHOR_SUFFIX" >&2
  exit 1
}

# Every HOME condition bash can judge is judged here, before the first python3 call,
# because the interpreter is not a neutral witness: Apple's CommandLineTools python3
# creates $HOME/Library/Caches/com.apple.python while it starts up (verified with
# `env HOME=<missing> /usr/bin/python3 -c 'print(1)'`, which leaves that tree behind),
# so asking an interpreter "does HOME exist?" can be answered yes by the interpreter
# that just made it - and with a relative HOME that tree lands inside the worktree.
# Judged in bash, the anchor check also stops depending on which python3 happens to
# lead PATH, and on Git Bash it now runs ahead of the fcntl probe.
[ -n "${HOME:-}" ] || refuse_anchor "HOME 未设置或为空"
case "$HOME" in
  /*) ;;
  *) refuse_anchor "HOME（${HOME}）不是绝对路径，锚点会随调用目录漂移" ;;
esac
[ -d "$HOME" ] || refuse_anchor "HOME（${HOME}）不是已存在的目录"
HOME_ABS="$(cd "$HOME" 2>/dev/null && pwd -P)" || HOME_ABS=""
if [ -z "$HOME_ABS" ]; then
  refuse_anchor "无法解析 HOME（${HOME}）的真实路径；这个目录存在但进不去，请恢复它的可进入权限，或把 HOME 指向一个可用的目录"
fi
[ "$HOME_ABS" != "/" ] || refuse_anchor "HOME（${HOME}）解析到文件系统根目录"
case "$HOME_ABS" in
  "$REPO_ROOT"|"$REPO_ROOT"/*)
    refuse_anchor "HOME（${HOME}）解析到工作区（${REPO_ROOT}）之内" ;;
esac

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
# OUT=internal would wipe real source trees inside the repository. The name
# allowlist alone is not enough, because it only looks at the last path segment:
# a hand-planted plain file named dist passes it and rm -rf would delete that
# file, then mkdir -p would put a directory where the user's file was. So an
# existing path must also be a directory. A path that does not exist yet is
# created fresh and needs no name check. ($OUT is the realpath of the requested
# path, so a symlink cannot hide behind this test: it was resolved above, and a
# link pointing outside the tree or at the repo root is refused there.)
if [ -e "$OUT" ]; then
  if [ ! -d "$OUT" ]; then
    refuse_out "${OUT} 已存在但不是目录；不会删掉这个文件再建同名目录，请把 OUT 改指向一个目录；这个文件里有什么脚本没有读过，删不删请自己确认"
  fi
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

# The Windows artifacts get their resources from syso files that go build only
# picks up under fixed names inside cmd/host and cmd/agent, so concurrent runs
# in one worktree would share those paths: one run's goversioninfo overwrites
# the other's version resource and either EXIT trap deletes the syso the other
# run still needs. A go build overlay cannot inject a .syso (Go reads syso files
# straight from disk), so the runs are serialized instead: an exclusive flock
# on a lock file outside the worktree is held until the script exits.
# The second run waits for the first (a message says why), then proceeds; the
# lock disappears with the process even after a kill -9.
#
# The lock lives under "$HOME/.cache/quickrelay-build", named from the uid and a
# digest of this worktree's real root. HOME is the anchor because it does not
# drift the way TMPDIR does: while the lock path was derived from the temp dir,
# two runs of one worktree with different TMPDIR values resolved to two
# different lock files and did not exclude each other at all, which is the
# collision this lock exists to prevent. The same stability has a boundary worth
# stating exactly: the anchor is one per user and per HOME, so runs contend for one
# lock while they share a HOME, and a run whose HOME points somewhere else moves
# the lock with it. prepare_lock_path below is the only
# place that computes the path, so the lock the re-exec acquires and the lock the
# inherited descriptor is proved against are the same file by construction.
# An unusable anchor stops the build with the reason instead of moving the lock
# somewhere else: a temp-directory fallback would reopen the drift, and
# continuing without a lock would break the guarantee stated above. The anchor is
# per user, so two different users building the same worktree are still not
# excluded; a system-wide lock file would need a privileged or world-writable
# directory that another user could pre-create and hold, so it is not used.
# POSIX only: the lock uses Python fcntl, which the Python found under Git Bash
# on Windows lacks; the block fails there with a clear message instead of
# running unlocked.
#
# The re-exec passes the inherited lock descriptor in _QUICKRELAY_BUILD_LOCK_FD.
# That value is not trusted by itself: before skipping the lock, the inherited
# descriptor must point at this worktree's lock file's inode, a fresh
# descriptor must conflict with it (BlockingIOError), and the inherited
# descriptor must itself still own the exclusive lock. A preset environment
# value that fails the proof is discarded and the normal locking path runs, so
# serialization cannot be turned off from the environment.
#
# prepare_lock_path is the single source of the lock path. It validates the
# anchor, creates the (private) lock directory, and prints the path; it never
# picks a different place when HOME cannot be used.
#
# The anchor only means something if the path it produces really is under HOME:
#   - HOME must be absolute. A relative HOME is resolved against the caller's
#     working directory, so the anchor would move with every invocation and, with
#     the script's own cd above, would land the lock inside the worktree.
#   - HOME must not resolve into the worktree. The lock exists to sit outside the
#     tree it protects; an anchor inside it also means a build of a checkout can
#     delete or block another checkout's files.
#   - No component of the lock directory may be a symlink, and the created
#     directory must still resolve to itself. Otherwise a planted link moves the
#     lock outside HOME while the computed path still reads as HOME, and the
#     run serializes on a file nobody is sharing.
# fcntl is probed before anything is created: on a Python without it (Git Bash)
# the run must stop without leaving a half-made lock directory behind.
#
# One definition of the missing-fcntl refusal. The python blocks below run in
# separate processes and cannot share a constant, so the text lives here and is
# exported: a second literal would be a second place to update, and the wording is
# registered verbatim in docs/i18n.md.
LOCK_FCTL_MSG="build.sh: 并发锁需要 POSIX 环境下的 python3（fcntl 不可用；Windows Git Bash 的 Python 没有 fcntl）"
export LOCK_FCTL_MSG

prepare_lock_path() {
  python3 - "$SCRIPT_PATH" <<'PY'
import hashlib
import os
import stat
import sys

_ANCHOR_PREFIX = os.environ["LOCK_ANCHOR_PREFIX"]
_ANCHOR_SUFFIX = os.environ["LOCK_ANCHOR_SUFFIX"]

def refuse(reason):
    print(_ANCHOR_PREFIX + reason + _ANCHOR_SUFFIX, file=sys.stderr)
    sys.exit(1)

try:
    import fcntl
except ImportError:
    # Probed before anything is created, so a python3 without fcntl (Git Bash)
    # stops here instead of leaving a half-made lock directory behind.
    print(os.environ["LOCK_FCTL_MSG"], file=sys.stderr)
    sys.exit(2)

# The HOME shape - set, absolute, existing, entering it, not the filesystem root,
# not inside the worktree - is judged in bash above, before this interpreter runs at
# all: an interpreter that creates $HOME on startup cannot be the witness that HOME
# was missing. What is left here is only what needs python: the chain under HOME and
# the directory this run is about to make.
home = os.path.realpath(os.environ["HOME"])

script = os.path.realpath(sys.argv[1])
root = os.path.dirname(script)

lock_dir = os.path.join(home, ".cache", "quickrelay-build")
step = home
for part in (".cache", "quickrelay-build"):
    step = os.path.join(step, part)
    if os.path.islink(step):
        refuse(f"{step} 是符号链接，锁目录必须完全建在 HOME 之内；要把锁放到别的卷，请把 HOME 指向那个卷上的真实目录，或把这一级换回 HOME 下的真实目录")
try:
    existed_before = os.path.lexists(lock_dir)
    os.makedirs(lock_dir, mode=0o700, exist_ok=True)
except OSError as exc:
    refuse(f"无法创建锁目录 {lock_dir}（{exc.strerror or exc}）")
# makedirs does not apply a mode to a directory that was already there, so the
# 0700 above only holds for a directory this run created. A lock directory that
# somebody else can write to is not usable: its owner can swap the lock file (or
# the directory) underneath us, and two builds then flock two different inodes
# while believing they hold the same lock. Check what is really in place.
try:
    dir_info = os.lstat(lock_dir)
except OSError as exc:
    refuse(f"无法检查锁目录 {lock_dir}（{exc.strerror or exc}）")
geteuid = getattr(os, "geteuid", None)
if geteuid is not None and dir_info.st_uid != geteuid():
    refuse(f"锁目录 {lock_dir} 的属主是 uid {dir_info.st_uid}，不是当前用户（uid {geteuid()}）；请改用自己拥有的 HOME，或删除该目录让脚本重建")
mode = stat.S_IMODE(dir_info.st_mode)
if mode & 0o022:
    refuse(f"锁目录 {lock_dir} 的权限是 {oct(mode)}，同组或其他用户可以写入；请先 chmod 700 {lock_dir}（或删掉它让脚本重建）再重跑")
if not existed_before and mode & ~0o700:
    # umask can only narrow what makedirs asks for, so a wider mode here means the
    # directory this run made is not the private one it promised to make.
    refuse(f"新建的锁目录 {lock_dir} 权限是 {oct(mode)}，比承诺的 0700 更宽；请删掉该目录后重跑")
resolved_lock_dir = os.path.realpath(lock_dir)
if resolved_lock_dir != lock_dir:
    # Belt and braces for a link swapped in after the sweep above. The claim is
    # only what this condition proves: the path no longer resolves to itself. home
    # was realpath'd already, so nothing here shows the lock left HOME.
    refuse(f"锁目录 {lock_dir} 实际解析到 {resolved_lock_dir}，与预期路径不一致")

uid = getattr(os, "getuid", lambda: 0)()
digest = hashlib.sha256(root.encode("utf-8", "surrogateescape")).hexdigest()[:16]
print(os.path.join(lock_dir, f"quickrelay-build-{uid}-{digest}.lock"))
PY
}

acquire_lock_and_reexec() {
  exec python3 - "$SCRIPT_PATH" "$LOCK_PATH" "${ORIGINAL_ARGS[@]+"${ORIGINAL_ARGS[@]}"}" <<'PY'
import os
import sys

try:
    import fcntl
except ImportError:
    # Defensive only: prepare_lock_path already imported fcntl in this same
    # python3 before this function could be reached. Kept so an interpreter that
    # changes under the re-exec still fails with the shared refusal text instead
    # of an ImportError traceback.
    print(os.environ["LOCK_FCTL_MSG"], file=sys.stderr)
    sys.exit(2)
import errno
import stat

script = os.path.realpath(sys.argv[1])
lock_path = sys.argv[2]
script_args = sys.argv[3:]


def refuse_open(detail):
    print(f"build.sh: 无法打开并发锁文件 {lock_path}（{detail}）；不无锁构建，直接失败", file=sys.stderr)
    sys.exit(1)


nofollow = getattr(os, "O_NOFOLLOW", None)


class LockChainError(OSError):
    # Which component could not be opened, and why.
    def __init__(self, step, cause):
        super().__init__(cause.errno, cause.strerror, step)
        self.step = step


def open_verified_dir(path):
    # Open `path` from the root, one component at a time, refusing a symlink on
    # each. Walking (rather than opening the whole string with O_NOFOLLOW, which
    # only guards the last component) is what closes the window between
    # prepare_lock_path's checks and this open: whoever can rewrite HOME can
    # replace a component in between, and following that link would put the lock
    # in a directory the other process created and can empty. The descriptor this
    # returns is the directory the components really resolve to, so the lock file
    # can only be created inside it.
    fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    # Start the label at the root so a refused component reads as the path it is:
    # joining onto "" would drop the leading slash and print ".cache" for
    # /Users/me/.cache (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-4).
    walked = os.sep
    try:
        for part in path.split(os.sep):
            if not part:
                continue
            walked = os.path.join(walked, part)
            try:
                step_fd = os.open(part, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | (nofollow or 0), dir_fd=fd)
            except OSError as exc:
                raise LockChainError(walked, exc) from None
            os.close(fd)
            fd = step_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


# prepare_lock_path already refused a symlinked lock directory, and the file itself
# still has to be refused: following a link planted at the lock path would put the
# lock wherever that link points, which is the same escape one level deeper.
lock_dir = os.path.dirname(lock_path)
lock_name = os.path.basename(lock_path)
try:
    dir_fd = open_verified_dir(lock_dir)
except LockChainError as exc:
    refuse_open(f"锁目录链上的 {exc.step} 在加锁时不是可打开的目录（{exc.strerror or exc}）")
except OSError as exc:
    refuse_open(exc.strerror or exc)
if nofollow is None:
    try:
        seen = os.lstat(lock_name, dir_fd=dir_fd)
    except FileNotFoundError:
        seen = None
    except OSError as exc:
        os.close(dir_fd)
        refuse_open(exc.strerror or exc)
    if seen is not None and stat.S_ISLNK(seen.st_mode):
        os.close(dir_fd)
        refuse_open("该路径是符号链接")
try:
    flags = os.O_CREAT | os.O_RDWR
    if nofollow is not None:
        flags |= nofollow
    fd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
except OSError as exc:
    os.close(dir_fd)
    if exc.errno == errno.ELOOP:
        refuse_open("该路径是符号链接")
    refuse_open(exc.strerror or exc)
if nofollow is None:
    # No O_NOFOLLOW on this platform: confirm the descriptor really owns the file
    # at this path and not something a link resolved to.
    opened = os.fstat(fd)
    try:
        now = os.lstat(lock_name, dir_fd=dir_fd)
    except OSError as exc:
        os.close(fd)
        os.close(dir_fd)
        refuse_open(exc.strerror or exc)
    if stat.S_ISLNK(now.st_mode) or (opened.st_dev, opened.st_ino) != (now.st_dev, now.st_ino):
        os.close(fd)
        os.close(dir_fd)
        refuse_open("打开的文件与该路径不是同一个 inode（疑似符号链接）")
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("build.sh: 同一工作区已有另一个 build.sh 在运行，等待其完成…", file=sys.stderr, flush=True)
    fcntl.flock(fd, fcntl.LOCK_EX)
os.ftruncate(fd, 0)
os.write(fd, f"{os.getpid()}\n".encode())
# The lock lives on this open file description: keep it inheritable so it stays
# held through the re-exec'd script and every child until the process exits.
os.set_inheritable(fd, True)
# The verified directory descriptor is held until the lock is taken, then dropped:
# from here the lock is tied to the file descriptor, not to the path, so swapping a
# component afterwards cannot move it.
os.close(dir_fd)
env = dict(os.environ)
env["_QUICKRELAY_BUILD_LOCK_FD"] = str(fd)
os.execvpe("bash", ["bash", script, *script_args], env)
PY
}

# Taken once here and handed to both users below, so the acquisition and the
# inherited-descriptor proof cannot drift apart. The exit status is passed
# through as-is: the missing-fcntl refusal has its own code (2), and flattening
# it to 1 here would hide which POSIX prerequisite failed.
LOCK_PATH="$(prepare_lock_path)" || exit $?

if [ -n "${_QUICKRELAY_BUILD_LOCK_FD:-}" ]; then
  if python3 - "$LOCK_PATH" "${_QUICKRELAY_BUILD_LOCK_FD:-}" <<'PY'
import os
import sys

try:
    import fcntl
except ImportError:
    # Silent on purpose, and this is not a refusal: a non-zero exit from this
    # block means "the inherited value is not proved", so the script discards it
    # and runs the normal locking path below, which prints LOCK_FCTL_MSG once if
    # fcntl really is missing. Unreachable in practice: prepare_lock_path imported
    # fcntl in this same interpreter first.
    sys.exit(2)

lock_path = sys.argv[1]
nofollow = getattr(os, "O_NOFOLLOW", None)


class LockChainError(OSError):
    # Same shape as in acquire_lock_and_reexec: the two blocks run in separate
    # processes, so the walk is defined twice on purpose and both copies have to
    # move together.
    def __init__(self, step, cause):
        super().__init__(cause.errno, cause.strerror, step)
        self.step = step


def open_verified_dir(path):
    # Re-open the chain from the root without following a symlink in any component.
    # The inherited descriptor only proves something about an inode; it says nothing
    # about whether the path still reaches that inode through directories build.sh
    # would accept, and a component can be swapped after prepare_lock_path looked
    # (item 225 entry 5, review of 76b49ad6f63243d4bf86d890466f163b22aa2a47 (C3)).
    # Only the copy in acquire_lock_and_reexec prints a refusal from this walk: here a
    # failure means "the inherited value is not proved", so the caller exits 1 without
    # a message and the normal locking path below produces the visible refusal. The
    # walked label is kept identical in both copies so they stay recognisably the same
    # walk (review of 0ea148b9414164d64463141fafd14f1463109a0b, T2).
    fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    # Start the label at the root so a refused component reads as the path it is:
    # joining onto "" would drop the leading slash and print ".cache" for
    # /Users/me/.cache (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-4).
    walked = os.sep
    try:
        for part in path.split(os.sep):
            if not part:
                continue
            walked = os.path.join(walked, part)
            try:
                step_fd = os.open(part, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | (nofollow or 0), dir_fd=fd)
            except OSError as exc:
                raise LockChainError(walked, exc) from None
            os.close(fd)
            fd = step_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


try:
    fd = int(sys.argv[2])
    held = os.fstat(fd)
    dir_fd = open_verified_dir(os.path.dirname(lock_path))
except (ValueError, OSError, OverflowError):
    sys.exit(1)
lock_name = os.path.basename(lock_path)
try:
    # lstat through that descriptor, not stat on the string this process was handed:
    # the proof must be about this exact path right now. A lock file swapped for a
    # link, or a chain component swapped for one, fails here instead of being
    # accepted because the target happens to match the inherited descriptor.
    try:
        current = os.lstat(lock_name, dir_fd=dir_fd)
    except OSError:
        sys.exit(1)
    if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
        sys.exit(1)
    # Re-locking the same open file description succeeds for the holder and fails
    # for a bystander that merely points at the lock file.
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(1)
    # A fresh descriptor for the same path must conflict: someone (this fd) holds
    # the exclusive lock. Taking it instead means the inherited fd owns nothing.
    try:
        probe = os.open(lock_name, os.O_RDWR | (nofollow or 0), dir_fd=dir_fd)
    except OSError:
        # Cannot prove out against this path, so the inherited value is discarded and
        # the normal locking path runs; it refuses a symlinked lock file explicitly.
        sys.exit(1)
    try:
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit(0)
        fcntl.flock(probe, fcntl.LOCK_UN)
        sys.exit(1)
    finally:
        os.close(probe)
finally:
    os.close(dir_fd)
PY
  then
    :
  else
    unset _QUICKRELAY_BUILD_LOCK_FD
    acquire_lock_and_reexec
  fi
else
  acquire_lock_and_reexec
fi
unset _QUICKRELAY_BUILD_LOCK_FD _QUICKRELAY_BUILD_LOCKED

if [ -z "$SERVER_URL" ]; then
  echo "警告：未烧录 --server-url，host 二进制会拒绝启动" >&2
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

# 两个 Windows 产物都带完整版本资源属性（IP-Guard 按安装包属性匹配加白的
# 依据，item 195 决策 9/10）：规范与渲染在 build/artifact_props.py，构建后由
# build/check_properties.py 逐字段核对产物本体，属性清单由
# build/artifact_manifest.py 从产物读回。host 另外嵌入 requireAdministrator
# manifest；agent 不嵌 manifest，维持无提权要求。
SYSO_HOST="cmd/host/versioninfo_windows_amd64.syso"
SYSO_AGENT="cmd/agent/versioninfo_windows_amd64.syso"
# Keep the X's at the end: BSD/macOS mktemp does not randomize a template with
# a suffix after XXXXXX, so a second run (or a concurrent one) would hit the
# same literal path and fail with "File exists".
VERSIONINFO_TMP_HOST="$(mktemp "${TMPDIR:-/tmp}/quickrelay-versioninfo-host.XXXXXX")"
VERSIONINFO_TMP_AGENT="$(mktemp "${TMPDIR:-/tmp}/quickrelay-versioninfo-agent.XXXXXX")"
trap 'rm -f "$SYSO_HOST" "$SYSO_AGENT" "$VERSIONINFO_TMP_HOST" "$VERSIONINFO_TMP_AGENT"' EXIT

# The Windows version resources (and the host manifest) are required;
# goversioninfo cannot be skipped, so a missing or uninstallable tool fails
# here with the real cause instead of a later manifest check.
if ! command -v goversioninfo >/dev/null 2>&1; then
  if ! go install "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION}"; then
    echo "build.sh: 需要 goversioninfo 生成 Windows manifest 与版本资源；请安装 github.com/josephspurrier/goversioninfo/cmd/goversioninfo@${GOVERSIONINFO_VERSION} 后重试" >&2
    exit 1
  fi
fi

# The version resources are generated from RAW_VERSION instead of the fixed
# numbers in the templates. The checked-in templates (build/versioninfo.json
# for host, build/versioninfo.agent.json for agent) stay the spec; the
# generated copies are temporary and never committed. gen_versioninfo.py
# validates the version format and the templates before writing either.
python3 build/gen_versioninfo.py build/versioninfo.json "$RAW_VERSION" "$VERSIONINFO_TMP_HOST" >/dev/null
python3 build/gen_versioninfo.py build/versioninfo.agent.json "$RAW_VERSION" "$VERSIONINFO_TMP_AGENT" >/dev/null
VERSIONINFO_CHECK="$RAW_VERSION"
echo "版本信息：${VERSIONINFO_CHECK}"
goversioninfo -64 -o "$SYSO_HOST" -manifest build/windows-manifest.xml "$VERSIONINFO_TMP_HOST"
goversioninfo -64 -o "$SYSO_AGENT" "$VERSIONINFO_TMP_AGENT"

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
# (or an asInvoker manifest next to it) would pass it. The agent embeds no
# manifest at all, so its artifact is checked with --no-manifest: any
# RT_MANIFEST resource fails the build, which catches a goversioninfo call that
# accidentally wires the host manifest into the agent. The version check
# (build/check_version.py) parses the VS_VERSION_INFO tree inside the
# RT_VERSION resource and requires the FileVersion and ProductVersion string
# entries to equal RAW_VERSION: a whole-file UTF-16LE scan would also accept a
# decoy copy in another resource or a string literal. The property check
# (build/check_properties.py) then compares the FULL agreed field set of both
# Windows artifacts against the role template: IP-Guard whitelists by these
# properties, so a drifted OriginalFilename, a missing Comments or an unagreed
# extra field must fail the gate, not just survive into the release manifest.
WINDOWS_HOST="${OUT}/host_windows_amd64${suffix}.exe"
WINDOWS_AGENT="${OUT}/agent_windows_amd64${suffix}.exe"
if [ -f "$WINDOWS_HOST" ]; then
  python3 build/check_manifest.py "$WINDOWS_HOST"
  python3 build/check_version.py "$WINDOWS_HOST" "$VERSIONINFO_CHECK"
  python3 build/check_properties.py "$WINDOWS_HOST" build/versioninfo.json "$VERSIONINFO_CHECK"
fi
if [ -f "$WINDOWS_AGENT" ]; then
  python3 build/check_manifest.py --no-manifest "$WINDOWS_AGENT"
  python3 build/check_properties.py "$WINDOWS_AGENT" build/versioninfo.agent.json "$VERSIONINFO_CHECK"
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

# 属性清单从产物本体解析读回（非模板回显）：每个产物的文件名、大小、SHA256
# 与版本资源字段，和 SHA256SUMS 一起供每版核对/更新 IP-Guard 匹配规则。
python3 build/artifact_manifest.py "${OUT}/ARTIFACT_PROPERTIES.json" "${OUT}"/*

echo "产物目录 ${OUT}/："
ls -1 "$OUT"
