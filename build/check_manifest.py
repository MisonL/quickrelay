#!/usr/bin/env python3
"""Verify the UAC manifest embedded in a Windows PE artifact.

build.sh runs this on the cross-compiled Windows host. A substring search over
the binary is not enough: it passes whenever the string "requireAdministrator"
appears anywhere (an old resource, a Go string literal), it cannot tell that the
string sits inside a requestedExecutionLevel element, and it misses an asInvoker
level declared next to it. This reads the PE resource directory instead, takes
every RT_MANIFEST resource, parses it as XML and requires the elevation level to
be exactly requireAdministrator with uiAccess=false.

With --no-manifest the check inverts for the agent artifact: the agent embeds
only its version resource and no manifest at all, so the file must carry no
RT_MANIFEST resource. A manifest that requests elevation (or any manifest
whatsoever) fails: that is the mis-wiring this mode exists to catch. The
resource directory itself still has to be walkable; a PE that cannot be walked
fails closed rather than counting as "no manifest".

Usage: check_manifest.py [--no-manifest] <file.exe> [...]
Exits non-zero with a one-line reason when a file fails.
"""

import sys
import xml.etree.ElementTree as ET

from pe_resources import ResourceError, parse_pe, resources_of_type

RT_MANIFEST = 24

FORBIDDEN_LEVELS = ("asInvoker", "highestAvailable")

ASM_V1 = "urn:schemas-microsoft-com:asm.v1"
ASM_V3 = "urn:schemas-microsoft-com:asm.v3"
# The only accepted location for the elevation request: the manifest root is
# <assembly> in the asm.v1 namespace, and trustInfo/security/
# requestedPrivileges/requestedExecutionLevel all live in asm.v3.
EXECUTION_PATH = (
    ("assembly", ASM_V1),
    ("trustInfo", ASM_V3),
    ("security", ASM_V3),
    ("requestedPrivileges", ASM_V3),
    ("requestedExecutionLevel", ASM_V3),
)


class ManifestError(Exception):
    """A file that cannot be shown to require administrator."""


def decode_manifest(raw):
    try:
        return ET.fromstring(raw), raw.decode("utf-8", "replace")
    except ET.ParseError:
        pass
    for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        try:
            return ET.fromstring(text.encode("utf-8")), text
        except ET.ParseError:
            continue
    raise ManifestError("内嵌 manifest 不是可解析的 XML")


def split_tag(tag):
    """Return (namespace, local_name) for an ElementTree Clark-notation tag."""
    if tag.startswith("{"):
        ns, _, local = tag[1:].partition("}")
        return ns, local
    return "", tag


def on_execution_path(el, parents):
    """True when el sits at the exact assembly/trustInfo/security/
    requestedPrivileges/requestedExecutionLevel path with the asm v1/v3
    namespaces; local-name matching alone would accept a decoy level placed
    anywhere in the document."""
    chain = []
    node = el
    while node is not None:
        chain.append(node)
        node = parents.get(node)
    chain.reverse()
    if len(chain) != len(EXECUTION_PATH):
        return False
    for node, (want_local, want_ns) in zip(chain, EXECUTION_PATH):
        ns, local = split_tag(node.tag)
        if local != want_local or ns != want_ns:
            return False
    return True


def check_manifest(raw, index):
    root, text = decode_manifest(raw)
    parents = {}
    for parent in root.iter():
        for child in parent:
            parents[child] = parent
    candidates = [el for el in root.iter() if split_tag(el.tag)[1] == "requestedExecutionLevel"]
    levels = [el for el in candidates if on_execution_path(el, parents)]
    if not levels:
        if candidates:
            raise ManifestError(
                f"manifest 资源 {index} 在 {ASM_V3} 命名空间下没有位于 "
                "assembly/trustInfo/security/requestedPrivileges 路径上的 "
                "requestedExecutionLevel；在该路径之外发现了一个"
            )
        raise ManifestError(f"manifest 资源 {index} 缺少 requestedExecutionLevel 元素")
    for el in levels:
        level = el.get("level") or ""
        ui_access = el.get("uiAccess") or ""
        if level != "requireAdministrator" or ui_access != "false":
            raise ManifestError(
                f'manifest 资源 {index} 请求 level="{level}" uiAccess="{ui_access}"；'
                '期望 level="requireAdministrator" uiAccess="false"'
            )
    for forbidden in FORBIDDEN_LEVELS:
        if forbidden in text:
            raise ManifestError(f'manifest 资源 {index} 还声明了 "{forbidden}"')
    return len(levels)


def check_file(path):
    with open(path, "rb") as handle:
        data = handle.read()
    try:
        sections, rsrc_rva, rsrc_size = parse_pe(data)
        resources = resources_of_type(data, sections, rsrc_rva, rsrc_size, RT_MANIFEST)
    except ResourceError as exc:
        raise ManifestError(str(exc))
    if not resources:
        raise ManifestError("二进制中没有 RT_MANIFEST 资源")
    total = 0
    for index, raw in enumerate(resources, start=1):
        total += check_manifest(raw, index)
    return len(resources), total


def describe_manifest(raw, index):
    """One short phrase for a forbidden RT_MANIFEST resource: readable in the
    one-line rejection even when the XML is malformed."""
    try:
        root, _ = decode_manifest(raw)
    except ManifestError:
        return f"资源 {index} 不是可解析的 XML"
    levels = [el for el in root.iter() if split_tag(el.tag)[1] == "requestedExecutionLevel"]
    if not levels:
        return f"资源 {index} 未声明 requestedExecutionLevel"
    parts = []
    for el in levels:
        parts.append(f'level="{el.get("level") or ""}" uiAccess="{el.get("uiAccess") or ""}"')
    return f"资源 {index} 声明 " + "、".join(parts)


def check_no_manifest_file(path):
    """Require a PE with no RT_MANIFEST resources at all (the agent artifact).

    The resource directory still has to be walkable: a file that cannot be read
    as a PE with a .rsrc section fails, so a missing walk never counts as "no
    manifest". Any RT_MANIFEST resource is rejected, naming the resource count
    and what each one declares.
    """
    with open(path, "rb") as handle:
        data = handle.read()
    try:
        sections, rsrc_rva, rsrc_size = parse_pe(data)
        resources = resources_of_type(data, sections, rsrc_rva, rsrc_size, RT_MANIFEST)
    except ResourceError as exc:
        raise ManifestError(str(exc))
    if resources:
        details = "；".join(describe_manifest(raw, index) for index, raw in enumerate(resources, start=1))
        raise ManifestError(
            f"agent 产物不得嵌入任何 RT_MANIFEST 资源（发现 {len(resources)} 个；{details}）"
        )
    return len(resources)


def main(argv):
    # Windows pipes default to the ANSI code page; force UTF-8 so build.sh and
    # go test read the Chinese messages under any console encoding.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    no_manifest = False
    paths = []
    for arg in argv[1:]:
        if arg == "--no-manifest":
            no_manifest = True
        elif arg.startswith("--"):
            print(f"未知选项：{arg}", file=sys.stderr)
            print("用法：check_manifest.py [--no-manifest] <file.exe> [...]", file=sys.stderr)
            return 2
        else:
            paths.append(arg)
    if not paths:
        print("用法：check_manifest.py [--no-manifest] <file.exe> [...]", file=sys.stderr)
        return 2
    failed = False
    for path in paths:
        try:
            if no_manifest:
                check_no_manifest_file(path)
                print(f"manifest 校验通过：{path}：无 RT_MANIFEST 资源（agent 不得嵌入 manifest）")
                continue
            count, levels = check_file(path)
        except OSError as exc:
            print(f"manifest 校验失败：{path}：{exc}", file=sys.stderr)
            failed = True
            continue
        except (ManifestError, ET.ParseError) as exc:
            print(f"manifest 校验失败：{path}：{exc}", file=sys.stderr)
            failed = True
            continue
        print(f"manifest 校验通过：{path}：{count} 个 RT_MANIFEST 资源，{levels} 个 requestedExecutionLevel，"
              'level="requireAdministrator" uiAccess="false"')
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
