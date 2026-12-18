#!/usr/bin/env python3
"""Verify the version strings inside a Windows PE RT_VERSION resource.

build.sh used to scan the whole executable for the UTF-16LE bytes of the
version string. That passes for any decoy copy planted elsewhere (another
resource, a Go string literal) while the VS_VERSION_INFO resource carries a
different or missing version. This walks the RT_VERSION resource instead,
parses the VS_VERSIONINFO tree down to the StringFileInfo string entries and
requires the FileVersion and ProductVersion values to be exactly the expected
version.

Usage: check_version.py <file.exe> <expected-version>
Exits non-zero with a one-line reason when a file fails.
"""

import struct
import sys

from pe_resources import ResourceError, parse_pe, resources_of_type

RT_VERSION = 16

STRINGS = ("FileVersion", "ProductVersion")


class VersionError(Exception):
    """A file whose version resource cannot be shown to carry the version."""


def align4(n):
    return (n + 3) & ~3


def parse_node(data, off, end):
    """Parse one VS_VERSIONINFO node at off (relative to the resource start).

    Returns {"key", "type", "value", "children", "end"}. wValueLength is in
    words for text nodes (wType 1) and in bytes for binary nodes, per the
    VS_VERSIONINFO grammar.
    """
    if off + 6 > end:
        raise VersionError(f"truncated VS_VERSIONINFO node at offset {off}")
    w_length, w_value, w_type = struct.unpack_from("<HHH", data, off)
    if w_length < 6 or off + w_length > end:
        raise VersionError(f"VS_VERSIONINFO node at offset {off} has out-of-range length {w_length}")
    node_end = off + w_length
    key_end = None
    pos = off + 6
    while pos + 2 <= node_end:
        if data[pos] == 0 and data[pos + 1] == 0:
            key_end = pos
            break
        pos += 2
    if key_end is None:
        raise VersionError(f"VS_VERSIONINFO szKey at offset {off} is not NUL-terminated")
    key = data[off + 6:key_end].decode("utf-16le", "replace")
    value_off = align4(key_end + 2)
    value_size = w_value * 2 if w_type == 1 else w_value
    if value_off + value_size > node_end:
        raise VersionError(f"VS_VERSIONINFO node {key!r} value runs past its end")
    value = data[value_off:value_off + value_size]
    children = []
    child_off = align4(value_off + value_size)
    while child_off + 6 <= node_end:
        child = parse_node(data, child_off, node_end)
        children.append(child)
        child_off = align4(child["end"])
    return {"key": key, "type": w_type, "value": value, "children": children, "end": node_end}


def collect_strings(node, out):
    """Append (key, type, text-or-None) for every String entry under
    StringFileInfo; other subtrees (VarFileInfo) are ignored."""
    if node["key"] == "StringFileInfo":
        for table in node["children"]:
            for string in table["children"]:
                text = None
                if string["type"] == 1:
                    text = string["value"].decode("utf-16le", "replace").rstrip("\x00")
                out.append((string["key"], string["type"], text))
        return
    for child in node["children"]:
        collect_strings(child, out)


def check_rt_version(body, expected, index):
    root = parse_node(body, 0, len(body))
    if root["key"] != "VS_VERSION_INFO":
        raise VersionError(f"RT_VERSION resource {index} root key is {root['key']!r}, want VS_VERSION_INFO")
    entries = []
    collect_strings(root, entries)
    seen = {}
    for key, w_type, text in entries:
        if key not in STRINGS:
            continue
        if w_type != 1 or text is None:
            raise VersionError(f"RT_VERSION resource {index}: {key} is not a text string")
        if text != expected:
            raise VersionError(f"RT_VERSION resource {index}: {key} = {text!r}, want {expected!r}")
        seen[key] = seen.get(key, 0) + 1
    missing = [key for key in STRINGS if key not in seen]
    if missing:
        raise VersionError(
            f"RT_VERSION resource {index} has no {', '.join(missing)} string under StringFileInfo"
        )
    return len(entries)


def check_file(path, expected):
    with open(path, "rb") as handle:
        data = handle.read()
    try:
        sections, rsrc_rva, rsrc_size = parse_pe(data)
        resources = resources_of_type(data, sections, rsrc_rva, rsrc_size, RT_VERSION)
    except ResourceError as exc:
        raise VersionError(str(exc))
    if not resources:
        raise VersionError("no RT_VERSION resource in the binary")
    total = 0
    for index, body in enumerate(resources, start=1):
        total += check_rt_version(body, expected, index)
    return len(resources), total


def main(argv):
    if len(argv) != 3 or not argv[2]:
        print("usage: check_version.py <file.exe> <expected-version>", file=sys.stderr)
        return 2
    path, expected = argv[1], argv[2]
    try:
        count, entries = check_file(path, expected)
    except OSError as exc:
        print(f"version check failed: {path}: {exc}", file=sys.stderr)
        return 1
    except (VersionError, ResourceError) as exc:
        print(f"version check failed: {path}: {exc}", file=sys.stderr)
        return 1
    print(f'version ok: {path}: {count} RT_VERSION resource(s), {entries} string(s), '
          f'FileVersion/ProductVersion = "{expected}"')
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
