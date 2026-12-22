#!/usr/bin/env python3
"""Verify the version strings inside a Windows PE RT_VERSION resource.

build.sh used to scan the whole executable for the UTF-16LE bytes of the
version string. That passes for any decoy copy planted elsewhere (another
resource, a Go string literal) while the VS_VERSION_INFO resource carries a
different or missing version. This walks the RT_VERSION resource instead,
parses the VS_VERSIONINFO tree down to the StringFileInfo string entries and
requires the FileVersion and ProductVersion values to be exactly the expected
version.

The check follows the structure Windows sees, not just the node names: the
root VS_VERSION_INFO must carry a valid 52-byte VS_FIXEDFILEINFO value,
StringFileInfo must be a direct child of the root, every StringTable key must
be an 8-digit hex language/code page, field names match case-insensitively and
may not repeat inside a table, and each StringTable must itself carry both
FileVersion and ProductVersion with the expected values (a bilingual resource
has one complete table per language, so repeating a field name across tables
is normal, while fields split across tables are not). VarFileInfo is never
searched for strings.

Usage: check_version.py <file.exe> <expected-version>
Exits non-zero with a one-line reason when a file fails.
"""

import re
import struct
import sys

from pe_resources import ResourceError, parse_pe, resources_of_type

RT_VERSION = 16

# The two strings build.sh pins. They are matched case-insensitively: Windows
# reads them case-insensitively too, so a lowercase decoy copy sitting next to
# the real one must not be waved through.
STRINGS = ("FileVersion", "ProductVersion")

FIXED_SIZE = 52
FIXED_SIGNATURE = 0xFEEF04BD
FIXED_STRUC_VERSION = 0x00010000

# A StringTable key is a language (2 bytes) plus code page (2 bytes), printed
# as 8 hex digits, e.g. 040904B0.
STRING_TABLE_KEY = re.compile(r"^[0-9A-Fa-f]{8}$")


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


def check_fixed_file_info(root, index):
    """The root VS_VERSION_INFO value must be a valid VS_FIXEDFILEINFO."""
    if root["type"] != 0:
        raise VersionError(
            f"RT_VERSION resource {index}: VS_VERSION_INFO is not a binary node"
        )
    value = root["value"]
    if len(value) != FIXED_SIZE:
        raise VersionError(
            f"RT_VERSION resource {index}: VS_FIXEDFILEINFO is {len(value)} bytes, want {FIXED_SIZE}"
        )
    signature, struc_version = struct.unpack_from("<II", value, 0)
    if signature != FIXED_SIGNATURE:
        raise VersionError(
            f"RT_VERSION resource {index}: VS_FIXEDFILEINFO signature is 0x{signature:08x}, "
            f"want 0x{FIXED_SIGNATURE:08x}"
        )
    if struc_version != FIXED_STRUC_VERSION:
        raise VersionError(
            f"RT_VERSION resource {index}: VS_FIXEDFILEINFO structure version is "
            f"0x{struc_version:08x}, want 0x{FIXED_STRUC_VERSION:08x}"
        )


def required_name(key):
    """Return the canonical spelling of a required field, ignoring case."""
    lowered = key.lower()
    for name in STRINGS:
        if lowered == name.lower():
            return name
    return None


def check_string_file_info(root, expected, index):
    """Validate the root's StringFileInfo subtree and return its string count.

    Only the direct StringFileInfo child of VS_VERSION_INFO counts; its
    children are StringTables keyed by an 8-digit hex language/code page.
    Every legal StringTable is validated on its own: field names match
    case-insensitively, a table may not repeat a field, and each table must
    carry both FileVersion and ProductVersion with the expected values. A
    bilingual resource has one complete table per language, so the same field
    name in two tables is normal rather than a duplicate, while a table that
    is missing one of the fields (fields split across tables) still fails.
    VarFileInfo (and anything else off this path) is never searched for
    strings.
    """
    infos = [child for child in root["children"] if child["key"] == "StringFileInfo"]
    if not infos:
        raise VersionError(
            f"RT_VERSION resource {index} has no StringFileInfo under VS_VERSION_INFO"
        )
    if len(infos) != 1:
        raise VersionError(
            f"RT_VERSION resource {index} has {len(infos)} StringFileInfo nodes, want exactly one"
        )
    tables = infos[0]["children"]
    if not tables:
        raise VersionError(
            f"RT_VERSION resource {index}: StringFileInfo has no StringTable"
        )
    entry_count = 0
    for table in tables:
        if not STRING_TABLE_KEY.match(table["key"]):
            raise VersionError(
                f"RT_VERSION resource {index}: StringTable key {table['key']!r} is not an "
                "8-digit hex language/code page"
            )
        if table["type"] != 1:
            raise VersionError(
                f"RT_VERSION resource {index}: StringTable {table['key']} is not a text node"
            )
        seen_fields = set()
        found = set()
        for string in table["children"]:
            entry_count += 1
            key = string["key"]
            if key.lower() in seen_fields:
                raise VersionError(
                    f"RT_VERSION resource {index}: StringTable {table['key']} repeats the field {key!r}"
                )
            seen_fields.add(key.lower())
            if string["type"] != 1:
                raise VersionError(
                    f"RT_VERSION resource {index}: String {key!r} in StringTable "
                    f"{table['key']} is not a text node"
                )
            text = string["value"].decode("utf-16le", "replace").rstrip("\x00")
            canonical = required_name(key)
            if canonical is None:
                continue
            if text != expected:
                raise VersionError(
                    f"RT_VERSION resource {index}: {canonical} = {text!r}, want {expected!r} "
                    f"(field {key!r} in StringTable {table['key']})"
                )
            found.add(canonical)
        missing = [name for name in STRINGS if name not in found]
        if missing:
            raise VersionError(
                f"RT_VERSION resource {index}: StringTable {table['key']} is missing "
                f"{', '.join(missing)}"
            )
    return entry_count


def check_rt_version(body, expected, index):
    root = parse_node(body, 0, len(body))
    if root["key"] != "VS_VERSION_INFO":
        raise VersionError(f"RT_VERSION resource {index} root key is {root['key']!r}, want VS_VERSION_INFO")
    check_fixed_file_info(root, index)
    return check_string_file_info(root, expected, index)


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
    except RecursionError:
        # The VS_VERSIONINFO grammar is recursive on its own (the PE resource
        # directory walk in pe_resources is bounded, the node tree is not), so
        # a deliberately deep nesting exceeds Python's recursion limit here.
        # Report it as a one-line failure like every other rejection instead of
        # letting the traceback reach the build log.
        print(
            f"version check failed: {path}: version resource nests too deep",
            file=sys.stderr,
        )
        return 1
    print(f'version ok: {path}: {count} RT_VERSION resource(s), {entries} string(s), '
          f'FileVersion/ProductVersion = "{expected}"')
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
