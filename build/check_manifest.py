#!/usr/bin/env python3
"""Verify the UAC manifest embedded in a Windows PE artifact.

build.sh runs this on the cross-compiled Windows host. A substring search over
the binary is not enough: it passes whenever the string "requireAdministrator"
appears anywhere (an old resource, a Go string literal), it cannot tell that the
string sits inside a requestedExecutionLevel element, and it misses an asInvoker
level declared next to it. This reads the PE resource directory instead, takes
every RT_MANIFEST resource, parses it as XML and requires the elevation level to
be exactly requireAdministrator with uiAccess=false.

Usage: check_manifest.py <file.exe> [...]
Exits non-zero with a one-line reason when a file fails.
"""

import struct
import sys
import xml.etree.ElementTree as ET

RT_MANIFEST = 24
RESOURCE_DIR_ENTRY = 2  # index of the resource directory in the data directories

PE32 = 0x10B
PE32_PLUS = 0x20B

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


def u16(data, off):
    if off + 2 > len(data):
        raise ManifestError("file truncated inside the PE headers")
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    if off + 4 > len(data):
        raise ManifestError("file truncated inside the PE headers")
    return struct.unpack_from("<I", data, off)[0]


def parse_pe(data):
    """Return (sections, resource_dir_rva, resource_dir_size).

    sections is a list of (virtual_address, virtual_size, raw_size,
    raw_pointer) for every section header.
    """
    if len(data) < 64 or data[:2] != b"MZ":
        raise ManifestError("not a PE file (missing the MZ signature)")
    pe_off = u32(data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ManifestError("not a PE file (missing the PE signature)")
    num_sections = u16(data, pe_off + 6)
    size_optional = u16(data, pe_off + 20)
    opt_off = pe_off + 24
    magic = u16(data, opt_off)
    if magic not in (PE32, PE32_PLUS):
        raise ManifestError(f"unknown optional header magic 0x{magic:04x}")
    ddir_off = opt_off + (96 if magic == PE32 else 112)
    rva = u32(data, ddir_off + RESOURCE_DIR_ENTRY * 8)
    size = u32(data, ddir_off + RESOURCE_DIR_ENTRY * 8 + 4)
    sections = []
    sec_off = opt_off + size_optional
    for i in range(num_sections):
        base = sec_off + i * 40
        if base + 40 > len(data):
            raise ManifestError("file truncated inside the section table")
        virtual_size = u32(data, base + 8)
        raw_size = u32(data, base + 16)
        sections.append((u32(data, base + 12), virtual_size, raw_size, u32(data, base + 20)))
    return sections, rva, size


def rva_to_offset(data, sections, rva, size):
    """Map a relative virtual address to a file offset."""
    for virtual_address, virtual_size, raw_size, raw_pointer in sections:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva and rva + size <= virtual_address + span:
            offset = raw_pointer + (rva - virtual_address)
            if offset + size > len(data):
                raise ManifestError("a resource points past the end of the file")
            return offset
    raise ManifestError(f"resource address 0x{rva:x} is not inside any section")


def directory_counts(data, off):
    # IMAGE_RESOURCE_DIRECTORY: Characteristics(4) TimeDateStamp(4)
    # MajorVersion(2) MinorVersion(2) NumberOfNamedEntries(2) NumberOfIdEntries(2)
    return u16(data, off + 12) + u16(data, off + 14)


def manifest_resources(data, sections, rsrc_rva, rsrc_size):
    """Every RT_MANIFEST resource body in the file, in tree order."""
    if rsrc_rva == 0 or rsrc_size == 0:
        raise ManifestError("the binary declares no resource directory (.rsrc)")
    root = rva_to_offset(data, sections, rsrc_rva, rsrc_size)
    found = []

    def walk(off, depth):
        for i in range(directory_counts(data, off)):
            entry = off + 16 + i * 8
            name_or_id = u32(data, entry)
            sub = u32(data, entry + 4)
            if depth == 0:
                # Level 0 entries are resource types: only RT_MANIFEST matters.
                if name_or_id & 0x80000000 or name_or_id != RT_MANIFEST:
                    continue
            if sub & 0x80000000:
                # Another directory: manifest ids (depth 1) then languages.
                walk(root + (sub & 0x7FFFFFFF), depth + 1)
                continue
            if depth == 0:
                continue  # an RT_MANIFEST type that is not a directory: malformed
            # IMAGE_RESOURCE_DATA_ENTRY (16 bytes): OffsetToData RVA, Size, ...
            data_entry = root + sub
            data_rva = u32(data, data_entry)
            size = u32(data, data_entry + 4)
            if size == 0:
                continue
            start = rva_to_offset(data, sections, data_rva, size)
            found.append(data[start:start + size])

    walk(root, 0)
    if not found:
        raise ManifestError("no RT_MANIFEST resource in the binary")
    return found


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
    raise ManifestError("an embedded manifest is not parseable XML")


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
                f"manifest resource {index} has no requestedExecutionLevel under "
                "assembly/trustInfo/security/requestedPrivileges in the "
                f"{ASM_V3} namespace; found one outside that path"
            )
        raise ManifestError(f"manifest resource {index} has no requestedExecutionLevel element")
    for el in levels:
        level = el.get("level") or ""
        ui_access = el.get("uiAccess") or ""
        if level != "requireAdministrator" or ui_access != "false":
            raise ManifestError(
                f'manifest resource {index} requests level="{level}" uiAccess="{ui_access}"; '
                'want level="requireAdministrator" uiAccess="false"'
            )
    for forbidden in FORBIDDEN_LEVELS:
        if forbidden in text:
            raise ManifestError(f'manifest resource {index} also declares "{forbidden}"')
    return len(levels)


def check_file(path):
    with open(path, "rb") as handle:
        data = handle.read()
    sections, rsrc_rva, rsrc_size = parse_pe(data)
    resources = manifest_resources(data, sections, rsrc_rva, rsrc_size)
    total = 0
    for index, raw in enumerate(resources, start=1):
        total += check_manifest(raw, index)
    return len(resources), total


def main(argv):
    if len(argv) < 2:
        print("usage: check_manifest.py <file.exe> [...]", file=sys.stderr)
        return 2
    failed = False
    for path in argv[1:]:
        try:
            count, levels = check_file(path)
        except OSError as exc:
            print(f"manifest check failed: {path}: {exc}", file=sys.stderr)
            failed = True
            continue
        except (ManifestError, ET.ParseError) as exc:
            print(f"manifest check failed: {path}: {exc}", file=sys.stderr)
            failed = True
            continue
        print(f"manifest ok: {path}: {count} RT_MANIFEST resource(s), {levels} requestedExecutionLevel, "
              'level="requireAdministrator" uiAccess="false"')
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
