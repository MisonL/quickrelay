#!/usr/bin/env python3
"""Minimal PE resource directory walker shared by the build checkers.

Only what the manifest and version-resource checks need: locating the resource
directory in the optional header, mapping RVAs to file offsets through the
section table, and collecting the bodies of one resource type. Kept in a
module so build/check_manifest.py and build/check_version.py walk the same
bytes with the same bounds checks.
"""

import struct

RESOURCE_DIR_ENTRY = 2  # index of the resource directory in the data directories

PE32 = 0x10B
PE32_PLUS = 0x20B

DIR_HEADER_SIZE = 16    # IMAGE_RESOURCE_DIRECTORY header
DIR_ENTRY_SIZE = 8      # IMAGE_RESOURCE_DIRECTORY_ENTRY
DATA_ENTRY_SIZE = 16    # IMAGE_RESOURCE_DATA_ENTRY
SUBDIRECTORY_FLAG = 0x80000000
# The resource tree is exactly three levels: type, name/id, language. Anything
# nested below the language level is not a resource directory as Windows
# defines it, and following it turns the walk into unbounded work.
MAX_DIR_DEPTH = 3


class ResourceError(Exception):
    """A file whose PE resource directory cannot be walked."""


def u16(data, off):
    if off + 2 > len(data):
        raise ResourceError("file truncated inside the PE headers")
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    if off + 4 > len(data):
        raise ResourceError("file truncated inside the PE headers")
    return struct.unpack_from("<I", data, off)[0]


def parse_pe(data):
    """Return (sections, resource_dir_rva, resource_dir_size).

    sections is a list of (virtual_address, virtual_size, raw_size,
    raw_pointer) for every section header.
    """
    if len(data) < 64 or data[:2] != b"MZ":
        raise ResourceError("not a PE file (missing the MZ signature)")
    pe_off = u32(data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ResourceError("not a PE file (missing the PE signature)")
    num_sections = u16(data, pe_off + 6)
    size_optional = u16(data, pe_off + 20)
    opt_off = pe_off + 24
    magic = u16(data, opt_off)
    if magic not in (PE32, PE32_PLUS):
        raise ResourceError(f"unknown optional header magic 0x{magic:04x}")
    ddir_off = opt_off + (96 if magic == PE32 else 112)
    rva = u32(data, ddir_off + RESOURCE_DIR_ENTRY * 8)
    size = u32(data, ddir_off + RESOURCE_DIR_ENTRY * 8 + 4)
    sections = []
    sec_off = opt_off + size_optional
    for i in range(num_sections):
        base = sec_off + i * 40
        if base + 40 > len(data):
            raise ResourceError("file truncated inside the section table")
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
                raise ResourceError("a resource points past the end of the file")
            return offset
    raise ResourceError(f"resource address 0x{rva:x} is not inside any section")


def directory_counts(data, off):
    # IMAGE_RESOURCE_DIRECTORY: Characteristics(4) TimeDateStamp(4)
    # MajorVersion(2) MinorVersion(2) NumberOfNamedEntries(2) NumberOfIdEntries(2)
    return u16(data, off + 12) + u16(data, off + 14)


def resources_of_type(data, sections, rsrc_rva, rsrc_size, type_id):
    """Every body of the given resource type in the file, in tree order.

    The walk is bounded: directories live inside the .rsrc section, the tree
    is at most three levels deep (type, name, language) and each directory
    may be visited once. A directory edge that points back at itself or at an
    already-visited directory, a directory below the language level, and any
    offset or entry count that runs past the .rsrc section are malformed and
    raise ResourceError instead of recursing, fanning out exponentially or
    reading bytes that belong to something else in the image.
    """
    if rsrc_rva == 0 or rsrc_size == 0:
        raise ResourceError("the binary declares no resource directory (.rsrc)")
    root = rva_to_offset(data, sections, rsrc_rva, rsrc_size)
    root_end = root + rsrc_size
    found = []
    visited = set()

    def open_directory(off):
        if off < root or off + DIR_HEADER_SIZE > root_end:
            raise ResourceError(
                f"resource directory at .rsrc+0x{off - root:x} lies outside the .rsrc section"
            )
        if off in visited:
            raise ResourceError(
                f"resource directory at .rsrc+0x{off - root:x} is referenced more than once "
                "(a cycle or a shared subtree)"
            )
        visited.add(off)
        counts = directory_counts(data, off)
        if off + DIR_HEADER_SIZE + counts * DIR_ENTRY_SIZE > root_end:
            raise ResourceError(
                f"resource directory at .rsrc+0x{off - root:x} declares {counts} entries, "
                "which run past the .rsrc section"
            )
        return counts

    def walk(off, depth):
        counts = open_directory(off)
        for i in range(counts):
            entry = off + DIR_HEADER_SIZE + i * DIR_ENTRY_SIZE
            name_or_id = u32(data, entry)
            sub = u32(data, entry + 4)
            if depth == 0:
                # Level 0 entries are resource types: only type_id matters.
                if name_or_id & SUBDIRECTORY_FLAG or name_or_id != type_id:
                    continue
            if sub & SUBDIRECTORY_FLAG:
                if depth + 1 >= MAX_DIR_DEPTH:
                    raise ResourceError(
                        f"resource directory at .rsrc+0x{off - root:x} nests deeper than "
                        "type/name/language"
                    )
                walk(root + (sub & ~SUBDIRECTORY_FLAG), depth + 1)
                continue
            if depth == 0:
                continue  # a matching type that is not a directory: malformed
            if sub == 0:
                raise ResourceError(
                    f"resource entry in directory at .rsrc+0x{off - root:x} points at a null data entry"
                )
            # IMAGE_RESOURCE_DATA_ENTRY (16 bytes): OffsetToData RVA, Size, ...
            data_entry = root + sub
            if data_entry < root or data_entry + DATA_ENTRY_SIZE > root_end:
                raise ResourceError(
                    f"resource data entry at .rsrc+0x{sub:x} lies outside the .rsrc section"
                )
            data_rva = u32(data, data_entry)
            size = u32(data, data_entry + 4)
            if size == 0:
                continue
            start = rva_to_offset(data, sections, data_rva, size)
            found.append(data[start:start + size])

    walk(root, 0)
    return found
