#!/usr/bin/env python3
"""Verify every agreed property inside a Windows PE RT_VERSION resource.

check_version.py only pins FileVersion/ProductVersion; an artifact whose other
properties (ProductName, CompanyName, FileDescription, InternalName,
OriginalFilename, LegalCopyright, Comments) drifted, vanished or were planted
as decoys still passes it. The owner whitelists builds in IP-Guard by matching
these properties (decision 2026-12-22, item 195), so the release gate must
assert the full agreed set against the artifact itself, not against the
template echo: this script renders the expected strings from the role
template (the spec, via artifact_props) and compares them field by field to
what read_version_info parses back out of the binary's resource tree.

Rules (docs/build.md「Windows 产物版本属性」):

- exactly one RT_VERSION resource, its root VS_VERSION_INFO carrying a valid
  VS_FIXEDFILEINFO (shared parser with check_version.py);
- the fixed file/product version numbers equal the packed release version
  (major.minor.patch.0), so the numeric half cannot silently disagree with
  the strings;
- exactly one StringTable, keyed by the template VarFileInfo translation
  (040904B0 for en-US/Unicode);
- every non-empty template field must be present (field names match
  case-insensitively, values exactly) in that table, each exactly once;
- the three not-used-for-matching fields (LegalTrademarks, PrivateBuild,
  SpecialBuild) may be absent (goversioninfo omits empty values) or present
  as the empty string, nothing else;
- any other string entry in the table is rejected: an unagreed field is
  either drift or a decoy, and a whitelist that silently grows fields is not
  a stable matching contract.

Usage: check_properties.py <file.exe> <template.json> <expected-version>
Exits non-zero with a one-line reason when a file fails.
"""

import sys

from artifact_props import (
    PropError,
    expected_table_key,
    load_template,
    parse_version,
    read_artifact,
    render_document,
)
from check_version import VersionError
from pe_resources import ResourceError


class PropertyCheckError(Exception):
    """The artifact's version resource does not carry the agreed properties."""


def compare(name, resource, expected, table_key, packed):
    """Return the number of matched strings, or raise with a one-line reason."""
    fixed = resource["fixed"]
    if tuple(fixed["file_version"]) != packed or tuple(fixed["product_version"]) != packed:
        raise PropertyCheckError(
            f"{name}：FixedFileInfo 版本是 file={fixed['file_version']} "
            f"product={fixed['product_version']}，期望两组都是 {list(packed)}"
        )
    tables = resource["tables"]
    if len(tables) != 1:
        raise PropertyCheckError(f"{name}：StringFileInfo 有 {len(tables)} 张 StringTable，期望恰好 1 张")
    table = tables[0]
    if table["key"].upper() != table_key:
        raise PropertyCheckError(f"{name}：StringTable 键是 {table['key']!r}，期望 {table_key}")
    lowered = {}
    for entry in table["entries"]:
        key = entry["name"].lower()
        if key in lowered:
            raise PropertyCheckError(
                f"{name}：StringTable {table['key']} 重复了字段 {entry['name']!r}"
            )
        lowered[key] = entry
    expected_lower = {field.lower(): field for field in expected}
    for key, entry in lowered.items():
        if key not in expected_lower:
            raise PropertyCheckError(
                f"{name}：StringTable 出现未约定字段 {entry['name']!r}={entry['value']!r}"
            )
    for field, value in expected.items():
        entry = lowered.get(field.lower())
        if value == "":
            # 不用于匹配的空字段：缺失可以（goversioninfo 省略空值），出现就必须还是空串。
            if entry is not None and entry["value"] != "":
                raise PropertyCheckError(
                    f"{name}：不用于匹配的字段 {field} 携带了非空值 {entry['value']!r}"
                )
            continue
        if entry is None:
            raise PropertyCheckError(f"{name}：StringTable 缺少字段 {field}")
        if entry["value"] != value:
            raise PropertyCheckError(
                f"{name}：{field} = {entry['value']!r}，期望 {value!r}"
            )
    return sum(1 for field, value in expected.items() if value != "")


def check_file(path, template_path, expected_version):
    template = load_template(template_path)
    table_key = expected_table_key(template)
    packed = parse_version(expected_version)
    # render_document re-validates the template and substitutes the release
    # version into the two version fields; the expected map is what the
    # artifact must carry, byte for byte.
    _document, expected = render_document(template_path, expected_version)
    resources = read_artifact(path)
    if resources is None:
        raise PropertyCheckError("二进制中没有 RT_VERSION 资源")
    if len(resources) != 1:
        raise PropertyCheckError(f"有 {len(resources)} 个 RT_VERSION 资源，期望恰好 1 个")
    matched = compare(path, resources[0], expected, table_key, packed)
    return matched


def main(argv):
    # Windows pipes default to the ANSI code page; force UTF-8 so build.sh and
    # go test read the Chinese messages under any console encoding.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    if len(argv) != 4 or not argv[2] or not argv[3]:
        print("用法：check_properties.py <file.exe> <template.json> <expected-version>", file=sys.stderr)
        return 2
    try:
        matched = check_file(argv[1], argv[2], argv[3])
    except OSError as exc:
        print(f"属性校验失败：{argv[1]}：{exc}", file=sys.stderr)
        return 1
    except (PropError, PropertyCheckError, VersionError, ResourceError) as exc:
        print(f"属性校验失败：{exc}", file=sys.stderr)
        return 1
    except RecursionError:
        print(f"属性校验失败：{argv[1]}：版本资源嵌套过深", file=sys.stderr)
        return 1
    print(f"属性校验通过：{argv[1]}：{matched} 个约定字段与模板一致（版本 {argv[3]}）")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
