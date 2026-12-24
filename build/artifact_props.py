#!/usr/bin/env python3
"""Windows 产物版本属性规范：模板渲染、产物读回，供构建/门禁/清单三方共用。

IP-Guard 按「安装包属性」匹配加白（2026-12-22 拍板，item 195 决策 9/10；哈希
不做加白），所以每个 Windows 产物必须携带完整、稳定、可匹配、且与发布文件名
规则一致的版本资源属性。本模块是这套属性的唯一读取路径：

- build/gen_versioninfo.py 用 render_document() 把角色模板渲染成 goversioninfo
  的输入文档（FileVersion/ProductVersion 字符串与 FixedFileInfo 数字换成发布
  版本），构建时嵌入产物；
- build/check_properties.py 用同一渲染结果对比产物本体读回的属性
  （read_version_info），断言全部约定字段存在且等值；
- build/artifact_manifest.py 用 read_version_info() 从产物本体导出每版属性
  清单（ARTIFACT_PROPERTIES.json），供主人核对并更新 IP-Guard 匹配规则。

模板（build/versioninfo.json 为 host、build/versioninfo.agent.json 为 agent）
就是规范本身：九个必须匹配的字段（七个稳定字段 ProductName、CompanyName、
FileDescription、InternalName、OriginalFilename、LegalCopyright、Comments 加
随版本变的 FileVersion、ProductVersion）在产物里都非空，模板里七个稳定字段
非空、两个版本字段渲染时覆盖；LegalTrademarks、PrivateBuild、SpecialBuild
为空、不用于匹配（goversioninfo 会直接省略空值条目）。
OriginalFilename 固定为基础名 <role>_windows_amd64.exe：deploytag 与版本号只
出现在发布文件名后缀里、不进属性，白名单因此可以长期稳定匹配。完整口径与
IP-Guard 建议见 docs/build.md「Windows 产物版本属性」。

本模块不做 CLI；入口分别是 gen_versioninfo.py、check_properties.py、
artifact_manifest.py。
"""

import json
import re
import struct

from check_version import (
    RT_VERSION,
    VersionError,
    check_fixed_file_info,
    parse_node,
)
from pe_resources import ResourceError, parse_pe, resources_of_type

# 模板里必须非空、且必须逐字出现在产物版本资源里的七个跨版本稳定字段（对应
# docs/build.md「Windows 产物版本属性」12 字段表中「随版本变化=否」的七行，
# 含 OriginalFilename），适合长期白名单匹配。
STABLE_STRINGS = (
    "ProductName",
    "CompanyName",
    "FileDescription",
    "InternalName",
    "OriginalFilename",
    "LegalCopyright",
    "Comments",
)
# 随每次发布变化的两个字段（表中「随版本变化=是」两行）：渲染时覆盖为
# RAW_VERSION，适合逐版本加白，不适合长期匹配规则。
VERSION_FIELDS = ("FileVersion", "ProductVersion")
# 九个必匹配字段 = 上面七个稳定字段 + 两个版本字段；模板缺一、产物缺一或值不等
# 都在门禁里变红。
REQUIRED_STRINGS = STABLE_STRINGS + VERSION_FIELDS

# 规范里明确「不用于匹配」的空字段。产物中允许缺失（goversioninfo 省略空值），
# 若出现则值必须为空串。
MATCH_NEUTRAL = ("LegalTrademarks", "PrivateBuild", "SpecialBuild")

# VS_FIXEDFILEINFO.dwFileOS/dwFileType 之外，门禁还核对打包进 FixedFileInfo 的
# 版本号：必须等于渲染时写入的 (major, minor, patch, 0)。
_BUILD = 0


class PropError(Exception):
    """属性规范或产物属性不成立，消息一行、面向构建日志。"""


def parse_version(raw):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", raw)
    if not m:
        raise PropError(f"版本号必须以 MAJOR.MINOR.PATCH 开头（不带前缀 v）：{raw!r}")
    return tuple(int(part) for part in m.groups()) + (_BUILD,)


def load_template(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data.get("StringFileInfo"), dict):
        raise PropError(f"模板 {path} 缺少 StringFileInfo 对象")
    return data


def expected_table_key(template):
    """StringFileInfo 期望落在哪张 StringTable：模板 VarFileInfo 的语言/代码页。

    goversioninfo 把 LangID+CharsetID 拼成 8 位十六进制表键（如 040904B0），
    产物读回与门禁都以它为准，不在代码里另写死一份。
    """
    translation = template.get("VarFileInfo", {}).get("Translation")
    if not isinstance(translation, dict):
        raise PropError("模板 VarFileInfo.Translation 缺失或不是对象")
    lang = translation.get("LangID", "")
    charset = translation.get("CharsetID", "")
    if not re.fullmatch(r"[0-9A-Fa-f]{4}", lang) or not re.fullmatch(r"[0-9A-Fa-f]{4}", charset):
        raise PropError(
            f"模板 VarFileInfo.Translation 的 LangID/CharsetID 须各为 4 位十六进制：{lang!r}/{charset!r}"
        )
    return (lang + charset).upper()


def render_document(template_path, raw_version):
    """渲染 goversioninfo 输入文档，并返回产物应携带的全部字符串期望值。

    与旧的 build.sh 内联逻辑一致：FixedFileInfo 的 FileVersion/ProductVersion
    换成 (major, minor, patch, 0)，StringFileInfo 的两个版本串换成 raw_version。
    模板先自检：九个必须字段齐全（七个稳定字段非空，两个版本字段渲染时覆盖为
    raw_version），三个「不用于匹配」字段必须为空。
    返回 (document, expected_strings)。
    """
    data = load_template(template_path)
    major, minor, patch, build = parse_version(raw_version)
    fixed = {"Major": major, "Minor": minor, "Patch": patch, "Build": build}
    data["FixedFileInfo"]["FileVersion"] = dict(fixed)
    data["FixedFileInfo"]["ProductVersion"] = dict(fixed)

    strings = data["StringFileInfo"]
    agreed = set(REQUIRED_STRINGS) | set(MATCH_NEUTRAL)
    extra = sorted(set(strings) - agreed)
    missing = sorted(agreed - set(strings))
    if extra or missing:
        raise PropError(
            f"模板 {template_path} 的 StringFileInfo 必须恰好是约定的 {len(agreed)} 个字段"
            f"（多余：{extra or '无'}，缺失：{missing or '无'}）"
        )
    for field in REQUIRED_STRINGS:
        value = strings.get(field)
        if not isinstance(value, str) or field not in strings:
            raise PropError(f"模板 {template_path} 的 StringFileInfo 缺少字段 {field}")
        if field in STABLE_STRINGS and not value:
            raise PropError(f"模板 {template_path} 的匹配字段 {field} 不能为空")
        if field in VERSION_FIELDS:
            strings[field] = raw_version
    for field in MATCH_NEUTRAL:
        value = strings.get(field, "")
        if value != "":
            raise PropError(
                f"模板 {template_path} 的字段 {field} 不用于匹配，模板值必须为空串（现为 {value!r}）"
            )
    return data, dict(strings)


def read_version_info(data):
    """从 PE 字节解析全部 RT_VERSION 资源，返回结构化属性列表。

    每项：{"fixed": {file_version, product_version, file_flags_mask,
    file_flags, file_os, file_type, file_subtype}, "tables":
    [{"key": str, "entries": [{"name": str, "value": str}]}]}。entries 保留
    资源内的出现顺序与原始大小写，重复字段因此可见。复用 check_version 的
    节点解析与根节点固定信息校验，保证门禁、清单和版本校验看到的是同一棵树。
    根键不是 VS_VERSION_INFO 时报 VersionError（与 check_version 同口径）。
    """
    sections, rsrc_rva, rsrc_size = parse_pe(data)
    bodies = resources_of_type(data, sections, rsrc_rva, rsrc_size, RT_VERSION)
    resources = []
    for index, body in enumerate(bodies, start=1):
        root = parse_node(body, 0, len(body))
        if root["key"] != "VS_VERSION_INFO":
            raise VersionError(f"RT_VERSION 资源 {index} 的根键是 {root['key']!r}，期望 VS_VERSION_INFO")
        # Shared with check_version.py: same 52-byte / signature / structure
        # version acceptance, so the gates cannot disagree on what a valid
        # VS_FIXEDFILEINFO is.
        check_fixed_file_info(root, index)
        value = root["value"]
        if len(value) != 52:
            raise VersionError(
                f"RT_VERSION 资源 {index}：VS_FIXEDFILEINFO 为 {len(value)} 字节，期望 52 字节"
            )
        (
            signature,
            struc_version,
            fv_ms,
            fv_ls,
            pv_ms,
            pv_ls,
            flags_mask,
            flags,
            file_os,
            file_type,
            file_subtype,
        ) = struct.unpack_from("<11I", value, 0)
        if signature != 0xFEEF04BD:
            raise VersionError(
                f"RT_VERSION 资源 {index}：VS_FIXEDFILEINFO 签名是 0x{signature:08x}，期望 0xFEEF04BD"
            )
        if struc_version != 0x00010000:
            raise VersionError(
                f"RT_VERSION 资源 {index}：VS_FIXEDFILEINFO 结构版本是 0x{struc_version:08x}，期望 0x00010000"
            )
        tables = []
        for child in root["children"]:
            if child["key"] != "StringFileInfo":
                continue
            for table in child["children"]:
                entries = []
                for string in table["children"]:
                    text = string["value"].decode("utf-16le", "replace").rstrip("\x00")
                    entries.append({"name": string["key"], "value": text})
                tables.append({"key": table["key"], "entries": entries})
        resources.append({
            "fixed": {
                "file_version": [_hi(fv_ms), _lo(fv_ms), _hi(fv_ls), _lo(fv_ls)],
                "product_version": [_hi(pv_ms), _lo(pv_ms), _hi(pv_ls), _lo(pv_ls)],
                "file_flags_mask": flags_mask,
                "file_flags": flags,
                "file_os": file_os,
                "file_type": file_type,
                "file_subtype": file_subtype,
            },
            "tables": tables,
        })
    return resources


def _hi(word):
    return word >> 16


def _lo(word):
    return word & 0xFFFF


def read_artifact(path):
    """read_version_info 的文件版：返回资源列表；非 PE 或无 RT_VERSION 时返回 None。

    资源目录存在但畸形时照常抛 ResourceError/VersionError——清单宁可报错，
    也不把「读不懂」记成「没有属性」。
    """
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    try:
        sections, rsrc_rva, rsrc_size = parse_pe(data)
    except ResourceError as exc:
        if "不是 PE 文件" in str(exc):
            return None
        raise
    if rsrc_rva == 0 or rsrc_size == 0:
        return None
    resources = resources_of_type(data, sections, rsrc_rva, rsrc_size, RT_VERSION)
    if not resources:
        return None
    return read_version_info(data)
