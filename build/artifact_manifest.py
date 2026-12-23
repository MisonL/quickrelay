#!/usr/bin/env python3
"""Write ARTIFACT_PROPERTIES.json: per-artifact properties read back from the
built binaries, alongside SHA256SUMS, for the IP-Guard whitelist review.

发布清单的价值在于它记录的是产物本体携带的属性，而不是模板回显：门禁
（check_version/check_properties）证明产物等于模板，本清单把「产物实际等于
什么」逐字交给主人核对、更新 IP-Guard 匹配规则。因此每个条目的
version_resource 一律来自对二进制 RT_VERSION 资源的解析（build/
artifact_props.read_artifact），非 PE 或没有版本资源时如实记 null——例如
Linux/macOS 产物、以及当前形态下的 server（只出 Linux）。

清单只做观测，不做门禁：资源畸形照常报错退出，但字段值与模板是否一致由
check_properties.py 负责，这里不重复判断，避免两处口径漂移。

Usage: artifact_manifest.py <out.json> <artifact-file>...
Skips a file named SHA256SUMS and its own output; records every other file.
"""

import hashlib
import json
import os
import sys

from artifact_props import PropError, read_artifact
from check_version import VersionError
from pe_resources import ResourceError

SKIP_NAMES = {"SHA256SUMS"}


def file_entry(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    try:
        resources = read_artifact(path)
    except (VersionError, ResourceError) as exc:
        raise PropError(f"{os.path.basename(path)}：版本资源无法解析：{exc}")
    return {
        "file": os.path.basename(path),
        "size_bytes": os.path.getsize(path),
        "sha256": digest.hexdigest(),
        "version_resource": resources,
    }


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    if len(argv) < 3:
        print("用法：artifact_manifest.py <out.json> <artifact-file>...", file=sys.stderr)
        return 2
    out_path = argv[1]
    out_name = os.path.basename(out_path)
    entries = []
    for path in argv[2:]:
        name = os.path.basename(path)
        if name in SKIP_NAMES or name == out_name or not os.path.isfile(path):
            continue
        try:
            entries.append(file_entry(path))
        except OSError as exc:
            print(f"属性清单失败：{exc}", file=sys.stderr)
            return 1
        except PropError as exc:
            print(f"属性清单失败：{exc}", file=sys.stderr)
            return 1
    entries.sort(key=lambda e: e["file"])
    document = {"artifacts": entries}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    counted = sum(1 for e in entries if e["version_resource"] is not None)
    print(f"属性清单已写出：{out_path}：{len(entries)} 个产物，{counted} 个带版本资源")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
