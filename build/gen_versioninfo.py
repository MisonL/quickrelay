#!/usr/bin/env python3
"""从角色模板渲染 goversioninfo 输入文档（版本串换成发布版本）。

build.sh 对 host 用 build/versioninfo.json、对 agent 用
build/versioninfo.agent.json 各调用一次；规范与模板自检逻辑在
artifact_props.render_document，渲染失败（版本号坏、模板缺字段、匹配字段为
空）在这里以一行中文报错退出，而不是把坏模板留给 goversioninfo。

用法: gen_versioninfo.py <template.json> <raw-version> <out.json>
"""

import json
import sys

from artifact_props import PropError, render_document


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    if len(argv) != 4 or not argv[2] or not argv[3]:
        print("用法：gen_versioninfo.py <template.json> <raw-version> <out.json>", file=sys.stderr)
        return 2
    try:
        document, _expected = render_document(argv[1], argv[2])
    except (PropError, OSError, ValueError) as exc:
        print(f"版本信息生成失败：{exc}", file=sys.stderr)
        return 1
    with open(argv[3], "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent="\t")
        handle.write("\n")
    print(argv[2])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
