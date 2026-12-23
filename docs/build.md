# QuickRelay 构建、CI 与发布

本文收录 README「部署与构建」下沉的完整口径：本地验证命令与 CI 明细、发布构建与产物校验、发布工作流、Docker 下载目录挂载。

## 本地验证与 CI

```sh
go build ./...
go test ./...
go test ./... -race
gofmt -l .
```

`gofmt -l .` 必须为空输出。`go test ./... -race` 覆盖并发会话、令牌重放、审计两阶段与整链回归。CI（`.github/workflows/ci.yml`）在 push 与 pull_request 上跑 `go build ./...`、`go vet ./...`、`gofmt -l .`、`go test ./... -race -count=1` 与 `govulncheck ./...`，还会安装 build.sh 同款固定版本（v1.4.0）的 goversioninfo、用隔离的 `OUT=dist` 跑一次真实 `./build.sh`（含 manifest、版本资源、全字段属性校验与属性清单生成，资源生成坏掉在 CI 就红而不是等到 tag 发布才暴露），并在 `windows-latest` 上跑 `go vet ./...`、`go build ./...`、`go test ./... -race -count=1`（其中 `TestWindowsDisconnectKillsProcessTree` 用真实 PowerShell 子进程与 `OpenProcess`/`GetExitCodeProcess` 断言断线后进程树被任务杀干净），发布工作流的测试步骤同样带 `-race`；两个工作流都用 `check-latest` 取 Go 1.26 的最新补丁版本，标准库漏洞同样由 govulncheck 把关。直接依赖保持在无已知可达漏洞的版本上；升级后以 `govulncheck ./...` 无代码可达项为准。

## 发布构建与产物校验

```sh
# 发布构建：把部署 URL 烧进 host，文件带部署标记，并校验 UAC manifest
./build.sh --server-url https://relay.example.com --deploytag v0.1.0
./dist/host_darwin_amd64-v0.1.0 --print-server   # 回显生效的服务端地址（未被 --server/环境变量覆盖时即烧录值）
```

`build.sh` 交叉编译五个平台（Windows amd64、macOS arm64/amd64、Linux amd64/arm64）的 host 与 agent、Linux amd64 的 server，写入 `dist/` 并生成 `SHA256SUMS` 与属性清单 `ARTIFACT_PROPERTIES.json`（见下文「Windows 产物版本属性」）；构建使用 `-trimpath`、固定依赖与无 cgo，可复现。manifest 校验由 `build/check_manifest.py` 解析 PE 资源目录里的 `RT_MANIFEST` 资源并按 XML 校对：`requestedExecutionLevel` 必须位于 `assembly（asm.v1）/trustInfo/security/requestedPrivileges`（asm.v3 命名空间）的完整层级上（只比本地名或平铺路径不算数），且必须是 `level="requireAdministrator" uiAccess="false"`，manifest 里不得出现 `asInvoker`/`highestAvailable`（只做子串扫描不可靠：二进制里任何一处 `requireAdministrator` 字样都会让它误过，也看不出它是否在 `requestedExecutionLevel` 元素里）。版本资源由 `build/check_version.py` 解析 `RT_VERSION` 资源里的 `VS_VERSION_INFO`：根节点须带合法的 52 字节 `VS_FIXEDFILEINFO`（signature 0xFEEF04BD、结构版本 0x00010000），`StringFileInfo` 必须是根的直接子节点，每张 StringTable 的 key 须是 8 位十六进制的语言/代码页，字段名大小写不敏感且同表不得重复，每张合法 StringTable 都必须自身完整包含 `FileVersion` 与 `ProductVersion` 且值等于 `RAW_VERSION`（多语言资源每语言一张完整表，同名跨表不算重复；把两字段拆到不同表仍拒绝；`VarFileInfo` 子树不参与匹配；整文件搜 UTF-16LE 版本串不可靠：其它资源或字符串常量里的 decoy 副本也会命中）。两份校验共用 `build/pe_resources.py` 的 PE 资源遍历：目录限 type/name/language 三级深度、同一目录只能被引用一次（拒绝自环与共享子图）、偏移与条目计数必须落在 `.rsrc` 区内，畸形直接报错而非递归溢出或指数遍历。`OUT` 环境变量可覆盖输出目录（默认 `dist`），解析真实路径后必须位于仓库内，且不能是空值、`/`、`$HOME`、仓库根、`.git` 或指向仓库外的软链；路径已存在时只接受专用产物目录名（`dist*`/`out*`/`artifacts*`/`release*`）且其中不含 git 跟踪的文件，否则（如 `OUT=cmd`、`OUT=build`、`OUT=internal`）在删除任何东西之前直接报错退出。

## Windows 产物版本属性（IP-Guard 按属性加白的依据）

2026-12-22 主人拍板（item 195 决策 9/10）：不采购代码签名，由主人在溢信 IP-Guard 上按「安装包属性」匹配加白，**哈希不做加白**；匹配规则由主人侧维护，本 PR 交付的口径是我方产物/安装包携带的版本资源属性完整、稳定、可核对（我方核对的即安装包属性中的版本资源字段）。属性白名单是否同时放行服务创建/自启/注册表写入等行为策略**属未覆盖**，待二期原型机实测，见 `docs/phase2-longterm-client.md` §8.3，本文不将其作为已验证结论。因此每个 Windows 产物必须携带完整、稳定、可匹配的版本资源属性，且每版发布的属性可核对、变更可追踪。server 只出 Linux 产物，无 Windows 形态，不涉及属性；若未来新增 Windows server 产物，必须按同一套规范补模板与门禁，不允许出现「有 host/agent、server 裸奔」的不一致。

**属性规范**。host 与 agent 的 Windows 产物都嵌入完整版本资源，模板即规范：`build/versioninfo.json`（host）、`build/versioninfo.agent.json`（agent）。两份模板的 StringFileInfo 必须恰好是下表 12 个字段（多一个、少一个、该空的字段非空，`build/gen_versioninfo.py` 在构建前就报错）：

| 字段 | host | agent | 随版本变化 | IP-Guard 用途 |
| --- | --- | --- | --- | --- |
| ProductName | QuickRelay | QuickRelay | 否 | 长期白名单主匹配 |
| CompanyName | QuickRelay Contributors | QuickRelay Contributors | 否 | 长期白名单辅助匹配 |
| FileDescription | QuickRelay host | QuickRelay agent | 否 | 区分角色 |
| InternalName | quickrelay-host | quickrelay-agent | 否 | 区分角色 |
| OriginalFilename | host_windows_amd64.exe | agent_windows_amd64.exe | 否 | 改名场景兜底匹配 |
| LegalCopyright | MIT License | MIT License | 否 | 辅助特征 |
| Comments | QuickRelay remote operations temporary tunnel host | QuickRelay remote operations temporary tunnel agent | 否 | 用途标注 |
| FileVersion | RAW_VERSION | RAW_VERSION | 是 | 逐版本加白，勿入长期规则 |
| ProductVersion | RAW_VERSION | RAW_VERSION | 是 | 同上 |
| LegalTrademarks / PrivateBuild / SpecialBuild | 空 | 空 | — | 不用于匹配（goversioninfo 会省略空值条目，产物中通常缺席） |

**OriginalFilename 规则**：固定为基础名 `<role>_windows_amd64.exe`，不含版本号、不含 deploytag。发布文件名规则是 `<role>_<goos>_<goarch>[-<deploytag>][.exe]`，后缀只体现在文件名上；属性取基础名，保证跨版本、跨部署标记稳定，用户或下载器重命名后仍可按属性匹配。`FixedFileInfo` 的 FileVersion/ProductVersion 数字与两个版本串同源（`(major, minor, patch, 0)`），数值与字符串不允许各说各话。agent 只嵌版本资源、不嵌 manifest：requireAdministrator 仅 host 需要，agent 保持默认不要求提权。

**匹配建议**。长期规则建议用 `ProductName = QuickRelay` + `CompanyName = QuickRelay Contributors`，再用 `FileDescription`（或 `InternalName`、`OriginalFilename`）区分 host 与 agent——这些字段跨版本不变，升级不需要改规则。需要逐版本放行（比如灰度）时再叠加 `FileVersion`/`ProductVersion`，但这两个字段每版都变，不要把版本值写进长期白名单。除哈希加白外，`SHA256SUMS` 与属性清单仍随每版发布供人工核对，作为属性规则之外的复核手段而非放行条件。

**校验链（两层，缺一不可）**。`build/check_properties.py <exe> <模板> <版本>` 证明「产物 == 模板」：从 `RT_VERSION` 资源读回全部字段，断言恰好一个资源、一张 StringTable（键取模板 VarFileInfo，即 040904B0）、九个必匹配字段逐字等值（字段名大小写不敏感、值大小写敏感、同表不得重复）、三个不用于匹配的字段缺席或为空、未约定字段一律拒绝、`FixedFileInfo` 数字与发布版本一致——字段漂移、缺失、多余或产物被篡改都在这里变红。但产物与模板同源生成，只改坏模板会让两层一起「一致地错」，所以模板本身的规范值钉在 `build_properties_test.go` 的 canonical 表里（`go test` 在 CI 必跑）：**改模板字段值必须同时改这张表和本文表格**，属性字段的任何变更由此强制过代码评审。`build.sh` 在构建后自动调用上述校验（host 另有 manifest 与版本串校验），CI 的 `OUT=dist ./build.sh` 真实跑到。

**属性清单**。`build/artifact_manifest.py` 在 SHA256SUMS 之后写出 `${OUT}/ARTIFACT_PROPERTIES.json`：每个产物的文件名、字节大小、SHA256 和从**产物本体解析读回**的版本资源全字段（非 PE 或无版本资源如实记 null），release 工作流随 `dist/*` 自动附上。清单必须来自解析产物而非模板回显，「模板对、产物错」时清单会暴露差异，门禁则拦在发布之前。

**每版发布清单**：

1. 按发布工作流出包（tag 或 `workflow_dispatch`），确认 CI 全绿——属性门禁与清单都在 `build.sh` 内自动执行。
2. 下载 Release 附件，核对 `ARTIFACT_PROPERTIES.json` 与 `SHA256SUMS`：Windows 两个产物的九个必匹配字段与上表一致、版本号等于本次发布版本，然后把 IP-Guard 规则的版本值（若逐版本加白）更新为 `FileVersion`/`ProductVersion` 新值。
3. 属性字段（含值）有任何变更：在合并该 PR 时通知主人同步 IP-Guard 匹配规则，未同步前不发版；变更必须同时更新模板、canonical 表与本文，三者不一致 CI 直接红。
4. 可复现构建要求不变（`-trimpath`、无 cgo、锁依赖）：加白走属性而非哈希，但同版本重复构建仍应可复核；产物若被本地手工构建交付，需说明未走 CI 门禁。

## 发布工作流

发布工作流（`.github/workflows/release.yml`）从仓库变量 `QUICKRELAY_SERVER_URL` 取服务端地址：先去除首尾空白再判空（纯空格/制表符视同未配置），非空值交给 `go run ./cmd/checkurl` 校验——它与 host 拨号用的是同一个解析器（`internal/serverurl` 包 `net/url`），要求 scheme 为 http/https、主机名非空且为 ASCII（国际化域名用 punycode `xn--`）、端口若出现必须是 1–65535 的数字、不允许带用户名密码（`@`）、不含空白/控制字符/格式字符（`Cf`）/反斜杠坏 authority/坏百分号转义、整串不超过 2048 字节（查询串只验百分号转义，不按表单语义拆键值，`?x=a;b` 这类未编码分号照常通过与原样保留），不满足则在构建前直接失败（校验口径与 host 实际能否拨通一致，不会出现「门禁通过、产物连不上」；错误文案只给固定分类，不回显原值片段——如端口位 token、scheme 前缀或 host——避免凭据形状片段进 CI 日志）；tag 触发时该变量为空会让工作流在构建前失败（避免产出启动即退出的 host）；`workflow_dispatch` 手动验证构建允许为空，但产物名会带 `noserverurl` 标记、运行摘要标注「未烧录服务端地址，不可交付」，且 Release 发布步骤以 `has_server_url == 'true'` 为前提，未烧录地址的构建不会发布 Release。构建步骤使用去除空白后的 `server_url` 输出值。

## Docker 自托管与下载目录

Docker 自托管要提供下载页时，把 `build.sh` 生成的 `dist/` 挂到容器的 `/srv/downloads`：容器内的 `QUICKRELAY_DOWNLOADS_DIR=/srv/downloads` 由 `deploy/docker-compose.yml` 设置（`Dockerfile` 本身只设 `QUICKRELAY_DATA_DIR`），宿主机目录由 `QUICKRELAY_HOST_DOWNLOADS_DIR` 指定，`deploy/docker-compose.yml` 默认取仓库根目录的 `../dist`。
