# 单机局域网部署（systemd 直跑，不使用 Docker）

适用场景：一台内网 Linux 服务器（示例为 Ubuntu，root 直跑），用户在浏览器里访问
`http://<内网IP>:<端口>`，运维侧在局域网内用 agent 接入。整条链路是明文 HTTP/WS，
**只建议内网使用**；对公网暴露请按 [`docs/deploy-domain.md`](deploy-domain.md) 加
TLS 边缘。

本文命令已在本地按只读或单机方式验证的范围写在对应小节；systemd 单元与防火墙
命令是服务器侧示例，替换 IP、端口和路径后再执行。

## 0. 目录布局（示例）

```text
/opt/quickrelay/
├── server        # server_linux_amd64-<deploytag> 复制过来并改名
├── server.env    # 600 权限，只放 ADMIN_PASSWORD
├── data/         # audit.jsonl 落盘目录，建议 700（服务启动时会收紧到 700）
└── downloads/    # 下载页目录：11 个二进制 + SHA256SUMS
```

别把 `server.env`、`data/` 放进 `downloads/`。下载页会把目录里所有非隐藏、合法的
文件名公开提供下载；以 `.` 开头的文件不会列出或提供下载。

## 1. 构建

在开发机仓库根目录执行，`--server-url` 必须等于最终服务的对外基地址（含端口）：

```sh
./build.sh --server-url http://192.0.2.10:18080 --deploytag lan-test
```

示例输出（实测，末段是整个产物清单）：

```text
构建 host_windows_amd64-lan-test.exe（windows/amd64）
构建 host_darwin_arm64-lan-test（darwin/arm64）
构建 host_darwin_amd64-lan-test（darwin/amd64）
构建 host_linux_amd64-lan-test（linux/amd64）
构建 host_linux_arm64-lan-test（linux/arm64）
构建 agent_windows_amd64-lan-test.exe（windows/amd64）
...
产物目录 dist/：
SHA256SUMS
agent_darwin_amd64-lan-test
agent_darwin_arm64-lan-test
agent_linux_amd64-lan-test
agent_linux_arm64-lan-test
agent_windows_amd64-lan-test.exe
host_darwin_amd64-lan-test
host_darwin_arm64-lan-test
host_linux_amd64-lan-test
host_linux_arm64-lan-test
host_windows_amd64-lan-test.exe
server_linux_amd64-lan-test
```

清单共 12 个文件：11 个二进制 + `SHA256SUMS`。

`build.sh` 通过 `-ldflags` 把服务端地址烧进 host；本机平台匹配时它会自动跑一次
`--print-server` 自检，也可以手动确认：

```sh
./dist/host_darwin_amd64-lan-test --print-server   # 回显 http://192.0.2.10:18080
```

产物清单（实测 `--deploytag lan-test`）：`agent_darwin_amd64`、`agent_darwin_arm64`、
`agent_linux_amd64`、`agent_linux_arm64`、`agent_windows_amd64.exe`、
`host_darwin_amd64`、`host_darwin_arm64`、`host_linux_amd64`、`host_linux_arm64`、
`host_windows_amd64.exe`、`server_linux_amd64`，均带 `-lan-test` 后缀，外加
`SHA256SUMS`。

`--deploytag` 建议带上：同一台服务器换构建时，文件名能区分新旧。文件名不同，下载页
会同时列出新旧两套，所以上传新 deploytag 的产物后要删掉旧 tag 的二进制再重启服务
（见第 4 节）。

## 2. 上传与校验

```sh
ssh root@192.0.2.10 'install -d -m 700 /opt/quickrelay/data /opt/quickrelay/downloads'
scp dist/* root@192.0.2.10:/opt/quickrelay/downloads/
ssh root@192.0.2.10 'cd /opt/quickrelay/downloads && sha256sum -c SHA256SUMS'
ssh root@192.0.2.10 \
  'install -m 755 /opt/quickrelay/downloads/server_linux_amd64-lan-test /opt/quickrelay/server'
```

`sha256sum -c SHA256SUMS` 每个文件都应输出 `OK`。校验失败就重新上传，不要跳过
这一步。开发机是 macOS 时用 `shasum -a 256 -c SHA256SUMS` 同样可验证。
`data/` 里的 `audit.jsonl` 含命令原文与文件路径（含改名/链接的 `target`），按敏感
数据保护：目录 700，备份同样收紧权限。

## 3. 管理员口令：只进环境文件

```sh
printf 'ADMIN_PASSWORD=%s\n' '<占位口令>' > /opt/quickrelay/server.env
chmod 600 /opt/quickrelay/server.env
```

- 环境文件一行一个 `KEY=VALUE`，不要 `export`、不要引号。
- 口令不进 `ExecStart` 和任何命令行参数：命令行对同机所有用户可见（`ps`）。服务端
  只从 `ADMIN_PASSWORD` 环境变量读取口令，不提供 `--admin-password` flag；写进
  `ExecStart` 会直接启动失败，不会静默接受。
- `EnvironmentFile=` 只在 root 可读的 600 文件里，权限收紧；轮换口令就是改这个
  文件再 `systemctl restart quickrelay`。
- `--data-dir` 指向的目录如果已经存在，服务启动时会把该目录本身的权限收紧到 700；
  里面的文件不动，仍按你给它们的权限保留。

实例内存最低建议 256 MiB：`data/` 的审计文件启动时全量加载；控制台登录的 argon2id
单次工作区 32 MiB、在途上限 2（哈希状态上限 64 MiB，不是进程峰值），20 个并发错误
口令下进程峰值实测约 150–190 MiB。192 MiB 实例可用但余量很小，需自行压测确认；
128 MiB 实例必须在环境文件里设 `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测。

## 4. systemd 单元（示例）

`/etc/systemd/system/quickrelay.service`：

```ini
[Unit]
Description=QuickRelay relay and console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/opt/quickrelay/server.env
ExecStart=/opt/quickrelay/server --port 18080 --external-url http://192.0.2.10:18080 --data-dir /opt/quickrelay/data --downloads-dir /opt/quickrelay/downloads
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload
systemctl enable --now quickrelay
systemctl status quickrelay
journalctl -u quickrelay -f
```

启动日志应出现（实测格式）：

```text
quickrelay: <UTC 时间> listening on :18080 external URL http://192.0.2.10:18080
```

不写时用默认值：`--session-ttl 30m`、`--token-ttl 5m`、
`--code-ttl 10m`，都可用同名的 flag 覆盖。限速与握手预算同样可调：
`--register-burst`、`--register-refill`、`--max-pending`、
`--max-inflight-handshakes`、`--max-handshakes-per-source`、
`--max-auth-failures`、`--handshake-timeout`，各自的环境变量与默认值见
[`README`「配置」表](../README.md#配置)。

直连部署没有反向代理：relay 看到的 `RemoteAddr` 就是真实客户端地址，**保持
`--trusted-proxy-header` 为空**。此时启动日志会多出一条「警告」（单 key 限速），
属于预期提示（监听通配地址且未配置信任头时固定出现），直连形态可以忽略。将来若把
服务挪到反代后面，按 [`deploy-domain.md`](deploy-domain.md) 开启该头，并确保边缘
覆盖它；不要一边有反代、一边让 relay 按反代地址计数。

**替代写法（drop-in）**：不想建环境文件时，用 `systemctl edit quickrelay` 建
override，写入 `[Service]` 段的 `Environment="ADMIN_PASSWORD=<占位口令>"`。它同样
不进命令行，但 unit 覆盖文件默认 0644，写完必须收紧：

```sh
chmod 600 /etc/systemd/system/quickrelay.service.d/override.conf   # 路径以 systemctl edit 提示为准
```

能读 unit 文件的用户都能读到口令，务必量好权限；权限与备份都不如单独的 600
环境文件直观，别把 unit 或环境文件放进可公开的目录。两种写法推荐 600 的
`EnvironmentFile=`。

服务监听所有接口（Linux 上通常 IPv4/IPv6 双栈）；需要限制来源时在主机防火墙上放行
内网网段。下面的示例只匹配 IPv4 网段；`ufw` 本身支持 IPv6（`IPV6=yes` 时同时维护
ip6tables），内网有 IPv6 时再按 IPv6 网段另加一条放行规则：

```sh
ufw allow from 192.0.2.0/24 to any port 18080 proto tcp     # 示例，按实际网段替换
# IPv6 按实际前缀另加一条
```

**替换 downloads 里的二进制后要处理旧文件并重启服务**：文件名不同的旧 deploytag
产物会和新产物一起列出，先删掉旧文件，再重启服务——下载页清单在启动时扫描一次，
之后新放入的文件不会出现在页面上。升级顺序、混跑风险与地址校验口径见下文
「升级顺序」小节，两个版本不要混跑。

### 升级顺序

完整口径，自 README 移入：

先升 relay，再升 host/agent。心跳已做能力协商：新 host 在 hello 里声明的 `capabilities` 列表只包含 `pong`（host 不在 hello 里声明 `file-audit`：relay 侧没有消费者，判定只认 relay 在注册确认帧里的回显），新 agent 声明的列表包含 `pong`；新 relay 只对列表含 `pong` 的声明方等待 pong 并按超时关闭；未声明的旧 host/agent 退回旧语义（ping 写成功即存活，写失败仍关闭），所以先升 relay 不会把未升级客户端的会话在心跳后掐断。先升 host/agent 时，**尚未实现 pong 协商的那一代 relay** 只检查 ping 写成功、不等待 pong，会忽略对端回的 pong，心跳同样兼容（不要把它和文件审计说的「未声明」混为一谈：已实现 pong 协商、但注册确认帧不回显 `file-audit` 的 relay 照样等 pong，心跳不受影响，被拒绝的只是文件操作）；文件审计也已做能力协商（`file-audit`）：新 relay 在注册确认帧里回显自身 capabilities，新 host 只认这份声明——未声明即拒绝，无论对面是比 kind 路由更早、会把文件帧当命令记录且 ack 不带 kind 的版本，还是已按 kind 正确记账但同样不回显该能力的版本（握手分不出这两类，host 宁可不赌）。拒绝落在打开传输文件或执行纳入审计的破坏性文件命令之前，提示升级服务端后重新启动 host，命令操作不受影响；混跑时表现为可见的拒绝而不是静默出错。默认拒绝保护的只是早于 kind 路由的那一代服务端（把文件帧记成空文本命令、ack 不带 kind、会话被误判为审计故障），而那一代从未以仓库的任何发布形态流出：kind 路由由 PR #4 落地、且已是比较基线 main 的祖先，仓库又尚无任何 tag，所以拿默认拒绝换保护，代价是这一代 main 服务端上整条 push/pull 不可用（agent 只有 exec / push / pull / quit）。不升服务端就必须给 host 显式开 `--allow-legacy-file-audit`（或 `QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT=true`），否则本会话 push/pull 与纳入审计的文件命令全量不可用；开关默认关，开与关都会在 host 窗口打两行握手提示说明现状（第一行写状态：开着仍放行、关着则拒绝；第二行写恢复步骤或残余风险），不是静默放宽；开了之后若对面真是 kind 路由之前的构建，就会吃到写错审计与假故障暂停——这正是该开关选择接受的残余风险（取舍见 CHANGELOG 与本节）。两条边界要写清：agent 侧 push 在 host 的审计闸门之前仍会先探测目标是否存在、再按需创建远端父目录（`Stat`/`MkdirAll`）；`Mkdir` 与不带 Size 位的 `Setstat`（chmod/utimes/chown）都不属受审计的破坏性操作，但在被拒绝的会话上随同一道判定被拒绝——不留空目录、不改元数据，剩下的只有只读探测（目标与各缺失层级各一次 `Stat`、再加最深那个已存在的层级一次 `Stat`、`Mkdir` 被拒后一次 `Lstat` 回查，数量随路径深度变化，不承诺「一次」；pull 的拒绝就落在打开源文件那一步），不会有字节写进目标文件、也不会有审计记录被误记成已审计的成功操作；当前 host 不自动重连，relay 升级后需重新运行 host 才恢复文件操作。涉及文件审计仍按「先升 relay」执行。升级顺序统一按「先升 relay+console（同一 server 二进制）再升 host/agent」执行，不要用新 host 接旧 server：旧 console 的 `command-result` 解析不认 `status`/`reason` 字段，新 host 在会话存活时上报的「命令被中断」结果帧（`status:"unknown"`、带 `reason`、无 `exit`）会被旧 console 落成 `completed` + `exit:0`（审计里中断命令被记成成功执行）；文件侧旧 console 能正确解析 `status:"unknown"` 的 file-result（不带 bytes/sha256），但命令侧的结果口径只有新 console 才对。relay 侧自身已拒绝无 start 的结果帧并清洗 reason，不依赖此顺序。新版 host 对服务地址的校验与发布门禁同口径（`internal/serverurl`）：带 userinfo 的地址（`https://user:pass@host` 或烧录值/`--server` 里含 `@`）、越界端口、空白/控制/格式字符、非 ASCII 主机名在启动时直接报错退出，不会去拨号——现场别误判为网络连不上；旧版 host 曾放行这类地址并表现为连接反复失败，升级后请删掉地址里的用户名密码或改用发布门禁校验过的烧录值。

新版 host 对服务地址的校验收紧为与发布门禁同一解析器（`internal/serverurl`）：
带 userinfo 的地址（如 `--server https://user:pass@relay.example.com` 或烧录值里
含 `@`）、越界端口、空白/控制/格式字符、非 ASCII 主机名都会**启动即报错退出**
（不会带着坏地址去拨号）。旧版 host 会放行这类地址、表现为连接反复失败；升级后
若看到启动报错，先检查 `--server` / 烧录值里的地址写法，不要误判成网络故障。

## 5. 首次验证

```sh
curl -I http://192.0.2.10:18080/login
curl -s http://192.0.2.10:18080/login | head -5
```

`-I` 应返回 `200 OK`。控制台页面需要登录：未登录访问 `/console`、
`/console/download` 会 302 到 `/login`；`/dl/<文件名>` 按设计公开。本地实测过
登录（`POST /login` 带同源 `Origin` 头，口令正确返回 302 进控制台）与下载页列出
全部 12 个文件（11 个二进制 + `SHA256SUMS`），`/dl/SHA256SUMS` 返回 200。

## 6. 端口被占用：换端口

```sh
sudo ss -ltnp | grep ':18080'         # 换成实际 --port；示例用 18080
```

换端口时 `--port` 与 `--external-url` **必须成对改**：

- `--port` 决定监听端口；
- `--external-url` 决定远程链接和控制台 cookie 的 scheme；下载页只输出相对链接 `/dl/<文件名>`，不依赖它。

只改其中一个，控制台能打开但链接仍指向旧端口。改完还需要重新构建并替换 host
二进制：host 的服务器地址在构建时烧录，旧的 host 仍连旧端口。

```sh
./build.sh --server-url http://192.0.2.10:18080 --deploytag lan-test
```

重新上传 `dist/` 并重启服务即可（agent 不烧录地址，但建议随构建一起替换，
保证下载页版本一致）。

## 7. HTTP 内网形态与控制台 cookie

局域网部署可以省略 TLS 边缘，直接用 `--external-url http://<内网地址>:8080` 对接明文 HTTP；此时控制台 cookie 不设 Secure（仅 `https://` 外部地址才设），登录后能正常进入控制台。

控制台只在 `--external-url` 是 `https://` 时才给会话 cookie 加 `Secure`；写成
`http://` 时不加，所以内网明文登录能正常进入控制台（PR #2 修复，见 README
「配置」表的 `--external-url` 一行）。本地已用 `http://127.0.0.1:<端口>` 实测：
登录成功、cookie 不带 `Secure`、下载页可访问。

这同时意味着控制台口令和页面数据明文过网：只在可信内网使用，别把 HTTP 形态暴露
到公网。

如果在内网形态前面再加一层 nginx/Caddy 反代，反代侧仍需配置并发连接数与请求超时；
服务端自身只把控制台请求限时 30 秒、表单体限在 64 KiB，管不到边缘侧堆积的慢连接与
连接数。

## 8. 端到端验收清单

准备：一台用户机（Windows 示例）和一台运维机，控制台用浏览器打开
`http://192.0.2.10:18080/login`。

1. 登录控制台，进入「下载客户端」，下载对应用户机平台的 host 和运维机平台的
   agent；核对页面上的 SHA-256 与本地一致。
2. 用户双击 host（Windows 会弹 UAC；Ubuntu 上 host 以 root 运行时不再提权），
   窗口显示 `配对码 XXXX-XX · 等待运维接入`。把配对码告诉运维人员。
3. 运维在控制台 `/console` 向用户索取配对码后输入批准（待接入列表只显示机器名、IP、
   系统和时间，不显示配对码）；页面展示一次性远程链接。
4. 运维机运行 `agent connect '<远程链接>'`。连接成功没有提示符，程序直接从标准输入
   逐行读命令；能执行第 5 步的命令即说明接入成功。
5. `exec <命令>` 的输出是 host 原样透传的 JSON 行（含 `stdout_tail`、`stderr_tail`
   等字段），最后一行 `"done":true` 并带退出码 `"exit":N`；`push <本地> <远程>`、
   `pull <远程> <本地>` 各跑一次，确认文件内容一致，两者完成后同样输出一行
   `"done":true` 的 JSON。
6. 打开 `/console/audit`：会话记录下应出现每条命令的时间（UTC）、命令文本、退出码；服务端
   `data/audit.jsonl` 里对应 `command-start` 与 `command-result` 两条记录，
   `completed` 的 `command-result` 一定带数字 `exit`（成功命令也是 `"exit":0`），
   与第 5 步最后一行 JSON 的 `"exit"` 一致；会话中断留下的 `unknown` 结果没有 `exit`。同一页的
   「文件传输」表格应出现第 5 步的 push/pull 记录：时间、操作/方向、远端路径、字节、
   sha256 前 16 位、状态、失败原因，`audit.jsonl` 里对应 `file-start` 与 `file-result`；
   成功的记录失败原因列显示「-」。
   传输超过 256 MiB 时照常记 `status: completed`，只在 JSON 里记
   `sha256_skipped: "超过 256 MiB"`，页面 sha256 列显示「未计算（超过 256 MiB）」；
   中途失败状态为 failed，`sha256_skipped` 记「传输未完成」，`reason` 取第一个 I/O
   错误原文（经清洗，磁盘写满时形如 `no space left on device`）；没有错误文本可引用时
   （短传）才把固定文案「传输未完成」用作 `reason`。短传指文件最终大小与本次句柄移动
   数据的最高偏移不一致，例如 pull 提前停止读取、或写入少于文件已有范围的覆盖写；
   SFTP 打开不带期望大小，客户端只写了一部分就正常关闭的推送无法由 host 核对，仍按
   实际到达内容记 completed。
   `pull` 一个不存在的远端文件时状态为 failed，`reason` 记一行打开错误
   （形如 `open <远端路径>: <系统错误描述>`；POSIX 为 `no such file or directory`，
   Windows 为本地化的系统消息），路径按远端写法记录。`无法读取文件` 要分两步看：文件信息
   （`os.Stat`）读不到时状态为 failed；传输已经完成、只是算 sha256 时读不出内容时
   状态仍是 `completed`，页面显示「完成」+「未计算（无法读取文件）」。带
   `sha256_skipped` 的记录 sha256 列都显示「未计算（原因）」。删除/改名等破坏性操作同样
   走这张表（`dir` 为 `remove`/`rmdir`/`rename` 等，改名与链接带 `target`），但
   没有 `bytes` / `sha256`，页面这两列显示「-」；当前 agent REPL 只有
   `exec`/`push`/`pull`，没有删除、改名命令，这一项由 `internal/host/sftp_test.go`
   的自动化用例覆盖，手工验证需要能向同一会话发 SFTP 请求的客户端。审计页只保留
   最近 5 分钟关闭的会话，每个会话的命令/文件表最多显示最近 200 条；更早的记录查 `audit.jsonl`。
   审计页和控制台的时间列都标注 UTC，`audit.jsonl` 也使用 UTC。
7. 断开验证，分三种情况：
   - 运维端正常结束（`quit`/`exit`，或标准输入 EOF）：agent 先给 relay 发 `bye`，
     relay 以 `agent-quit` 结束会话，host 窗口打印「运维端已结束会话。」，进程以
     退出码 0 结束（`tasklist` / `ps` 里不再有该进程）。agent 连上了但还没完成 SSH
     握手就退出（例如刚接入就 EOF）也走这条路径，打印同一句中文，不再报英文握手
     错误。
   - 运维端异常断开（进程被杀、网络中断，没来得及发 `bye`）：relay 以 `agent-lost`
     结束会话，host 打印「运维端已断开，会话结束。」。两者的区别只在关闭原因：
     `agent-quit` 是运维端主动结束，`agent-lost` 是连接意外中断。
   - 直接关闭 host 窗口：POSIX 上 host 捕获 SIGHUP，结束当前命令树后退出并打印
     「窗口已关闭，会话已结束，当前命令已终止。」；Windows 上关闭控制台会触发
     控制台关闭钩子，结束正在运行的命令树。控制台会话状态变 closed。
8. 过期验证：只启动 host、不批准，等过 10 分钟（配对码有效期默认 10 分钟，可用
   `--code-ttl` 调整），host 应显示「配对码已过期，请重新运行本程序获取新配对码。」
   并按正常结束处理（标准输出、退出码 0），与会话时限一致；重新运行 host 换新配对码
   即可。
9. 会话时限验证：批准后等到会话时限（默认 30 分钟，可用 `--session-ttl`
   调整），host 窗口应打印「会话已到时限，已自动结束。如需继续，请重新运行本程序
   获取新配对码。」，进程以退出码 0 结束；agent 是否已接入不影响这句提示和退出码。
   控制台会话状态变 closed。本次验证中，审计里该会话的关闭原因可能是 `host-lost`
   （host 先于 relay 的拆除断开）或 `ttl`（relay 先到期拆除），两者都对应时限到期。
   但 `host-lost` 本身只说明 host 断开，手动结束 host 进程同样会记 `host-lost`，
   不能反推为会话超时。

任一步不通过，先看 `journalctl -u quickrelay` 与控制台审计页，再检查端口、防火墙和
`--external-url` 是否与实际访问地址一致。

## 9. 已知限制

- 会话状态在 relay 进程内存里，单副本部署；重启服务会拆掉所有在途会话。
- 下载页清单只在启动时扫描，替换二进制后要重启服务。
- 控制台登录失败预算分按来源与全局两级：全局退避生效时会暂时挡住所有来源（包括管理
  员），匿名持续提交错误口令可以维持这个状态；管理员可等待窗口（最长 5 分钟）或重启
  服务（计数在内存里）。按来源的锁只影响该来源。取舍详见
  [`threat-model.md`](threat-model.md)「登录失败预算的取舍」。
- 持久 shell 中以后台方式（`&`）启动的进程，其 stdout 会归到之后执行的命令；
  stderr 只在命令执行期间归当前命令，空闲期到达会被丢弃。
  后台任务建议用 `--fresh`（连接级 `agent connect --fresh` 或 JSON 请求
  `"fresh":true`）或把输出重定向到文件。
- 持久 shell 与 `--fresh` 用的 shell：`$SHELL` 的程序名属于
  sh/bash/dash/ksh/mksh/pdksh/lksh/zsh/posh/yash 时照用，否则（csh/tcsh、fish
  等）回退 `/bin/sh` 并在 host 日志与窗口提示一次；哨兵协议依赖 POSIX shell 的
  fd 9 重定向，非 POSIX shell 不支持。
- 命令输出按批次回传，单行超过 16 KiB 的 stdout/stderr 按固定大小分块（不按换行
  累积），单个响应携带的 stdout 不超过约 32 KiB 批次加一个分块；agent 侧单条响应
  行超过 1 MiB 按协议违例报错并丢弃该行（正确 host 不会发出）。
- Windows 持久 PowerShell 中命令以 `exit N` 结束时，会结束整个 PowerShell 进程；
  host 以该进程的退出码（即 N）作为这条命令的退出码，后续命令在新的 PowerShell
  进程里执行（之前进程中的变量、函数与当前目录不保留），与改前的 `-Command -`
  行为一致。
- Windows 包装行出错（语法错误、`throw`）时，PS 5.1 报错信息里的「所在位置」会指向
  host 的包装行（那一行是 base64，可能回显在错误文本里）；错误仍返回给发起该命令的
  运维端，不写 host 日志。
- host 在 Ubuntu 上以 root 运行；没有 UAC，也没有二次提权提示。POSIX 上非 root 启动
  host 时通过 `sudo` 重启自身，不提供 doas/pkexec 兜底；没有 `sudo` 的环境会报「无法
  启动提权程序 sudo」，请直接以 root 运行 host。Windows 上双击
  启动时，UAC 点「否」会直接结束进程、没有窗口内提示（这是 requireAdministrator
  清单的行为）；真正运行会话后退出时，若标准输入和标准输出都是交互式控制台会暂停，
  便于看到最终原因；`--print-server`、`-h`、参数错误和提权启动器不暂停，脚本或任一侧
  重定向也不暂停。
- 审计落在 `data/audit.jsonl`，命令文本与文件路径（`path`/`target`）明文记录；
  备份和权限按敏感数据目录处理，并且不要把这个目录放进下载页。命令文本在 JSON 转义后
  超过控制帧预算时截断：约 62 KiB 纯文本以内全文记录（引号、反斜杠等转义字符会提前
  触顶），截断时保留约 8 KiB 前缀和截断标记，另附全文 `text_sha256`，可按哈希核对。
- host 结束方式与退出码：`agent-quit`、`agent-lost`、`host-lost`、`ttl`、`code-expired`、
  `relay-shutdown` 以及 relay 的保护性拆除（`stream-backpressure`、`control-overflow`、
  `control-send-overflow`）按正常结束处理，原因打印到标准输出、退出码 0（审计里仍记
  relay 给出的真实 reason）；连接类失败（`read-failed`、`heartbeat-timeout`、底层网络
  断开）打印到标准错误、退出码 1，并给中文下一步提示；握手协议/密钥错误与提权失败同样
  是标准错误 + 退出码 1。relay 关闭会话时先发 `FrameClose` 再断流，连接类原因通常经
  `ErrAfter` 的 settled 路径落地，分类规则与直接错误路径一致。
- 被 Ctrl-C 中断的命令在会话仍存活期间由 host 当场回报一条 `status: unknown`、
  `reason: 命令被中断` 的 result 记录（不带 `exit`），relay 落盘后清除该命令的在途审计
  记录；审计页显示「结果未知」并在说明列给出原因。这样反复中断不会耗尽 relay 每会话
  64 条在途审计记录的上限，会话保持可用。结果回报前会话整体断开时才由 relay 在会话关闭
  时补记 `status: unknown`。
- 运维端 Ctrl-C 对在途传输（push/pull）同样生效：agent 关闭 SFTP 子系统所在的 SSH
  通道，被阻塞的传输请求随即报错并输出「当前传输已中断」响应，会话保持可用；下一次
  传输重新打开 SFTP 子系统。SIGTERM 时先发 `bye` 并打断在途命令与传输，排在信号之后、
  还没有开始的传输与命令都不再启动（按「已终止」拒绝：传输不向 host 发请求、命令不写进
  缓存通道，两者也不写响应行；`--fresh` 单发命令走同一个入口，同样被拒）；若 REPL 循环
  在 3 秒内没有返回（例如阻塞在写输出上），agent 进程强制退出（退出码 1）。被中断的
  传输在会话仍存活期间由 host 在句柄清理时回报一条 `status: unknown`、`reason: 传输被中断`
  的 file result 记录（不带 `bytes`/`sha256`），relay 落盘后清除该传输的在途审计记录；
  否则每次中断留一条在途记录，累计 64 次后 relay 会拒绝后续所有文件传输。会话整体
  断开时仍由 relay 在会话关闭时补记 `status: unknown`。
- 上面这句「句柄清理时回报」有例外：pkg/sftp 的 `Serve` 先等在途请求的工作协程退出
  （`wg.Wait`）再遍历未关闭的句柄调 `TransferError`/`Close`，所以传输的本地 I/O 卡在
  不会返回的内核系统调用里时（打开无写端的 FIFO、挂死的 NFS/SMB 等），句柄清理与这条
  unknown 回报都会延后到系统调用返回；这段时间该传输占住 relay 每会话 64 条在途文件
  记录之一，累计满后该会话的文件操作被拒，直到系统调用返回或会话结束（会话结束时由
  relay 的关闭清扫补记 unknown）。这是已知边界，不是静默丢记录。
- 重签链接是两步确认：点「重签链接」先进入确认页（不撤销旧链接），确认后才撤销并签发新
  链接；页面不依赖内联脚本（控制台 CSP 为 `default-src 'none'`，没有 `script-src`）。
- 心跳默认每 30s 发 ping、每次 ping 写与等 pong 各 10s 上限（`--heartbeat-interval` /
  `--heartbeat-timeout`，环境变量 `QUICKRELAY_HEARTBEAT_INTERVAL` /
  `QUICKRELAY_HEARTBEAT_TIMEOUT`）；只对 hello 的 `capabilities` 列表包含 `pong` 的
  host/agent 等待 pong（host 与 agent 的列表都只有 `pong`；`file-audit` 不在 hello 声明里，判定只看注册确认帧），列表里没有
  `pong` 的旧对端保持「ping 写成功即存活」。ping/pong 与 32 KiB
  流帧共用单写队列，极慢链路（约 <3–5 KB/s 或严重拥塞）可能 10s 内发不出或回不来而误关
  活跃会话，需按链路调大超时。
- 持久 shell（POSIX）执行命令时命令的 stdin 指向 `/dev/null`（exec 协议不带 stdin），
  哨兵行只走独立 fd 9（原始 stdout 的副本），由 host 校验会话 marker 后从输出中剥离，
  不会出现在返回给 agent 的 stdout/stderr 里。marker 不是针对已授权运维的安全边界
  （运维本来就能执行任意命令）；同一 shell 进程内的命令仍可能通过 shell 自己保留的
  原 stdin fd（如 bash/zsh/sh 的 `/dev/fd/10`）读到 marker，伪造哨兵行提前结束命令或
  伪造退出码。该机制只避免命令无意读走后续 wrapper 行，不防主动伪造。
