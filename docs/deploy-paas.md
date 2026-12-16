# PaaS 部署（Fly.io 正式验证；Railway / Render / Koyeb 社区示例）

Fly.io 是唯一做过完整部署验证的平台。Railway、Render、Koyeb 的段落是社区适配
示例，按平台文档自行调整，不承诺正式支持；任何平台只要满足下面三条即可运行。

relay 与 Web 控制台是同一个进程，只监听明文 HTTP/WS。PaaS 平台的边缘负责 TLS，
进程需要的只有：

1. 监听平台分配的端口（服务端读 `PORT` 环境变量，`--port` 可覆盖）。
2. 配置三个变量：`QUICKRELAY_EXTERNAL_URL`（平台分配的 HTTPS 域名）、
   `ADMIN_PASSWORD`（控制台口令）、`QUICKRELAY_DATA_DIR=/data`（审计落盘）。
3. 把 `data` 放到持久卷；没有持久卷时审计只在实例生命周期内可查。

WebSocket 不需要额外配置：所有平台都支持 HTTP/1.1 Upgrade，relay 的 `/ws/host`
与 `/ws/agent` 走同一条边缘链路。远程 SSH 流量由 SSH 自身加密，平台只看得到密文。

## 通用限制（先读，再选平台）

- **单副本**：会话状态在进程内存里，桥接也发生在进程内。多副本/自动横向扩容会把
  host 和 agent 拆到不同实例，隧道直接断。只跑一个实例，不要开 autoscaling。
- **内存**：实例最低建议 256 MiB。控制台登录的 argon2id 单次工作区 32 MiB、
  在途上限 2（哈希状态上限 64 MiB，不是进程峰值），20 个并发错误口令下进程峰值
  实测约 150–190 MiB；192 MiB 可用但余量很小，需自行压测确认；128 MiB 实例需要
  `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测，`data/` 的审计文件在启动时全量
  加载。
- **休眠/缩容**：免费档常见的 scale-to-zero、闲置休眠会在无人操作时杀掉进程，
  正在等待或已经建立的隧道随之断开。要跑真实会话，把实例设为常驻（通常需要付费档）。
- **出站与端口**：host 只做出站 wss，不需要入站端口，平台防火墙无需放行额外端口。
- **审计卷**：容器文件系统重启即丢。把 `/data` 挂到平台的持久卷/磁盘；没有持久化时
  明确接受“审计只保留到本次实例结束”。
- **冷启动与唤醒预算**：免费实例从休眠到进程可服务通常需要 30–60 秒。host 默认用
  90 秒的总预算退避重试注册，窗口显示「服务端唤醒中(第 N 次尝试)」；可用
  `host --wake-budget <时长>`（如 `120s`，默认 0 表示内置 90s）调整这个总预算。
  如果平台冷启动更慢，部署文档建议保持实例常驻，而不是无限期延长 host 的等待。
- **来源 IP 与限速**：PaaS 边缘通常自行设置 `X-Forwarded-For`，但追加/覆盖行为各平台
  不同。默认保持 `--trusted-proxy-header` 为空（按平台边缘地址计数）；只有确认平台
  是唯一一层并覆盖该头时才开启，否则按来源限速会退化或可被伪造首项绕过。开启后启动
  日志会多一条 info，提示边缘必须覆盖该头；直接起进程时，不设置该变量与显式设为空串
  （`QUICKRELAY_TRUSTED_PROXY_HEADER=`）都等于关闭信任（compose 示例用单横线插值，
  未设置才套用默认的 `X-Forwarded-For`，要关闭就显式设空）。未开启时启动
  日志会出现一条「单 key 限速」warning，属预期；预算可用 `--register-burst`、
  `--max-inflight-handshakes`、`--max-handshakes-per-source`、`--max-auth-failures`
  等调整（见 README「配置」表）。若平台只给一个出口地址且不覆盖该头，任何人都能
  用少量匿名连接打满所有人的注册与握手预算——优先选会覆盖该头的平台，或接受这一
  共享预算的风险；透传客户端自带 XFF 的平台不要开启信任。
- **控制台登录退避**：登录失败预算分按来源与全局两级；全局退避生效时会暂时挡住所有
  来源（包括管理员），匿名持续提交错误口令可以维持这个状态。管理员可等待窗口（最长
  5 分钟）或重启实例（失败计数在内存里）。按来源的锁只影响该来源。取舍详见
  [`threat-model.md`](threat-model.md)「登录失败预算的取舍」。
- **控制面可见性**：PaaS 平台边缘终结 TLS，因此配对码、机器名、审计文本与公钥对平台
  可见；SSH/SFTP 数据面在正常转发时仍为端到端加密。完整边界见
  [`threat-model.md`](threat-model.md)。

## Fly.io

1. 在仓库根目录创建 `fly.toml`（示例，按项目名与区域调整）：

   ```toml
   app = "quickrelay-example"
   primary_region = "hkg"

   [build]
     dockerfile = "Dockerfile"

   [http_service]
     internal_port = 8080
     force_https = true
     auto_stop_machines = false
     min_machines_running = 1
   ```

2. 设置变量并部署：

   ```sh
   fly secrets set ADMIN_PASSWORD='<控制台口令>' \
     QUICKRELAY_EXTERNAL_URL='https://quickrelay-example.fly.dev'
   fly deploy
   ```

3. 审计持久化：`fly volumes create quickrelay_data --size 1`，并在 `fly.toml` 里把卷
   挂到 `/data`（`[mounts] source = "quickrelay_data" destination = "/data"`）。
   `auto_stop_machines = false` 与 `min_machines_running = 1` 是隧道可用的前提。

## Railway（社区示例）

1. New Project -> Deploy from GitHub repo，Railway 自动识别 `Dockerfile`。
2. 在 Variables 里设置 `ADMIN_PASSWORD`、`QUICKRELAY_EXTERNAL_URL=https://<app>.up.railway.app`、
   `QUICKRELAY_DATA_DIR=/data`；`PORT` 由平台注入，不要手动覆盖。
3. Networking 里生成 HTTPS 域名后，用该域名填 `QUICKRELAY_EXTERNAL_URL` 并重新部署。
4. 挂载 Volume 到 `/data`；免费额度下实例可能休眠，休眠期间隧道不可用。

以上来自社区实践，未做正式回归；平台行为变化时不保证与 Fly.io 相同的体验。

## Render（社区示例）

1. New -> Web Service -> Docker，仓库根目录的 `Dockerfile` 会被使用。
2. Environment 里设置与上面相同的三个变量；Render 注入 `PORT`。
3. 健康检查路径填 `/login`。
4. 免费实例闲置后会休眠；需要稳定隧道时选择常驻实例。持久磁盘挂到 `/data`。

## Koyeb（社区示例）

1. Create Service -> GitHub -> Dockerfile 构建，端口填 `8080`（Koyeb 同时注入 `PORT`）。
2. 环境变量同上；Region 选就近区域。
3. Scale 设为固定 1 个实例，关闭 autoscaling/scale-to-zero。
4. 需要审计跨重启保留时挂载卷到 `/data`。

## 社区平台通用说明

Railway、Render、Koyeb 及类似平台未纳入仓库的正式验证矩阵。部署前按上文通用限制
核对三点：单副本、常驻不休眠、持久卷；然后按平台自己的 WebSocket/端口文档验证。
发现问题请开 issue 描述平台与现象，而不是把它当作已支持契约。

## 部署后自检

```sh
curl -I https://<域名>/login                 # 200
curl -I https://<域名>/ws/host               # 400/426 之类的升级错误即可，说明路由到了 relay
```

然后在用户机运行 host，控制台应出现待接入会话；若停在“等待运维接入”且控制台无记录，
先检查平台日志里的 `/ws/host` 请求是否被边缘拒绝（有些平台默认关闭 WebSocket，需要在
设置里打开）。发布用的 host 产物应在构建时用 `./build.sh --server-url https://<域名>`
烧录地址，运行时 `host --print-server` 可核对。
