# 域名、证书与边缘接入

QuickRelay 不绑定任何域名服务商。只要域名能解析到部署入口、边缘能终结 TLS 并把
WebSocket 请求转发到 relay，套餐即可工作。

## 需要准备的三件事

1. **DNS 记录**：A/AAAA 指向服务器 IP，或 CNAME 指向平台分配的域名。
2. **证书**：边缘（nginx/Caddy/Cloudflare/PaaS）持有对外域名证书；relay 自身不读证书。
3. **WebSocket 转发**：`/ws/` 路径允许 HTTP/1.1 Upgrade；普通 HTTPS 页面照常代理。

服务端启动时把 `QUICKRELAY_EXTERNAL_URL` 配成对外 HTTPS 基地址，控制台签发的远程
链接和 host 的连接地址都以它为准；改域名后同步改这个变量并重启/重新部署。

## Cloudflare 托管域名

- **代理模式（橙色云）**：Cloudflare 免费版支持 WebSocket。SSL/TLS 模式选
  `Full (strict)`，源站用 Cloudflare Origin Certificate 或公共证书；源站只开放 443。
  WebSocket 不需要额外开关，但如果账号里开了 WAF 规则或 “WebSocket 关闭”之类设置，
  要放行 `/ws/`。
- **DNS-only（灰色云）**：等效直连，证书与反代完全按自托管处理，适合已有 nginx/Caddy
  的服务器。
- 大文件 push/pull 走的是 SSH 通道内的 SFTP 数据，Cloudflare 只看 WebSocket 帧，
  不受 100MB 上传限制影响；但边缘空闲超时可能断开长时间无数据的连接，relay 每 30 秒
  发一次心跳 ping 控制帧（JSON 控制帧，不是 WebSocket 协议层 ping），通常足以保活。

## 阿里云 DNS / DNSPod / 其他解析服务

1. 添加 A/AAAA 或 CNAME 记录指向入口。
2. 证书在服务器上用 acme.sh、certbot 或云厂商证书服务申请；nginx/Caddy 模板可直接引用。
3. 与宿主机其他服务共用 443 时，用 `server_name`/SNI 分流：把
   `deploy/nginx.conf.tmpl` 复制成独立 site 配置，替换域名、证书路径和 upstream 端口，
   不要覆盖已有站点。
4. Caddy 用 `deploy/Caddyfile.tmpl`，每个域名一个 block，Caddy 自动申请证书并处理 WS。

## 可信代理头与来源 IP

只有在「唯一一层、由自己管控、会覆盖该头」的反向代理后面，才给 relay 配
`--trusted-proxy-header X-Forwarded-For`（或 `QUICKRELAY_TRUSTED_PROXY_HEADER=X-Forwarded-For`）。
relay 与 console 只把该头的**最右一跳**当作来源地址：随附 nginx 模板用
`$remote_addr` 覆盖，Caddy 模板用 `header_up X-Forwarded-For {remote_host}`
覆盖，客户端自带的伪造首项不会生效。不要在多级 CDN/反代链上直接开启；当前实现
不支持从可信端解析多级链。PaaS 平台默认不要开启，除非确认平台只设置一层且会覆盖
客户端输入。

`deploy/docker-compose.yml` 已经把这个变量默认设为 `X-Forwarded-For`，并用单横线
插值 `${QUICKRELAY_TRUSTED_PROXY_HEADER-X-Forwarded-For}`：变量**未设置**时取默认；
显式设为**空串**则配置为空，关闭信任（直连、或边缘不改写 XFF 的部署必须这样关，
否则伪造 XFF 可绕过每来源限速）。不用 compose、自己起进程时，按上面的 flag/env
补上。只把 nginx/Caddy 配好、却不给 relay 开这个头，所有客户端在 relay 眼里就是
反代的一个地址：一个人用 5 次注册、16 个半开 upgrade 或 10 个垃圾 agent-hello 就能
让对应入口（注册、host 或 agent 接入）对所有用户不可用。host 与 agent 的在途握手
预算已各自计数（各自的 128 全局 / 16 per-source）：一端被打满不会让另一端 429，
要两端都停需分别打满；待批准会话上限（100）仍是全局共用。

relay 无法判断自己前面有没有反代，因此启动时会给出对应的提示：未配置该头时打一条
「单 key 限速」warning（直连部署可忽略，反代部署看到它就应该补配置）；配置了该头时
打一条 info，说明 relay 已按该头计来源，**边缘必须覆盖它、不能追加或透传客户端值**。
多级 CDN/反代链和 PaaS 透传路由器都属于「客户端值可能到达 relay」的形态：要么在
最内层边缘用 `$remote_addr` 覆盖后再开启，要么保持为空、接受共享单 key 限速。

预算本身可用 `--max-inflight-handshakes`、`--max-handshakes-per-source`、
`--register-burst`、`--register-refill`、`--max-pending`、`--max-auth-failures`、
`--handshake-timeout` 调整，各自的环境变量与默认值见 README「配置」表；host 与
agent 的在途握手各自计数。

## 反代要点

- `/ws/` 必须带 `Upgrade` 与 `Connection: upgrade` 头，且关闭响应缓冲
  （nginx 的 `proxy_buffering off`）；`proxy_read_timeout` 至少 1 小时。
- **必须保留 `Host`**，并让它与浏览器地址的 host（含非默认端口）一致：控制台所有状态变更
  POST 都用浏览器 `Origin` 与 `r.Host` 做同源校验，反代把 Host 改写成上游地址（如
  `127.0.0.1:8080`）后登录、批准、重签和登出都会返回 403。nginx 用
  `proxy_set_header Host $http_host`（`$host` 会丢掉非默认端口），Caddy 默认透传原始 Host。
- `client_max_body_size` 只影响普通 HTTP 请求，SSH/SFTP 数据在 WebSocket 帧里。
- 如果一定要在前面再加一层 CDN，确认它支持 WebSocket，并把空闲超时设到大于 relay 的
  ping 间隔（30 秒）。
- 反代侧仍要配置并发连接数与请求超时（例如 nginx `limit_conn`/`proxy_read_timeout`、
  Caddy 的连接限制）：源站只把控制台请求限时 30 秒、表单体限在 64 KiB，管不到边缘
  侧堆积的慢连接与连接数。
- 控制台页面由源站附带 `Content-Security-Policy`、`X-Frame-Options: DENY`、
  `X-Content-Type-Options: nosniff`；外部地址是 HTTPS 时另带 HSTS。反代不要删改这些
  响应头。
- 控制台登录失败预算分按来源与全局两级：全局退避生效时会暂时挡住所有来源（包括管理
  员），匿名持续提交错误口令可以维持该状态；管理员可等待窗口（最长 5 分钟）或重启
  服务（计数在内存里）。按来源的锁只影响该来源，取舍见
  [`threat-model.md`](threat-model.md)「登录失败预算的取舍」。

## 验证

```sh
dig +short <域名>
curl -I https://<域名>/login
```

浏览器登录控制台后批准一次会话；host 窗口不会打印新的状态行，接入是否成功以 agent
端能否执行命令为准。Agent 执行 `exec echo ok` 后，输出是 host 原样透传的 JSON 行：
含 `ok` 的 `"stdout_tail"`，最后一行 `"done":true` 且 `"exit":0`。若控制台能打开但
host 连不上，优先检查反代是否转发 `/ws/host` 与 `/ws/agent` 的 Upgrade 请求。
