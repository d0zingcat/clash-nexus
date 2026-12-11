# Clash Nexus

将 Clash (mihomo) YAML 配置文件转换为多种代理工具格式。

也支持以 Loon `.conf` 作为输入，转换为 Clash/Mihomo YAML、sing-box、Egern 或 Quantumult X：

```bash
./clash-nexus -source loon -target clash input/loon.conf
./clash-nexus -source loon -target qx input/loon.conf
```

API、文件上传与订阅地址均可传入 `source=loon`。无法无损映射的 Loon 段或参数会以 warning 返回；例如脚本、复写、插件和未实现的传输参数不会静默丢弃。

Go 实现，无需安装任何运行环境，直接下载二进制即可使用。

## 快速开始

```bash
make build

# 转换为 Egern
./clash-nexus -target egern input/clash.yaml

# 转换为 Loon
./clash-nexus -target loon input/clash.yaml

# 转换为 sing-box
./clash-nexus -target singbox input/clash.yaml

# 转换为 Stash
./clash-nexus -target stash input/clash.yaml

# 指定输出路径
./clash-nexus -target loon -input input/clash.yaml -o output/custom.conf

# 启动本地网页和转换 API
make serve
```

启动后打开 `http://127.0.0.1:8080`，可以粘贴 YAML、上传文件或输入远程 Clash 配置 URL，选择目标格式后预览并下载转换结果。

## Web/API

### 本地网页

```bash
make install
make serve
```

默认只监听 `127.0.0.1`。网页使用 React + Tailwind + shadcn/ui 风格组件，`pnpm run web:build` 会把前端产物输出到 `internal/web/static/`，随后由 Go 二进制内置。

### Docker

```bash
make docker-build
make docker-run
```

容器默认监听 `0.0.0.0:8080`，访问 `http://127.0.0.1:8080`。

GitHub Actions 会在 `main` 分支和 `v*` tag 上构建并推送镜像到 GHCR：

```text
ghcr.io/<owner>/<repo>:latest
ghcr.io/<owner>/<repo>:sha-<commit>
ghcr.io/<owner>/<repo>:vX.Y.Z
```

### 转换接口

```bash
# 查看支持目标
curl http://127.0.0.1:8080/api/targets

# 通过粘贴 YAML 转换
curl -X POST http://127.0.0.1:8080/api/convert \
  -H 'Content-Type: application/json' \
  -d '{"target":"loon","yaml":"rules:\n  - MATCH,DIRECT\n"}'

# 通过远程 URL 转换
curl -X POST http://127.0.0.1:8080/api/convert \
  -H 'Content-Type: application/json' \
  -d '{"target":"egern","url":"https://example.com/clash.yaml"}'

# 可直接填入客户端的订阅转换地址
curl 'http://127.0.0.1:8080/api/subscribe?target=loon&url=https%3A%2F%2Fexample.com%2Fclash.yaml'

# 节点订阅直通（无需完整 Clash 配置，URL 原样写入目标配置由客户端拉取）
curl -X POST http://127.0.0.1:8080/api/convert/subscription \
  -H 'Content-Type: application/json' \
  -d '{"target":"egern","urls":["https://example.com/sub1"],"groupType":"url-test"}'

# 直通结果同样可订阅（type 为 select、url-test、fallback 或 load-balance）
curl 'http://127.0.0.1:8080/api/subscribe/subscription?target=egern&url=https%3A%2F%2Fexample.com%2Fsub1&type=url-test'

# 通过文件上传转换
curl -X POST http://127.0.0.1:8080/api/convert/file \
  -F target=loon \
  -F file=@input/example.yaml
```

远程 URL 第一版只允许 `http` / `https`，请求超时为 10 秒，输入大小限制为 5 MiB。

## 支持的转换目标

| 目标 | 格式 | 默认输出路径 |
|------|------|------------|
| `loon` (默认) | `.conf` (INI-like) | `output/loon.conf` |
| `singbox` | `.json` | `output/singbox.json` |
| `egern` | `.yaml` | `output/egern.yaml` |
| `stash` | `.yaml` | `output/stash.yaml` |

### 展开 proxy-providers

使用 `-expand-proxy-providers` 可以在转换前抓取所有 `proxy-providers`，把其中的节点固定写入目标的节点列表和策略组，并移除 `use` 语法：

```bash
# 把只提供 Clash 订阅的服务商节点直接内联到 Loon 配置
./clash-nexus -target loon -expand-proxy-providers input/clash.yaml

# 同样适用于 Egern、Quantumult X、Stash 和 Clash
./clash-nexus -target egern -expand-proxy-providers input/clash.yaml
```

适用于服务商订阅只返回 Clash 格式、目标客户端（如 Loon）无法直接解析的情况。展开时会以 `User-Agent: clash.meta` 请求订阅，并保留 provider 的 `header`、`filter`、`exclude-filter`、`exclude-type`；抓取失败会以 warning 返回，相关策略组回退到 `DIRECT`。

展开不是把 Clash 节点原样照搬，而是先进入目标转换器，按目标格式重新生成节点定义：

- Loon 写入 `[Proxy]` 行，Quantumult X 写入 `[server_local]`，Egern / Stash 写入各自的 YAML 结构
- 目标不支持的节点类型或字段会被跳过并返回 warning，策略组中的失效引用同步移除；原有成员全部失效的组使用 `REJECT` / `reject`，避免意外直连。直接引用已删除节点的规则也使用 `REJECT` 并返回 warning，保留匹配条件和规则顺序。
- 字段名差异会按目标修正，例如 Stash 的 Hysteria2 使用 `auth`、`up-speed`、`down-speed`，转换时会从 Clash 的 `password`、`up`、`down` 自动映射
- Loon 中节点重名时使用 `provider - name` 而不是 `[provider] name`，避免行首 `[` 被当成 section header

Web 页面、`/api/convert` 和 `/api/subscribe` 同样支持该选项：JSON 字段 `expandProxyProviders`，或订阅参数 `expand_proxy_providers=1`。

### 节点订阅直通

网页新增「订阅链接」页签：填写 1–10 个节点订阅 URL（每行一个）并选择策略类型（`select`、`url-test`、`fallback`、`load-balance`，默认 `url-test`），即可生成目标配置，订阅 URL 原样写入目标的原生订阅引用，由客户端拉取，服务端不抓取解析：

| 目标 | 订阅引用位置 | 说明 |
|------|------------|------|
| `egern` | `policy_groups[].urls`（纯订阅组为 `external`） | 输出组名为「订阅优选」，并附带 `MATCH` 默认规则 |
| `loon` | `[Remote Proxy]` + `[Proxy Group]`/`[Remote Filter]` | 写入时 Loon 转换器会联网校验一次，仅用于警告提示 |
| `qx` | `[server_remote]` + `[policy]` | 通过 `resource-tag-regex` 引用订阅 |
| `clash` / `stash` | `proxy-providers` + `proxy-groups`（`use`） | 原生透传 |
| `singbox` | — | sing-box 无订阅引用能力，直通模式明确拒绝，请用完整配置转换 |

CLI 同样支持：`./clash-nexus -target egern -subscription-urls https://example.com/sub1,https://example.com/sub2 -subscription-type url-test`（不可与输入文件混用）。

## Tailscale 转换

| target | 行为 |
| --- | --- |
| `clash` | 原样保留节点字段与引用 |
| `singbox` | 转为 sing-box 1.12+ 的 `endpoints`，不要求 `server` / `port`；映射登录、状态目录、子网路由、出口与拨号字段 |
| `stash` | 保留官方支持的登录、设备名、控制面、出口、`auto-route-disabled`、`direct-peer-udp` 和 `dialer-proxy`；不支持的 Mihomo 字段删除并警告 |
| `egern` | 按 Egern 源码编辑器导出结构生成 `tailscale` 节点；映射登录、设备名、控制面、指定出口与代理链，保留规则和策略组引用 |
| `loon` / `qx` | 当前转换器跳过节点并警告，清理策略组引用；直接引用该节点的规则改为拒绝 |

sing-box 的 endpoint 不支持 Mihomo 的 `udp: false` 开关，此时会提示差异。Mihomo 的 `exit-node: auto:any` 没有已核实的 sing-box 等价配置，节点会被跳过，引用它的规则拒绝流量；请指定出口名称或 IP。

Stash 未设置 `exit-node` 时会自动选择可用出口，并默认自动接管 Tailnet 路由；这与 Mihomo 的行为不同，转换时会返回 warning。Stash 不接受此处的 Mihomo `state-dir`、`accept-routes`、`udp`、`ephemeral` 等字段。

Egern 字段结构依据用户提供的 App 源码编辑器导出截图：`proxies: [{tailscale: {...}}]`。映射 `auth-key` → `auth_key`、`control-url` → `control_url`、`exit-node` → `exit_node`；有密钥时关闭 `interactive_login`，无密钥时启用交互登录。输出 `auto_add_magic_dns_rule: false`，由原有规则决定流量去向；IPv6/IPv4 优先映射为 `prefer_ipv6`，严格限制地址族则警告。`state` 的含义尚未确认，因此不会将 Mihomo 的 `state-dir` 写入该字段。`accept-routes`、`ephemeral`、`exit-node-allow-lan-access` 等未核实映射的字段省略并警告，`auto:any` 出口跳过节点并拒绝受影响流量。此结构尚未做 Egern 真机导入与连通性测试。

依据：[Mihomo](https://wiki.metacubex.one/config/proxies/tailscale/)、[sing-box](https://sing-box.sagernet.org/configuration/endpoint/tailscale/)、[Stash](https://stash.wiki/en/proxy-protocols/proxy-types#tailscale)、[Egern 配置文档](https://egernapp.com/docs/configuration/proxies/)。

## Loon 转换

### 节点协议

| Clash | Loon |
|-------|------|
| trojan | trojan |
| ss | Shadowsocks |
| vmess | vmess |
| vless | VLESS |
| hysteria2 | Hysteria2 |
| wireguard | WireGuard |
| anytls | AnyTLS |

目标为最新 Loon 文档：节点及订阅 `server-dns` 需要 3.5.2 (996)+，`include-tun` 需要 Build 1007+，`DOMAIN-WILDCARD` 需要 Build 1008+。

### 配置段落映射

| Clash | Loon | 说明 |
|-------|------|------|
| `proxies` | `[Proxy]` | 本地节点 |
| `proxy-providers` | `[Remote Proxy]` | 远程订阅 |
| `proxy-groups` (use + filter) | `[Remote Filter]` | 节点筛选器 |
| `proxy-groups` | `[Proxy Group]` | 策略组 (select/url-test/fallback/load-balance) |
| `dialer-proxy` | `[Proxy Chain]` | 代理链 |
| `rules` | `[Rule]` | 本地规则 |
| `rule-providers` | `[Remote Rule]` | 远程规则订阅 |
| `dns` | `[General]` dns-server/doh-server/doq-server/doh3-server | DNS 配置 |
| `hosts` | `[Host]` | 域名映射 |
| `dns.proxy-server-nameserver` | 节点及 `[Remote Proxy]` 的 `server-dns` | 单独用于节点域名解析，保留完整列表并加引号；DoT、路由附加选项及专用 policy 警告并留待手动配置 |
| `tun.route-address` | `[General] include-tun` | 仅在 tun 启用时转换 IPv4 CIDR；添加到 Loon 默认路由，不能替换其默认路由表 |
| `DOMAIN-WILDCARD` | `[Rule] DOMAIN-WILDCARD` | 保留 `*`、`?`、`[...]` |

### 自动处理

- `RULE-SET` 规则自动转为 `[Remote Rule]`，blackmatrix7 的 URL 自动从 Clash 格式转为 Loon 格式
- `MATCH` 规则自动转为 `FINAL`
- `dialer-proxy` 节点自动生成 `[Proxy Chain]` 条目，策略组中的引用同步替换
- `proxy-providers` 的 `filter` 正则自动转为 `[Remote Filter]` 的 `NameRegex`
- 配置 SubStore 解析器以兼容各类订阅格式
- 节点保留 IP 解析策略、证书 SHA-256 指纹、受支持的 TLS profile 和 TFO；SOCKS5 TLS 显式写入 `over-tls=true`
- Hysteria2 保留 Salamander 密码、跳端口、固定跳转间隔、ALPN 和下载带宽（换算为 Mbps）；AnyTLS 保留 idle-session-timeout
- WireGuard 保留多个 peer、Base64 reserved、IPv6 endpoint、双栈 DNS 和 `persistent-keepalive`，使用最新文档的 `keepalive` 字段
- 订阅检查接受原生 Loon 节点、URI，以及带 `[General]` / `[Host]` / `[Proxy]` 的订阅文件（含整体 Base64 编码）
- Loon 未文档化的 gRPC/h2 等传输、实际不等价的 Trojan HTTP、Hysteria2 Gecko/Realm 和随机跳转间隔会跳过并警告

2026-10-27 的来源、版本要求和边界见 [Loon 文档审计](docs/fixes/2026-10-27-loon-current-docs.md)。
- 转换时自动拉取每个 `proxy-providers` 的订阅 URL，校验内容是否为**通用节点格式**（见下文注意事项）
- 使用 `-expand-proxy-providers` 时，节点会被抓取并写入 `[Proxy]`，`[Remote Proxy]` 与 `[Remote Filter]` 留空，策略组直接引用静态节点

## sing-box 转换

输出为 sing-box **1.12+** 的 JSON 配置，覆盖 `log`、`dns`、`inbounds`、`outbounds`、`route` 和 `experimental.clash_api`。

### 节点协议

| Clash | sing-box | 说明 |
|-------|----------|------|
| ss | shadowsocks | 支持 `obfs`、`v2ray-plugin` |
| vmess | vmess | 支持 ws/grpc/h2/http/httpupgrade/quic transport |
| vless | vless | 支持 Reality、flow、uTLS fingerprint |
| trojan | trojan | 支持 ws/grpc 等 transport |
| hysteria2 | hysteria2 | 支持端口跳跃、obfs、带宽 |
| hysteria | hysteria | 支持 auth/auth-str、端口跳跃 |
| tuic | tuic | 支持拥塞控制、UDP relay mode、0-RTT |
| wireguard | wireguard endpoint | 输出到顶层 `endpoints`，需要 sing-box 1.11+ |
| socks5 | socks | — |
| http | http | TLS 时自动启用 `tls` |
| anytls | anytls | 需要 sing-box 1.12+ |
| snell | snell | 仅支持 v4/v6，需要 sing-box 1.14+ |
| **ssr** | — | ❌ 不支持，输出 warning 并跳过 |

### 配置映射

| Clash | sing-box |
|-------|----------|
| `mixed-port` / `port` / `socks-port` | `mixed` / `http` / `socks` inbound |
| `redir-port` / `tproxy-port` | `redirect` / `tproxy` inbound |
| `tun` | `tun` inbound |
| `proxies` | `outbounds` |
| `proxies` (wireguard) | `endpoints` |
| `proxy-providers` | 自动抓取并展开到 `outbounds` |
| `proxy-groups` (select / url-test) | `selector` / `urltest` outbound |
| `proxy-groups` (fallback / load-balance) | 映射为 `urltest` / `selector` 并输出 warning |
| `rules` | `route.rules`，`MATCH` 写入 `route.final` |
| `rule-providers`（`.srs` / `.json`） | `route.rule_set`（remote） |
| `rule-providers`（Clash YAML / Surge `.list`） | 自动抓取并转换为 `route.rule_set`（inline） |
| `GEOIP` / `GEOSITE` | 自动生成 SagerNet `sing-geoip` / `sing-geosite` 远程 rule-set |
| `dns.nameserver` / `fallback` | `dns.servers`（udp/tcp/tls/https/quic/h3） |
| `dns.nameserver-policy` | `dns.rules` |
| `dns.enhanced-mode: fake-ip` | `fakeip` DNS server + DNS rule |
| `hosts` | `hosts` DNS server + DNS rule |
| `external-controller` / `secret` / `external-ui` | `experimental.clash_api` |

### sing-box 注意事项

- `proxy-providers` 没有 sing-box 原生对应，转换时会自动抓取并展开为静态 `outbounds`；抓取失败会输出 warning，相关策略组回退到 `DIRECT`。`-expand-proxy-providers` 对 sing-box 已不再必需，但仍兼容。
- Clash YAML / Surge `.list` 格式的 `rule-providers` 会在转换时自动抓取，并转换为 sing-box `inline` rule-set；`.srs` / `.json` 则保留为远程 rule-set。抓取失败、格式不支持或包含无法映射的规则时会输出 warning，并跳过对应规则。
- 因此 sing-box 目标在存在 `proxy-providers` / 非 `.srs`/`.json` 的 `rule-providers` 时需要联网；纯本地配置不受影响。
- `GEOIP,LAN` 映射为 `ip_is_private`；其他 `GEOIP`/`GEOSITE` 会生成远程规则集，首次启动需要联网下载。
- `sniffer`、`experimental` 等 Clash 专属段不会静默丢弃，会以 warning 返回。
- `wireguard` 节点输出为顶层 `endpoints`，不再使用已移除的 WireGuard outbound。
- `tun.auto-redirect` 仅 Linux 支持；在 macOS/Windows 上运行时会报错，请按需删除该字段。

## Egern 转换

### 节点协议

| Clash | Egern | 说明 |
|-------|-------|------|
| trojan | trojan | ✅ |
| ss | shadowsocks | ✅ |
| vmess | vmess | ✅，支持 ws/wss/h2/http/tls/reality/grpc transport |
| vless | vless | ✅，支持 ws/wss/h2/http/tls/reality/grpc transport |
| hysteria2 | hysteria2 | ✅ |
| anytls | anytls | ✅，显式保留 Clash 的证书校验行为 |
| tuic | tuic | ✅，v5 UUID/password；v4 token 不支持 |
| wireguard | wireguard | ✅，单 peer 简写；多 peer、受限 allowed-ips、AmneziaWG 跳过并警告 |
| snell | snell | ✅，v1–v4，http/tls 混淆；v5 和其他混淆跳过并警告 |
| ssh | ssh | ✅，密码或未加密的内联私钥，保留 host-key；私钥路径和口令不支持 |
| socks5 | socks5 / socks5_tls | ✅，保留 TLS |
| http | http / https | ✅，保留自定义 headers |
| **ssr** | — | ❌ **不支持**，转换时输出 `[WARNING]` 并跳过 |

> 跳过的节点会在 stderr 输出警告，例如：
> ```
> [WARNING] skipping proxy "my-ssr-node" (type: ssr) — not supported by Egern
> ```

### 配置映射

| Clash | Egern | 说明 |
|-------|-------|------|
| `proxies` | `proxies` | 本地节点 |
| `proxy-providers` (use 引用) | `policy_groups[].external` | 外部订阅策略组 |
| `proxy-groups` (同时含 proxies/use) | 原生策略组的 `policies` + `urls` | 静态节点与订阅节点进入同一个选择池，不再生成辅助订阅组 |
| `proxy-groups` (select) | `policy_groups[].select` | 手动选择策略组 |
| `proxy-groups` (url-test) | `policy_groups[].auto_test` | 自动测速策略组 |
| `proxy-groups` (load-balance) | `policy_groups[].load_balance` | 负载均衡策略组 |
| `strategy: round-robin / consistent-hashing` | `algorithm: round_robin / hash` | 负载均衡算法；其他算法警告并回退 hash |
| 策略组 `url` / `icon` / `hidden` | `latency_test_url` / `icon` / `hidden` | 健康检查地址和显示设置 |
| `dialer-proxy` | `prev_hop` | 节点上的代理链字段 |
| `mixed-port` | `http_port` | Egern 无混合端口；不会同时写入 `socks_port` |
| `port` / `socks-port` | `http_port` / `socks_port` | 仅在 Clash 明确分开配置时分别映射 |
| `rules` | `rules` | 路由规则 |
| `rule-providers` (RULE-SET) | `rules[].rule_set` | 规则集，blackmatrix7 的 Clash URL 自动转为 Surge URL |
| `MATCH`/`FINAL` | `rules[].default` | 默认策略 |
| `AND`/`OR`/`NOT` | `and`/`or`/`not` | 支持嵌套；任一条件不支持时跳过整条并警告 |
| IP 规则 `no-resolve` | `no_resolve` | GEOIP、IP-CIDR、IP-CIDR6、IP-ASN |
| `dns.default-nameserver` | `dns.bootstrap` | 用于解析 DoH 域名的 UDP DNS |
| `dns.nameserver` | `dns.upstreams.default` | 默认 DNS 上游 |
| `dns.fallback` (DoH/DoT/DoQ) | `dns.upstreams.doh/dot/doq` | 加密 DNS 上游 |
| `h3://` DNS | `dns.upstreams.doh3` | DoH3 上游 |
| `dns.nameserver-policy` | `dns.forward` | 保留声明顺序、system 和多服务器列表；列表生成专用 upstream |
| `dns.fake-ip-filter` | `real_ip_domains` | Real IP 域名（`*` 被过滤，`+.` 转为 `*.`） |
| `hosts` | `dns.hosts` | 静态域名映射 |

## 注意事项

### proxy-providers 订阅链接须为通用节点格式（Loon）

`proxy-providers` 的 `url` 必须指向**通用节点订阅**，即返回以下两种内容之一：

- **Base64 编码的代理 URI 列表**：每行一条节点链接（`ss://`、`vless://`、`trojan://`、`vmess://` 等）经 Base64 整体编码
- **仅含 `proxies:` 字段的 YAML**：不含 `rules`、`proxy-groups`、`dns` 等完整客户端配置字段

**❌ 不要使用**针对特定代理软件生成的完整配置链接，例如：

```
# 错误：Clash 专属订阅链接
https://example.com/subscribe?token=xxx&clash=1
https://example.com/subscribe?token=xxx&flag=clash
```

转换时若检测到订阅内容不合规，输出文件中会在对应条目上方输出 `# [WARNING]` 提示。

如果服务商只提供 Clash 专属订阅，可加上 `-expand-proxy-providers`：转换器会按 Clash 格式抓取节点并内联到 `[Proxy]`，不再把订阅 URL 写入 `[Remote Proxy]`。

### Egern 的 rule-providers 使用 Surge 规则集

blackmatrix7 仓库没有 `rule/Egern` 目录。Egern 官方 FAQ 说明目前支持 Surge rule set，因此转换 blackmatrix7 的 `rule/Clash/.../*.yaml` 时会自动改写为 `rule/Surge/.../*.list`。

### 不支持 / 需手动处理

**Loon：**
- Clash 的 `tun`、`sniffer`、`experimental` 段（Loon 无对应）
- Loon 的 `[Rewrite]`、`[Script]`、`[Plugin]`、`[MITM]`（需手动配置）
- ACL4SSR 等非 blackmatrix7 规则源的 URL 可能需验证兼容性（输出中有 `[NOTE]` 注释）

**Egern：**
- SSR 节点：Egern 不支持，转换时跳过并输出 stderr 警告
- gRPC 需要 TLS 或 REALITY；明文 gRPC 跳过并警告
- `smart` / `conditional` 是 Egern 原生策略，未自动替换 Clash 的选择算法
- `dns.proxy-server-nameserver` 与 Egern `proxy_nameservers` 的文档语义不等价，警告并交由用户配置
- `geosite:` DNS 匹配、源端口和进程匹配没有对应转换，跳过并警告
- 非 blackmatrix7 的 Clash 格式远程规则集：需自行确认 Egern 是否支持，必要时替换为 Surge 规则集
- Clash 的 `tun`、`sniffer` 段（Egern 侧自行配置）

2026-10-27 官方文档核对与适配范围见 [Egern 文档审计](docs/fixes/2026-10-27-egern-current-docs.md)。

**Stash：**
- 移除 Mihomo 的入站、`tun`、`sniffer` 配置
- 无法映射的 DNS 字段会移除；Tailscale 节点仅保留 Stash 已文档字段
- 上述移除或字段裁剪均会返回 warning

## 目录结构

```
├── main.go                    # CLI 入口（-target 选择转换目标）
├── converter/
│   ├── converter.go           # Converter 接口定义
│   ├── clash/util.go          # 共享工具函数
│   ├── loon/loon.go           # Loon 转换器
│   ├── singbox/               # sing-box 转换器
│   └── egern/egern.go         # Egern 转换器
├── go.mod / go.sum
├── input/                     # Clash 源配置（真实配置不纳入版本控制）
│   └── example.yaml           # 脱敏示例配置
├── output/                    # 生成的配置（不纳入版本控制）
│   ├── loon.conf
│   ├── singbox.json
│   └── egern.yaml
└── docs/                      # 设计文档
```

## 扩展：新增转换目标

1. 创建 `converter/<name>/<name>.go`，实现 `Converter` 接口（`Name`、`DefaultExtension`、`Convert`）
2. 在 `internal/app/app.go` 的 `NewServiceWithFetcher` 中注册，其他无需改动

## 参考

- [sing-box 文档](https://sing-box.sagernet.org/configuration/)
- [Egern 文档](https://egernapp.com/docs/intro)
- [Loon 手册](https://nsloon.app/docs/intro)
- [Clash (mihomo) 配置文档](https://wiki.metacubex.one/en/config/)
- [blackmatrix7 规则集](https://github.com/blackmatrix7/ios_rule_script)
