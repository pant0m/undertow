# Undertow

**Undertow** 是一个基于纯 Rust 编写的高性能、低内存、零外部 C 依赖的多级网络隧道、动态拓扑路由与全协议代理平台。

系统采用清晰的双端架构：
- **`undertow-server`（服务端 / 控制端）**：负责节点接入鉴权、多级树状拓扑与路由表管理、本地 SOCKS5 / 正向转发 / 反向映射服务监听、大文件分发，以及交互式管理控制台与自动化批处理执行。
- **`undertow-node`（客户端 / 节点端）**：部署于目标主机或各级中继主机，支持主动回连、被动监听、端口复用接入、断线自动重连、多级零解密透传转发、SOCKS5（TCP + UDP）出口、交互式 Shell（UTF-8 / GBK）、SSH 登录与 SSH 隧道扩展节点入网。

详细架构与帧协议设计请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)；V2 零信任安全模型、身份/吊销、配置审计与单应用打包规范请参阅 [docs/ZERO_TRUST_V2.md](docs/ZERO_TRUST_V2.md)。

---

## 核心特性

- **极低资源占用与纯静态分发**：纯 Rust 依赖栈（`tokio` + `rustls`/`ring` + `lz4_flex` + `russh` + `rustyline`），零 OpenSSL / CMake 依赖；Release 单文件体积仅 **2.2 MB（服务端）** / **2.9 MB（节点端）**，多级大流量传输下中继节点物理内存（RSS）仅 **5～6.5 MiB**。
- **无上限多根节点星树混合组网与逐跳异构协议**：
  - 单个 `undertow-server` 同时支持**无上限数量的独立根设备并发直连**（星型汇聚）以及任意根设备向下无限级联内网子节点（多级树状扩展），构成 **Star + Tree 混合森林拓扑**；中间节点采用**零解密透传（Zero-Decrypt Passthrough）**转发。
  - 支持 **`raw`**（Noise 风格 X25519+ChaCha20-Poly1305 全帧加密流）、**`ws`/`wss`**（RFC 6455 WebSocket / TLS 1.3，支持 Covert WireProfile 伪装站回退与分桶填充）、**`grpc`/`grpcs`**（HTTP/2 双向流，适配 Cloudflare / Envoy / Nginx）、**`quic`**（UDP 原生 QUIC / TLS 1.3）、**`icmp`**（IPv4/IPv6 ICMP Echo 隧道）以及 **`dns`/`doh`**（UDP DNS / RFC 8484 DoH 兜底隧道），另保留 `http` 兼容模式；每一跳可独立组合切换，支持 `--tls-enable`、`--tls-webpki`、`--tls-cert/--tls-key`、`--tls-pin-sha256` 及上游 **HTTP / SOCKS5 / NTLMv2 / 多级代理链** 出网。
- **全功能数据面代理、L3 TUN 与企业级集群控制面**：
  - **单端口双协议代理 & 多节点代理池**：同端口自动兼容 **SOCKS5（TCP + UDP ASSOCIATE）** 与 **HTTP CONNECT**；支持多节点代理池（`lowest_rtt` / `round_robin` / `weighted` / `failover` + 域名/CIDR 分流规则）、多租户独立代理账号（PBKDF2 哈希、并发/带宽/总流量配额、有效期、节点/CIDR 权限隔离）、目标出口 ACL 防 SSRF 与入口动态 IP 敲门加白（OpenResty 兼容）。
  - **L3 TUN 虚拟网卡与子网路由**：支持服务端动态创建 TUN 网卡并将内网 CIDR 子网透明路由至任意在线节点或代理池。
  - **Web 控制台 V4（严格 CSP + RBAC）**：默认只读，可选 `--web-manage` 与 `--web-allow-exec`；内置网络拓扑（含节点 OS/Arch 与多网卡内网 IP 速选）、级联向导、服务端托管跨平台一键下载安装（`--node-bins-dir`）与一键直推节点程序、跨平台原生 PTY 交互式终端（支持 `SHELL_RESIZE` 自适应窗口与 ANSI 色彩）、多租户代理管理、Prometheus `/metrics` 指标与吞吐趋势图、多通道告警 Webhook（飞书/钉钉/Telegram/Slack/通用 HTTPS + SSRF 防护）、HA 主备热同步以及在线 `operators.toml` 账号增删与令牌轮换。
- **服务端常驻守护（`--daemon`）与随时挂载控制台（`attach`）**：
  - 支持 `undertow-server --daemon` 后台/系统服务（如 `systemd`）7×24 常驻运行，不依赖前台终端存活；断开控制台后所有在线节点与已开启的 SOCKS5 / 正向 / 反向隧道持续稳定转发。
  - 支持 `undertow-server attach` 随时挂载交互式 `rustyline` 控制台或 `--exec` 自动化批处理：默认通过本地 **Unix Domain Socket（`0600` 严格权限）** 接入，同时支持可选 **`--control-addr <ip:port>`** 跨容器/跨平台挂载：TCP 管理口强制使用独立 **`--admin-token`**（绝不复用数据面 `-s`）并全程 `ChaCha20-Poly1305` 加密传输。新增 `attach --json`（自动脱敏）与 `revoke`/`revoked`/`identity` 吊销管理命令，详见 [docs/ZERO_TRUST_V2.md](docs/ZERO_TRUST_V2.md)。
- **全功能数据面隧道**：
  - **SOCKS5 全协议代理**：完整实现 RFC 1928，支持无认证与账号密码认证、IPv4 / IPv6 / 远端域名解析（防 DNS 泄漏），以及 **`TCP CONNECT`** 与 **`UDP ASSOCIATE`**。
  - **正向端口转发（`forward`）** 与 **反向端口映射（`backward`）**：基于 `Seq (u64)` 独立流多路复用表，高并发多连接零串流、无队头阻塞。
  - **稳定高速大文件传输（`upload` / `download`）**：分片流式传输 + 全链路异步 TCP 背压 + 256 KiB 磁盘读写缓冲 + 末分片落盘同步屏障，百 MB～GB 级大文件内存恒定、SHA-256 严格一致。
  - **交互式 Shell、SSH 与 SSH 隧道（`sshtunnel`）**：支持远端交互式 Shell（含 `-cs gbk` 流式增量转码，杜绝跨包半个汉字乱码）、密码或 OpenSSH/PEM 私钥 SSH 会话（分配 PTY），以及通过 SSH `direct-tcpip` 隧道直接拉起内网被动节点入网。
- **灵活接入与高可用自愈**：
  - 支持服务端被动监听海量根设备并发回连（`-l`），亦支持服务端重复指定多个 `-c <ip:port>` 同时主动拨号连接多台被动边界节点；支持经由上游 **SOCKS5 代理（含账密）** 或 **HTTP `CONNECT` 代理** 穿透出网。
  - 支持 **`--rehost` + `--report` 端口复用**（`SO_REUSEPORT` 预认证嗅探，非隧道流量如普通 HTTP 请求自动透明回退至本地业务端口）。
  - 支持根节点 NAT 漂移半开僵尸连接自动代际抢占（`conn_id` 隔离）与任意层级节点**断线自动重连**；单台根设备或子树闪断仅回收自身局部路由与关联服务，其余在线根设备正在进行的传输任务零中断，重连后自动恢复原节点 ID 与备注。

---

## 编译与跨平台构建

环境要求：Rust `>= 1.89`。

```bash
# 编译调试版双端程序
make build

# 编译体积与性能优化的 Release 双端程序
# 产物路径：
#   target/release/undertow-server  (服务端 / 控制端)
#   target/release/undertow-node    (客户端 / 节点端)
make release

# 交叉编译 Windows x86_64 可执行程序 (.exe)
make cross-windows-x64

# 通过 Docker 构建纯静态 Linux musl 二进制 (x86_64 / aarch64) 并自动在 Alpine 容器内完成握手冒烟验证
make cross-musl-x86_64
make cross-musl-aarch64
```

---

## 快速上手（搭建服务端与客户端）

### 1. 基础反向回连模式（最常用）

在公网服务器或控制机启动 **服务端 `undertow-server`**：

```bash
./target/release/undertow-server -l 0.0.0.0:9999 -s your-secret-key --heartbeat
```

在目标主机启动 **客户端 `undertow-node`** 主动连回服务端（断线每 5 秒自动重连）：

```bash
./target/release/undertow-node -c <服务端IP>:9999 -s your-secret-key --reconnect 5
```

### 2. 正向直连模式（服务端主动连接被动节点）

当节点位于具备端口映射的边界主机时，先让节点被动监听，再由服务端主动发起连接：

```bash
# 目标主机（被动监听）
./target/release/undertow-node -l 0.0.0.0:9999 -s your-secret-key

# 控制机（主动连接单台或多台被动根节点，亦可叠加 --socks5-proxy 或 --http-proxy）
./target/release/undertow-server -c <节点1_IP>:9999 -c <节点2_IP>:9999 -s your-secret-key
```

### 2.5 服务端常驻守护（`--daemon`）与多终端挂载（`attach`）

在生产环境中管理数十至数百台长期在线设备时，推荐将 `undertow-server` 以 `--daemon` 常驻运行：

```bash
# 1. 启动常驻守护服务端（默认创建 0600 权限本地 Unix Socket；亦可附加 --control-addr 127.0.0.1:9989）
./target/release/undertow-server --daemon -l 0.0.0.0:9999 -s your-secret-key --heartbeat

# 2. 随时挂载交互式控制台（输入 detach 或 exit 仅脱离控制台，守护进程与所有隧道继续运行）
./target/release/undertow-server attach

# 3. 通过 TCP 控制端口挂载（适用于 Windows / 容器环境，使用相同 -s 密钥鉴权）
./target/release/undertow-server attach --control-addr 127.0.0.1:9989 -s your-secret-key

# 4. 对运行中的常驻服务端执行自动化批处理命令
./target/release/undertow-server attach -e "detail" -e "tunnels"

# 5. 优雅关闭常驻守护服务端
./target/release/undertow-server attach -e "shutdown-server y"
```

<details>
<summary>systemd 常驻服务单元示例（<code>/etc/systemd/system/undertow-server.service</code>）</summary>

```ini
[Unit]
Description=Undertow Resident Tunnel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=undertow
ExecStart=/usr/local/bin/undertow-server --daemon -l 0.0.0.0:9999 -s your-secret-key --heartbeat --control-socket /run/undertow/server.sock
RuntimeDirectory=undertow
RuntimeDirectoryMode=0700
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```
</details>

### 3. WebSocket / HTTP 封装 + TLS 加密模式

```bash
# WebSocket + TLS（适用于反向代理 / CDN 穿透）
./target/release/undertow-server -l 0.0.0.0:9999 -s your-secret-key --down ws --tls-enable --domain example.com
./target/release/undertow-node -c <服务端IP>:9999 -s your-secret-key --up ws --tls-enable --domain example.com

# HTTP POST 报文封装（每帧包裹标准 HTTP/1.1 头）
./target/release/undertow-server -l 0.0.0.0:9999 -s your-secret-key --down http
./target/release/undertow-node -c <服务端IP>:9999 -s your-secret-key --up http --down http
```

### 4. 上游代理出网、端口复用与 GBK 编码适配

```bash
# 节点通过需认证的 SOCKS5 代理出网回连服务端
./target/release/undertow-node -c <服务端IP>:9999 -s your-secret-key \
  --socks5-proxy 10.0.0.2:1080 --socks5-proxyu proxyuser --socks5-proxyp proxypass

# 节点开启端口复用：与本机 127.0.0.1:80 Web 服务共享端口，普通访客流量透明回退至 80 端口
./target/release/undertow-node --rehost 192.168.1.10 --report 80 -s your-secret-key

# Windows 中文环境节点启用 GBK 终端流式转码（服务端保持 UTF-8 无乱码交互）
./target/release/undertow-node -c <服务端IP>:9999 -s your-secret-key --cs gbk
```

### 5. 多级内网级联扩展

当 `node 0` 上线后，可在服务端控制台内向深层内网无限级联扩展下一跳节点：

- **方式 A（父节点主动连接内网被动节点）**：
  1. 在第二层内网主机启动：`./undertow-node -l 10.10.2.5:8888 -s your-secret-key`
  2. 在服务端控制台进入 `use 0`，执行：`connect 10.10.2.5:8888`
- **方式 B（父节点开启监听等待下一层节点回连）**：
  1. 在服务端控制台进入 `use 0`，执行：`listen 8888`（或输入 `listen` 按交互提示选择模式）
  2. 在第二层内网主机启动：`./undertow-node -c <node0内网IP>:8888 -s your-secret-key --reconnect 5`
- **方式 C（通过 SSH 隧道直接拉起内网节点入网）**：
  - 在服务端控制台进入 `use 0`，执行：`sshtunnel 10.10.2.5:22 8888`（按提示输入 SSH 账密或私钥路径）。

---

## 服务端控制台命令速查

### 主面板 `(admin) >>`

| 命令 | 说明 |
| :--- | :--- |
| `detail` | 查看所有在线节点详情（节点 ID、UUID、父节点、IP、用户名、主机名、备注） |
| `topo` | 渲染带层级关系与节点身份的树状 ASCII 拓扑图 |
| `tunnels` / `status` | 查看全局所有活跃隧道与实时收发流量统计表 |
| `use <id\|uuid>` | 切入指定节点的管理面板（例如 `use 0`） |
| `help` | 查看主面板帮助 |
| `detach` | **（仅 `attach` 模式）** 立即脱离当前控制台，常驻服务端与所有活跃隧道保持运行 |
| `shutdown-server [y]` | 确认（`y/n`）或加 `y` 直接优雅关闭常驻 `undertow-server` 守护进程 |
| `exit` / `exit y` | 独立前台模式下退出服务端；`attach` 挂载模式下仅脱离当前控制台（不终止守护进程） |

### 节点面板 `(node <id>) >>`

| 命令 | 说明 |
| :--- | :--- |
| `status` | 查看当前节点的 SOCKS5 / 正向转发 / 反向映射运行状态与连接数 |
| `shell` | 开启当前节点的远程交互式 Shell（输入 `exit` 返回节点面板） |
| `ssh <ip:port>` | 从当前节点发起远程 SSH 交互会话（交互提示选择密码或私钥认证，亦支持直传参数） |
| `socks <lport\|ip:port> [user] [pass]` | 在服务端本地开启 SOCKS5 代理（同时支持 TCP 与 UDP ASSOCIATE）并经当前节点出网 |
| `stopsocks` | 关闭当前节点的本地 SOCKS5 代理服务 |
| `forward <lport\|ip:port> <target_ip:port>` | 将服务端本地端口正向转发至当前节点可达的目标地址 |
| `stopforward` | 交互选择关闭单个或全部（`[0] All`）正向转发服务 |
| `backward <rport> <lport>` | 在当前节点开启远端端口 `<rport>` 并反向映射回服务端本地端口 `<lport>` |
| `stopbackward` | 交互选择关闭单个或全部反向端口映射服务 |
| `upload <local_path> <remote_path>` | 上传本地文件至当前节点（支持含空格/中文的双引号路径与实时进度展示） |
| `download <remote_path> <local_path>` | 从当前节点下载文件至服务端本地 |
| `listen [port\|ip:port\|soreuse]` | 在当前节点开启下级节点监听端口（无参时进入交互模式选择） |
| `connect <ip:port>` | 指示当前节点主动连接下级被动节点并加入拓扑树 |
| `sshtunnel <ssh_ip:port> <node_port>` | 通过 SSH 隧道连接目标主机上的被动节点并加入拓扑树 |
| `addmemo <text>` / `delmemo` | 为当前节点设置或清除备注信息 |
| `shutdown` | 远程优雅终止当前节点进程 |
| `back` | 返回主面板 `(admin) >>` |

> **非交互自动化脚本执行**：`undertow-server` 支持通过 `--exec "<cmd>"`（可重复指定多次）或标准输入管道批量执行命令，配合 `--strict` 可在首条命令失败时返回非零退出码。

---

## 质量门禁与自动化测试

```bash
make clippy          # 全工作区严格静态检查 (cargo clippy --workspace --all-targets -- -D warnings)
make check-arch      # 架构契约门禁 (Crate DAG、workspace lints、零裸锁泄漏、单文件 <=800 行、58 类协议帧 0..=57 双射)
make test-unit       # 加密、58 种协议帧黄金向量、多根森林拓扑防环、流式 GBK、传输层与控制面协议单元测试
make test-fullstack  # 多跳全栈隧道、200 并发根节点星树集群故障隔离、常驻 --daemon/attach 持久化、PTY/Web/HA 集成测试
make test-e2e        # 独立真实进程双端矩阵测试 (覆盖 6 种线模式/TLS、代理、端口复用、GBK、5 级异构双分支断网重连与大文件传输)
make test            # 运行全工作区完整回归测试
```

---

## License

MIT
