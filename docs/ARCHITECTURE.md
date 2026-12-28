# Undertow 系统架构与线级协议设计

> **V3 延伸文档**：每节点证书身份、WireProfile 隐蔽接入、节点后台 daemon、RBAC 与只读 Web 控制台见 [`OPS_RUNBOOK_V3.md`](./OPS_RUNBOOK_V3.md)，架构设计见 [`REDTEAM_INFRA_V3.md`](./REDTEAM_INFRA_V3.md)。

Undertow 是一个基于纯 Rust 异步运行时（Tokio）构建的多级网络隧道、动态拓扑路由与全协议代理系统，由控制服务端 **`undertow-server`** 与轻量级中继节点 **`undertow-node`** 两端组成。

---

## 1. 模块分层架构

```mermaid
graph TD
    SRV["undertow-server (控制服务端 & 交互控制台)"] --> TRANS["undertow-transport"]
    SRV --> CORE["undertow-core"]
    NODE["undertow-node (中继与代理节点端)"] --> TRANS
    NODE --> CORE
    TRANS --> PROTO["undertow-protocol"]
    TRANS --> CRYPTO["undertow-crypto"]
    CORE --> PROTO
    PROTO --> CRYPTO
```

### 六大核心 Crate 职责

| Crate | 核心职责 |
| :--- | :--- |
| **`undertow-crypto`** | AES-256-GCM 随机 Nonce 认证加密、Gzip 流压缩、MD5 16 字节预认证令牌派生 |
| **`undertow-protocol`** | 大端序强类型二进制帧编解码器（覆盖 `0..=57` 共 58 种控制与数据帧，含 `MyInfo` 可选 OS/Arch/多网卡内网 IP 尾缀与 `SHELL_RESIZE`）、最大帧长/路由长度安全边界、中继零解密 `Forward` 透传帧模型 |
| **`undertow-core`** | 无上限多根节点森林拓扑与 `O(1)` 根祖先路由表自动重算（含环路保护与跨断线元数据恢复）、基于 `Seq (u64)` 的无队头阻塞并发流复用表 `StreamMux`、256 KiB 缓冲分片文件读写器、流式增量 GBK↔UTF-8 解码器 `GbkStreamDecoder` |
| **`undertow-transport`** | `tokio::io::split` 读写分离与单写协程串行原子发帧通道、TCP `NODELAY` + Keepalive、`rustls` + `rcgen` TLS 1.3、`raw` / `ws` / `wss` / `grpc` / `grpcs` / `quic` / `icmp`(v4/v6) / `dns` / `doh` / `http` 线级封装、Covert `WireProfile` 伪装站回退与 Padding、上游 SOCKS5/HTTP/NTLMv2/多级代理链拨号、`SO_REUSEPORT` 端口复用 |
| **`undertow-node`** | 节点端主动/被动/端口复用接入、自动断线重连与多网关故障切换（`connect_endpoints`）、多级零解密帧转发、多网卡内网 IP 与 OS/Arch 上报、RFC 1928 SOCKS5（TCP + UDP）与正反向转发、跨平台原生 PTY 交互式 Shell（支持 `SHELL_RESIZE` 与管道降级）、纯 Rust `russh` SSH 与 `SSHTunnel`、分片文件传输 |
| **`undertow-server`** | 服务端多根并发接入与 `RootLinkRegistry` 代际抢占、动态多协议监听与主动拨号、常驻守护（`--daemon`）与 `attach` 控制面、单端口 SOCKS5+HTTP 代理与多节点代理池、L3 TUN 虚拟网卡路由、多租户代理账号与入口敲门加白、Prometheus `/metrics` 与 Webhook 告警、HA 主备同步、严格 CSP + RBAC Web 控制台 V4（含服务端托管一键安装与节点程序直推、在线 `operators.toml` 管理） |

---

## 2. 二进制帧与多级零解密透传机制

### 2.1 帧结构（Big-Endian）

```text
+-------------+---------------+--------------+--------------+------------------+--------------+-----------------------+
| Sender (10B)| Accepter (10B)| MsgType (2B) | RouteLen(4B) | Route (N Bytes)  | DataLen (8B) | Payload (M Bytes)     |
| 定长节点 ID  | 目标节点 ID    | uint16 BE    | uint32 BE    | ':' 分隔多跳路径   | uint64 BE    | AES-GCM(Gzip(Fields)) |
+-------------+---------------+--------------+--------------+------------------+--------------+-----------------------+
```

### 2.2 中继零解密透传（Zero-Decrypt Relay）

- 数据帧在源端（`undertow-server` 或目标 `undertow-node`）一次性完成 Gzip 压缩与加密封装。
- 中间层级中继节点仅解析定长帧头与 `Route` 字段：若 `Accepter` 非本节点，则直接调用 `Header::pop_next_hop()` 弹出下一跳节点 UUID，并将原始密文载荷 `opaque_payload` 原样投递至对应子连接发送队列。
- 即使在 5 级以上深层树形网络中，中间节点也无需承担加解密与压缩 CPU 开销，单中继节点高负载物理内存（RSS）稳定在 **5～6.5 MiB**。

### 2.3 逐跳异构传输封装

每一跳链路的上下行（`--up` / `--down`）可独立选择封装模式：
- **`raw`**：原始二进制帧流直传，开销最低。
- **`ws` / `wss`**：标准 RFC 6455 WebSocket 握手（支持 Covert `WireProfile` 伪装站回退与 Padding），适配 CDN 与反代穿透。
- **`grpc` / `grpcs`**：标准 HTTP/2 双向流（`application/grpc`，ALPN `h2`），适配 Cloudflare gRPC / Envoy / Nginx。
- **`quic`**：UDP + TLS 1.3 低延迟多路传输。
- **`icmp`**：IPv4 / IPv6 ICMP Echo 隧道，适用于禁 TCP/UDP 仅通 Ping 的隔离内网（需 `root` / `CAP_NET_RAW`）。
- **`dns` / `doh`**：UDP DNS（Base32 QNAME / TXT）与 RFC 8484 DNS-over-HTTPS 兜底隧道。
- **`http`**：兼容每帧标准 `POST` HTTP/1.1 封装。
- **`--tls-enable`**：基于 `tokio-rustls` 建立 TLS 1.3 加密信道（支持自签、WebPKI 与 SHA-256 指纹钉扎）。

---

## 3. 大文件流控与多级容灾设计

1. **全链路有界异步背压**：服务端与节点端文件通道均采用有界缓冲队列（512 分片 × 30 KiB ≈ 15 MiB）配合异步 `.send().await` 背压传导，通过 TCP 滑动窗口自动匹配磁盘落盘速率，内存占用恒定，不随文件体积（百 MB 乃至数 GB）增长。
2. **256 KiB 缓冲磁盘 I/O 与末片落盘屏障**：使用 `BufReader` / `BufWriter` 聚合系统调用，并在最后一个分片处设置 `SliceWriter` 刷盘同步屏障，确保上传完成返回时远端文件已 100% 落盘可立即读取或校验。
3. **多级故障隔离与级联恢复**：中间层链路或任意单台根设备中断时，仅受影响子树级联下线并向下游广播 `UPSTREAMOFFLINE` 回收孤儿流，其余根设备及兄弟分支业务完全不受影响；链路恢复后自动携带原节点 UUID 级联上报 `NODEREONLINE`，完整还原原有节点编号、多跳路由与备注信息。

---

## 4. 无上限多根节点星树混合拓扑与常驻控制面设计

### 4.1 Star + Tree 混合森林路由（零线级协议破坏）

- **并发根接入注册表 `RootLinkRegistry`**：服务端被动监听器持续并发 `accept()` 新根设备（信号量仅约束**瞬时未完成握手并发数**以防半开连接洪泛，握手完成后立即释放许可，**在线根设备与子设备总数无任何硬编码上限**）。
- **`O(1)` 根出口解析**：`Topology::recalculate_routes()` 在构建 `:` 分隔多跳路径的同时维护 `root_ancestors: HashMap<NodeUuid, RootUuid>`；服务端向任意深层节点发帧时通过 `route_and_sender(node_uuid)` 一步定位目标所属根连接通道 `FrameSender`。
- **NAT 漂移代际抢占（Generation `conn_id` Preemption）**：每条根连接分配单调递增 `conn_id`。当公网设备因 NAT 端口漂移携带同一 UUID 重连而旧半开僵尸 TCP 尚未触发超时时，`RootLinkRegistry::preempt` 原子终止旧 I/O 协程，且旧协程退出时 `remove_if_conn(uuid, old_conn_id)` 因代际不匹配自动跳过，绝不误删新会话。

### 4.2 常驻守护进程（`--daemon`）与双传输控制面（`attach`）

- **数据面与控制台生命周期解耦**：`--daemon` 模式下 `Controller` 随进程常驻并监听 `SIGINT`/`SIGTERM`，忽略标准输入 `EOF` 且不因初始无设备在线而超时退出。
- **双通道统一 `BoxStream` 控制协议**：
  - **Unix Domain Socket（Unix 默认）**：自动校验/清理陈旧死套接字（拒绝覆盖仍在监听的活跃守护进程套接字），目录权限 `0700`、套接字文件权限严格设为 `0600`，正常退出时自动 `unlink`。
  - **TCP 控制端口（`--control-addr <ip:port>`）**：非回环绑定强制要求非空 `-s/--secret`，接入时复用常量时间 `passive_preauth` / `active_preauth` 双向校验，兼顾 Windows 与容器编排场景。
- **多控制台隔离会话**：每个 `undertow-server attach` 客户端分配独立 `ReplSession`（支持交互式 TTY `rustyline` 补全、异步事件推送、子提示桥接、`--exec` 及管道输入）；客户端执行 `detach` / `exit` 或意外断网仅销毁自身控制台状态，所有隧道监听与在线节点连接零中断。
