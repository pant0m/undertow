# Undertow 系统架构与线级协议设计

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
| **`undertow-protocol`** | 大端序强类型二进制帧编解码器（覆盖 `0..=53` 共 54 种控制与数据帧）、最大帧长/路由长度安全边界、中继零解密 `Forward` 透传帧模型 |
| **`undertow-core`** | 树状多级拓扑与路由表自动重算（含环路保护与跨断线元数据恢复）、基于 `Seq (u64)` 的无队头阻塞并发流复用表 `StreamMux`、256 KiB 缓冲分片文件读写器、流式增量 GBK↔UTF-8 解码器 `GbkStreamDecoder` |
| **`undertow-transport`** | `tokio::io::split` 读写分离与单写协程串行原子发帧通道、`rustls` + `rcgen` 动态自签 TLS、`raw` / `ws` / `http` 三种线级封装、上游 SOCKS5（无认证/账密）与 HTTP `CONNECT` 代理拨号、`SO_REUSEADDR`/`SO_REUSEPORT` 端口复用与非协议流量透明回退代理 |
| **`undertow-node`** | 节点端主动连接/被动监听/端口复用接入、自动断线重连与级联上下线通知、多级零解密帧转发、远端 RFC 1928 SOCKS5（TCP + UDP ASSOCIATE）、正向转发、反向映射、受控交互式 Shell、纯 Rust `russh` SSH 会话与 `SSHTunnel` 跨跳桥接、带落盘同步屏障的分片文件传输 |
| **`undertow-server`** | 服务端被动监听/主动直连/代理接入、根节点重连恢复、树状拓扑可视化与全局隧道流量监控、本地 SOCKS5/正向/反向服务监听器、分片文件收发进度渲染、`rustyline` 跨平台交互控制台及 `--exec` / 管道批处理引擎 |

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
- **`ws`**：连接建立阶段完成 HTTP `101 Switching Protocols` WebSocket Upgrade 握手，适配反向代理与网关穿透。
- **`http`**：每帧自动包裹标准 `POST` HTTP/1.1 请求头与 `Content-Length`，穿透基于 HTTP 特征检测的中间网关。
- **`--tls-enable`**：基于 `tokio-rustls` 动态生成自签证书建立 TLS 加密信道（同一密钥域内建议全链路统一开启或关闭）。

---

## 3. 大文件流控与多级容灾设计

1. **全链路有界异步背压**：服务端与节点端文件通道均采用有界缓冲队列（512 分片 × 30 KiB ≈ 15 MiB）配合异步 `.send().await` 背压传导，通过 TCP 滑动窗口自动匹配磁盘落盘速率，内存占用恒定，不随文件体积（百 MB 乃至数 GB）增长。
2. **256 KiB 缓冲磁盘 I/O 与末片落盘屏障**：使用 `BufReader` / `BufWriter` 聚合系统调用，并在最后一个分片处设置 `SliceWriter` 刷盘同步屏障，确保上传完成返回时远端文件已 100% 落盘可立即读取或校验。
3. **多级故障隔离与级联恢复**：中间层链路中断时，仅受影响子树级联下线并向下游广播 `UPSTREAMOFFLINE` 回收孤儿流，兄弟分支业务完全不受影响；链路恢复后自动携带原节点 UUID 级联上报 `NODEREONLINE`，完整还原原有节点编号、多跳路由与备注信息。
