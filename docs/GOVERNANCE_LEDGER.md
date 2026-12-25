# Undertow 架构治理台账与决策记录（Governance Ledger & ADRs）

本文档记录 Undertow 代码库的架构分层契约、状态所有权地图、基于 **Deletion Test** 的架构裁决（ADR）以及渐进式闭环治理进度。

---

## 1. 核心 Crate 依赖有向无环图（Enforced DAG）

```mermaid
graph TD
    SRV["undertow-server (控制服务端 & REPL)"] --> TRANS["undertow-transport"]
    SRV --> CORE["undertow-core"]
    SRV --> PROTO["undertow-protocol"]
    NODE["undertow-node (多级中继与代理节点)"] --> TRANS
    NODE --> CORE
    NODE --> PROTO
    TRANS --> PROTO
    TRANS --> CRYPTO["undertow-crypto"]
    CORE --> PROTO
    PROTO --> CRYPTO
```

### 依赖边界铁律
1. **严格单向无环**：`undertow-crypto` 处于最底层（零内部依赖）；`undertow-protocol` 仅依赖 `undertow-crypto`。
2. **禁止跨层直连底层密码原语**：应用层 `undertow-node` 与 `undertow-server` 通过 `undertow-protocol` 与 `undertow-transport` 使用帧加解密与预认证能力，在 `[dependencies]` 中不直接依赖 `undertow-crypto`。
3. **双端正交隔离**：`undertow-node` 与 `undertow-server` 在生产 `[dependencies]` 中互不依赖（仅集成测试 `[dev-dependencies]` 可同进程联调）。

---

## 2. 架构决策记录（ADRs — 含 Deletion Test 审视）

### ADR-01：剔除不适用的通用业务抽象（拒绝过度工程）
- **背景**：通用架构治理常引入 Port/Adapter 存储抽象层、UI 组件层或统一业务流模板。
- **Deletion Test 裁决**：
  1. **不引入网络/I/O Trait 包装层**：Undertow 是纯内存拓扑与流式二进制隧道系统，`tokio::net` 与 `BoxStream` 已是最小必要抽象，额外包装只会增加间接分发与浅模块。
  2. **不强行合并服务端与节点端的 TCP-Mux 桥接循环**：服务端流桥接需维护防重入/防回声的 `FinTracker` 状态机，而节点端为受控响应语义；强行抽象泛型回调桥接器会混淆两种不同生命周期语义。
  3. **保留 `undertow-protocol` 54 种帧的单文件内聚定义**：编解码对照表零副作用且高度规整，集中在单处最符合 **Locality of Change**。

### ADR-02：PreAuth 分片安全校验、地址解析与代理配置归一
- **问题**：
  1. `undertow-transport::listener::peek_or_proxy_preauth` 原本仅执行单次 `stream.read()` 并使用 `==` 比对；当 16 字节预认证令牌在公网链路上被 TCP 分片（如 `8B + 8B`）时会被误判为非协议流量回退转发。
  2. 地址规范化、主机名提取、端口键提取与 CLI 代理构造（`proxy_from_args`）散落在 4 个 Crate 的 7 个函数中，且 `parse_listen_addr` 原先不支持 `[IPv6]:port`，`handshake::bind_passive_listener` 为无调用死代码。
- **裁决**：
  - 在 `undertow-transport::preauth` 统一常量时间令牌校验 `ct_eq_token`；`peek_or_proxy_preauth` 在超时窗口内循环读取：一旦已读前缀与预期令牌首字节失配（如收到 `GET /`）立即零延迟回退，前缀匹配则继续读满 16 字节，兼顾 HTTP 首包零等待回退与 TCP 分片可靠性。
  - 在 `undertow-core::utils` 建立权威地址解析函数族（兼容 IPv4、裸端口与 `[IPv6]:port`），在 `undertow-transport::endpoint` 建立 `UpstreamProxy::from_cli_options` 与 `resolve_tls_domain`，迁移全部调用方并删除重复函数与死代码。

### ADR-03：RFC 1928 SOCKS5 线级地址与 UDP 报头编解码单一权威化
- **问题**：`undertow-transport::proxy`（上游拨号）、`undertow-node::handlers::socks5`（出口代理 TCP + UDP ASSOCIATE）及集成测试桩各自手写了 SOCKS5 `ATYP (0x01/0x03/0x04)` 地址读写与 UDP 封装头解析。
- **裁决**：在 `undertow-protocol::socks5` 提供单一权威的 `SocksAddr` 与 UDP 数据报头编解码器，迁移所有调用方并删除散落的字节拼装代码。

### ADR-04：收紧 `NodeContext` 与 `ControllerInner` 裸锁暴露
- **问题**：
  - `NodeContext` 直接暴露 18 个 `pub Mutex` / `pub RwLock` / `pub Atomic*` 字段，且反向耦合了 `crate::handlers::ssh_tunnel::SshClientHandler`；`shell` 与 `ssh` 维护了两套重复的会话生命周期槽位。
  - `ControllerInner` 平铺了 9 个同构 `AckMap` 字段与多张裸 `pub Mutex<HashMap>`，并被 `undertow_server` 根模块意外 `pub use` 暴露。
- **裁决**：将裸锁字段私有化并按领域收拢为内聚注册表（统一 `AckRegistry`、合并交互会话槽管理、内聚 `PeerRegistry` / `BackwardRegistry` / `SocksExitRegistry` / `FileTransferRegistry`），由领域方法维护加锁与重置不变量，消除 `context -> handlers` 反向类型依赖。

### ADR-05：`repl` 职责解耦与机器可执行架构门禁
- **问题**：`crates/undertow-server/src/repl.rs` 单文件达 1,568 行，混杂词法切分、ANSI 着色/表格格式化、`rustyline` 补全器、交互子提示通道与全部主/节点面板命令处理。
- **裁决**：
  - 按单一职责平铺拆分为 `repl/{mod,tokenizer,format,completer,commands}.rs`，保持 `undertow_server::repl::*` 对外公开 API 100% 兼容。
  - 在根 `Cargo.toml` 统一配置 `[workspace.lints]`（`unsafe_code = "forbid"` 等）并由全部 6 个 Crate 继承；新增 `architecture_contracts` 自动化契约测试与 CI 工作流，持续守护依赖 DAG、零裸锁泄漏、单文件复杂度上限与仓库纯净度。

### ADR-06：无上限多根节点森林拓扑与常驻守护双通道控制面
- **问题**：
  1. `ControllerInner` 原先仅持有单一 `upstream_tx: RwLock<Option<FrameSender>>` 与单 `root_uuid`，被动监听在接入首台根节点后即阻塞读取，无法支撑数十至数百台独立边缘设备并发回连同一服务端，且单根断线会触发全局 `cleanup_all_services`。
  2. `undertow-server` 生命周期原先绑定于前台 `stdin`/TTY，终端断开即触发 `controller.shutdown()`，缺少后台常驻守护与随时挂载/脱离能力。
- **裁决**：
  - 引入私有锁封装的 `RootLinkRegistry`（`crates/undertow-server/src/roots.rs`）与 `Topology::route_and_root` 根祖先索引，不改变 `undertow-node` 任何线级协议即可支持无上限多根星型并发直连 + 各根下挂多级子树的混合组网；使用单调 `conn_id` 实现 NAT 漂移僵尸连接无竞态抢占，并将根断线回收严格限制在 `clear_root_subtree(root_uuid)`。
  - 引入基于 `BoxStream` 的单一权威控制面 `undertow-server::control`（`protocol` / `server` / `client`），统一承载本地 `0600` Unix Domain Socket 与 PreAuth 鉴权的 `--control-addr` TCP 控制端点，实现 `--daemon` 常驻运行与 `undertow-server attach` 全模式（TTY / `--exec` / 管道）无损挂载与脱离。

---

## 3. 状态所有权地图（State Ownership Map）

| 所属端 | 状态域 | 唯一所有者类型 | 生命周期重置钩子 |
| :--- | :--- | :--- | :--- |
| `undertow-node` | 子节点连接表、待分配 UUID 队列、下游监听器与 SSHTunnel 句柄 | `NodeContext::peers` (`PeerRegistry`) | 子连接断开回收 / `trigger_shutdown` |
| `undertow-node` | 反向端口监听器、`rport` 序号映射与待握手队列 | `NodeContext::backward` (`BackwardRegistry`) | `BACKWARDSTOP` / `reset_active_tunnels` |
| `undertow-node` | SOCKS5 认证凭据与活跃 UDP 关联会话 | `NodeContext::socks` (`SocksExitRegistry`) | `SOCKSTCPFIN` / `reset_active_tunnels` |
| `undertow-node` | 入站分片写通道与出站 `FILESTATRES` 等待表 | `NodeContext::files` (`NodeFileRegistry`) | 传输完成或错误 / `reset_active_tunnels` |
| `undertow-node` | 本地 Shell 与远端 SSH 交互会话槽 | `NodeContext::sessions` (`NodeSessionRegistry`) | `SHELLEXIT`/`SSHEXIT` / `reset_active_tunnels` |
| `undertow-server` | 多根节点森林拓扑与历史节点元数据缓存 | `ControllerInner` (`Topology`) | 单根断线 `clear_root_subtree` / `NODEOFFLINE` |
| `undertow-server` | 并发直连根设备通道表、握手背压许可与代际 `conn_id` | `ControllerInner::roots` (`RootLinkRegistry`) | `preempt` / `remove_if_conn` / `disconnect_all` |
| `undertow-server` | 常驻控制面监听（Unix `0600` Socket / PreAuth TCP）与挂载会话 | `ControlServer` (`undertow-server::control`) | 客户端脱离自动回收会话 / `ControlServer::shutdown` 清理 Socket |
| `undertow-server` | 10 类异步控制请求-应答等待队列（含 `BackwardStop`） | `ControllerInner::acks` (`AckRegistry`, `AckTicket`) | 票据级精准取消 / 节点下线 `cancel_node` / `clear_all` |
| `undertow-server` | 本地 SOCKS5 / Forward / Backward 监听服务与 UDP 中继 | `ControllerInner` 隧道服务表 + `FinTracker` | `stop_*` / `cleanup_node_services` / `cleanup_all_services` |
| `undertow-server` | 服务端活跃 Shell / SSH 会话与上传下载任务 | `ControllerInner` 会话与文件注册表 | 会话结束 / 节点下线与全量清理 |

---

## 4. 闭环治理批次进度

- [x] **Batch 1**：PreAuth TCP 分片安全校验、地址与代理配置单一权威化、冗余 Cargo 依赖清理
- [x] **Batch 2**：`undertow-protocol::socks5` RFC 1928 线级编解码单一权威化与调用方迁移
- [x] **Batch 3**：`NodeContext` 与 `ControllerInner` 裸锁收紧与领域注册表封装
- [x] **Batch 4**：`repl` 模块平铺拆分、`[workspace.lints]` 与 `architecture_contracts` 自动化门禁
- [x] **Batch 5（独立复审加固）**：PreAuth 定长无侧信道校验与回写超时、`InteractiveSessionHandle` 越代误关防护、`AckTicket` 票据级并发隔离并合入 `BackwardStop`、极速下载状态竞态修复、`ReplHelper` 路径补全偏移修复及 6 处零调用冗余代码清理
- [x] **Batch 6（多根集群与常驻守护架构升级）**：`RootLinkRegistry` 无上限多根并发接入与 NAT 僵尸连接代际抢占、`Topology::route_and_root` 星树混合路由、`--daemon` 常驻守护进程与双通道安全 `attach` 控制面（Unix `0600` Socket + `--control-addr` PreAuth TCP），以及 200+ 并发节点集群故障隔离与守护持久化实测验证
