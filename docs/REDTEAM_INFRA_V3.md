# Undertow V3 红队基础设施建设方案

> 基线：`main@57074dc`
> 定位：Undertow 自身即红队渗透基础设施（公网控制端 + 多级内网节点 + 操作者后台）。
> 对手：蓝队 / EDR / NDR / 主动探测 / 主机取证 / 应急响应。
> 判据：**会不会被烧、会不会反噬操作者、一台失陷会不会整棵树完蛋。**

---

## 1. 目标与原则

### 1.1 目标
| 编号 | 目标 | 验收口径 |
| :--- | :--- | :--- |
| G1 | 单节点失陷不波及全舰队 | 拿到任一节点全部磁盘/内存密钥，不能注册新节点、不能冒充服务端、不能解开其他会话 E2E 载荷 |
| G2 | 服务端迁移可安全轮换 | 旧服私钥泄露后，轮换完成即失效；备用机吊销库与主服一致 |
| G3 | 线缆层可伪装为正常业务站点 | 隐蔽模式下无产品标识常量；未认证流量（含错误路径/票据）与诱饵站响应一致 |
| G4 | 操作者管理面不被本机/浏览器侧攻击 | 管理面默认 UDS 或强认证 + Origin/CSRF 校验 + 操作者审计 |
| G5 | 节点可后台常驻且可干净退场 | daemon 脱离终端、单实例、可 status/stop；卸载清理 pid/state/log/temp |
| G6 | 默认 fail-closed | 隐蔽/TLS 失败绝不回退明文或 PSK-only；关键模式强制 `--server-pubkey` |

### 1.2 设计原则
1. **最小信任半径**：凭据按节点隔离、按会话临时派生；共享舰队 PSK 仅作迁移兼容。
2. **默认安全**：新增能力默认关闭；沙箱默认收敛（按角色模板）。
3. **可清理**：任何持久化（daemon、state、服务注册、日志）都有对应卸载路径与 TTL。
4. **残留风险显式化**：不承诺绕过一切 NDR；TLS 指纹、CT 日志、域名信誉、CDN 政策在文档中标注。
5. **不破坏零信任内层**：E2E（X25519 + ChaCha20-Poly1305）、AEAD 信封、帧头 AAD 校验保持不变；伪装只做外层 wire framing。

---

## 2. 威胁模型与资产

| 资产 | 泄露后果 |
| :--- | :--- |
| 舰队 PSK（现 `-s` / `fleet.secret`） | 参与/伪造逐跳握手、尝试注册 rogue node |
| 服务端 `id-file` 私钥 | 冒充控制端向所有固定该公钥的节点下发指令 |
| 节点 `id-file` 私钥 | 冒充该节点、申请续期/注册 |
| 操作者 `admin-token` | 接管控制端：建映射、开 SOCKS5、文件收发 |
| 节点/服务端日志、`node.state`、暂存文件 | 目标清单、内网拓扑、命令记录、行动细节 |
| 域名/证书/IP | 基础设施关联与封禁 |

**攻击者能力假设**：可对入口做主动探测与指纹识别；可取证任意一台被控节点或失陷旧服；可监控被动 DNS / CT 日志；可在操作者主机上通过浏览器页面发起 localhost 请求（DNS rebinding / CSRF）。

---

## 3. 现状问题摘要（对应审计结论）

| 级别 | 问题 | 位置 |
| :--- | :--- | :--- |
| P0 | 全舰队共享 PSK；`server_pubkey` 只单向校验服务端 | `undertow-transport/src/preauth.rs`、docs/ZERO_TRUST_V2.md |
| P0 | 迁移复用同一 `id-file`，旧服失陷即长期有效 | 迁移方案 / `--id-file` |
| P0 | 线缆特征固定：`/api/v1/stream`、`x-ut-ticket`、固定 404、`POST /batches\|...`、`Host: localhost`、`ut-v2-hello/ready` | `ws.rs` / `http.rs` / `protocol/lib.rs` |
| P0 | WS ticket 无时间戳；`NonceReplayCache` 内存 16384 条，重启清空 → 票据可重放 | `ws.rs` / `ratelimit.rs` |
| P0 | 隐蔽模式未做 fail-closed；`Sec-WebSocket-Protocol: ut-v2,...` 方案本身是明文指纹 | 评审建议 4A |
| P1 | 节点无 daemon/PID/log/信号/清理；`disable_*`、`deny_private_targets` 默认全开 | `undertow-node/src/main.rs` |
| P1 | 127.0.0.1 Web 控制台写操作无 Origin/CSRF；单 `admin-token` 无操作者区分 | V3 规划 / `control/*` |
| P1 | `--secret`、`--socks5-proxyp` 等进 argv；`.undertow.part` 落盘痕迹 | `main.rs` / `core/file_transfer.rs` |
| P2 | 重连固定节拍、无 TTL/kill-switch；`restore_listeners=auto` 无人值守重开监听 | 规划中 |

---

## 4. 总体架构与模块归属（保持 DAG 不变）

```text
undertow-crypto      ← 原语：Ed25519 / X25519 / HKDF / AEAD（新增票据与证书签名原语）
undertow-protocol    ← 帧编解码 + 新增 fleet 身份（NodeCert / RevocationSnapshot / RotationRecord）
undertow-core        ← 拓扑、流复用、文件传输（staging 后缀可配置；吊销缓存）
undertow-transport   ← preauth 双向证书握手、WireProfile、cover/decoy 路由、padding、ticket v3
undertow-node        ← daemon 生命周期、状态持久化、清理、角色模板
undertow-server      ← 设备注册表、签发、轮换、吊销快照、操作者 token/审计、管理面
```

新增主要文件（建议）：
- `crates/undertow-protocol/src/fleet.rs`：`NodeCert`、`RevocationSnapshot`、`ServerRotationRecord`、签名/验签与序列化。
- `crates/undertow-transport/src/profile.rs`：`WireProfile` 配置结构与校验。
- `crates/undertow-transport/src/cover.rs`：HTTP/WS cover 路由、ticket v3、诱饵转发。
- `crates/undertow-transport/src/padding.rs`：帧级 padding 策略。
- `crates/undertow-node/src/daemon.rs`、`state.rs`、`cleanup.rs`。
- `crates/undertow-server/src/fleet.rs`：设备注册表/吊销快照/轮换；`operators.rs`：操作者与审计。

---

## 5. 工作流 A：每节点独立身份与密钥体系（P0）

### 5.1 密钥层次
1. **Fleet Root**：沿用服务端 `--id-file` 的 Ed25519 密钥（`0600`），作为签发与信任根；节点钉住其公钥（可同时钉住轮换窗口内的多把）。
2. **Node Identity**：沿用节点 `--id-file` 的 Ed25519 密钥 + 10 位 UUID。
3. **Node Cert（V1）**：
```text
NodeCertV1 {
  version: u8,
  serial: u64,
  uuid: String(10),
  ed25519_pub: [u8;32],
  issued_at: u64,
  expires_at: u64,          // 默认 7 天，需向服务端续期
  scopes: Vec<String>,      // 如 ["relay","socks5","file:ro"]，由服务端策略裁剪
  signature: Ed25519(root_sk, canonical_bytes)
}
```
4. **Enrollment Token**（一次性/短 TTL，由服务端控制台或 CLI 签发）：
```text
EnrollToken { version, serial, expires_at, scopes, mac = HMAC(root_key, canonical) }
```
节点首次上线用 `--enroll-token-file`（`0600`）发起注册，服务端校验后返回 `NodeCert`，节点落盘 `node.cert`（`0600`）并删除/标记作废 token 文件。

### 5.2 握手改造（`preauth.rs`）
- 新增 `HandshakeMode`：
  - `LegacyPsk { secret }`（仅兼容迁移期，需显式 `allow_legacy_psk = true`；隐蔽/daemon 模式禁止）；
  - `MutualCert { local_key, local_cert, trust_roots, expected_peer_uuid? }`。
- `MutualCert` 流程（保持 3 消息、X25519 临时密钥、前向保密）：
  - M1：`init_eph_pub || cert_hash`（或 inline cert 引用），**移除 PSK HMAC**；
  - M2：`resp_eph_pub || server_cert/roots_ref || sig(transcript) || nonce`；
  - M3：`sig(transcript) || cert`；
  - 双向验签：证书链到钉住的 Fleet Root、UUID 与公钥绑定一致、未过期、`serial` 不在吊销快照中、scope 满足角色；
  - 方向密钥：`HKDF(X25519_shared, transcript_hash)`，不再由共享 PSK 派生。
- 节点↔节点（父子中继）同样使用 `MutualCert`；子节点内置 Fleet Root 公钥，校验上游节点证书。服务端/节点维护 `RevocationSnapshot` 缓存并随握手版本号更新。
- `HandshakeOutcome` 增加 `peer_uuid`、`peer_cert_serial` 供上层审计。

### 5.3 续期与吊销
- 节点在证书有效期过半时通过现有已认证链路发送 `CertRenewReq`；服务端校验节点身份与策略后签发新证书（可撤销旧 serial）。
- 吊销扩展：`revocations.json` 条目增加 `serial`、`revoked_at`；仍兼容按 `uuid` 吊销；服务端在握手、续期、管理命令处都检查。
- `RevocationSnapshot { version: u64, entries, issued_at, signature }` 由服务端签名；节点/备用机保存单调版本，拒绝旧版本覆盖（防回滚）；节点侧校验时使用本地快照。

### 5.4 验收（负向测试）
- 用节点 A 的 `id-file + node.cert + node.state` 无法以 B 的 UUID 连接/注册；
- 无有效 enrollment token 不能注册新节点（即使持有旧 PSK）；
- 被吊销 serial 的节点握手/续期均失败；
- 节点 A 的密钥无法解开控制器与节点 B 的 E2E 载荷；
- 篡改证书字段（uuid/pubkey/expires）导致验签失败。

---

## 6. 工作流 B：服务端身份轮换、迁移与主备一致性（P0）

### 6.1 身份轮换
- 新增 CLI/控制台命令：
  - `rotate-identity [--grace 24h]`：生成 `identity.next`（`0600`），旧根私钥签发 `ServerRotationRecord { old_pub, new_pub, effective_at, signature }`；
  - 节点支持 `--rotation-file` 导入记录，或在当前已认证会话内接收并落盘 `trust/rotations.json`（`0600`）；
  - 宽限期内容器/节点同时接受新旧根公钥；宽限期后只接受新根；旧根私钥建议离线归档并标废。
- **旧服可能已失陷的场景**：不得用旧根的签名自动建立对“新根”的信任（攻击者同样能签）。此时必须**带外更新**节点信任根（重新分发配置/重新注册），并吊销全部旧 `serial`。文档明确区分“计划内迁移（旧服可信）”与“旧服失陷迁移（必须带外换根）”。

### 6.2 备用机 / 多网关一致性
- 新增 `--fleet-state <path>`（`0600`）与 `fleet-state export/import`：
  - 内容为服务端签名的 `FleetStateSnapshot { version, nodes, revocations, operators_hash? , issued_at }`；
  - 备用机加载时验证签名与版本单调性；可配置“只有主服状态更新”或人工同步；
  - `connect_endpoints` 每个端点必须校验钉住的 Fleet Root 公钥集合；不允许无 `server_pubkey` 的兼容降级（隐蔽/daemon 模式强制）。
- 主备共享同一根密钥以保证可用性时，明确记录风险与轮换 SOP；如不需要自动备机，保持单活 + 冷备快照。

### 6.3 迁移 Runbook（写入运维文档）
1. 计划内：新机导入加密备份（root key + fleet state）→ 起服务 → 分发 rotation record → 切 DNS/回源 → 旧服排空关闭 → 宽限期后撤旧根。
2. 旧服已失陷/封禁：视为密钥泄露 → 新机生成全新根与全新节点证书 → 带外更新节点（重新配置/重装）→ 作废旧根与全部旧 serial → DNS/回源切换 → 记录事件。
3. 所有迁移步骤附检查项：吊销库版本、备用机同步、DNS TTL、证书 CT 可见性评估。

---

## 7. 工作流 C：Wire Profile、隐蔽通道与诱饵接入（P0/P1）

### 7.1 WireProfile 配置（可命名模板，CLI `--profile <name|file>`）
```toml
[wire.profile]
name = "site-api"
mode = "ws"                     # ws | http2 | http
host = "api.example.com"
path = "/api/v2/events"
query = "stream=1"
headers = { "User-Agent" = "<真实浏览器 UA>", "Accept-Language" = "zh-CN,zh;q=0.9" }

[wire.profile.auth]
kind = "cookie"                 # cookie | bearer | subprotocol（subprotocol 值为常见无害 token）
name = "sid"
ttl_secs = 60

[wire.profile.decoy]
kind = "proxy"                  # proxy | static
upstream = "127.0.0.1:8081"     # 反代到真实/克隆的诱饵站
root = ""                       # static 模式目录
preserve_status = true
error_status = 404

[wire.profile.padding]
buckets = [256, 1024, 4096]
max_pad = 512
jitter_ms = [0, 15]

[wire.profile.tls]
webpki = true
alpn = ["http/1.1"]
pin_sha256 = ""
```
- 严格 `deny_unknown_fields`，配置版本升级为 `version = 2`（兼容加载 v1；v2 新增段）。
- 旧 `--ws-path` 映射到 legacy profile；隐蔽模式禁止缺省产品路径。

### 7.2 Ticket v3（替换 `x-ut-ticket`）
- 令牌由节点 Ed25519 私钥签名，不再用共享 secret 派生：
```text
token = base64url( key_id(10B uuid) || ts(8B) || nonce(16B) || ed25519_sig )
sig   = sign(node_sk, "ut-tkt-v3|" || host || "|" || path || "|" || ts || "|" || nonce)
```
- 服务端验签：按 `key_id` 查注册表/节点证书 → 校验时间窗（默认 ±30s，TTL 60s）→ 防重放（带 TTL 淘汰的缓存）→ 通过后进入既有 X25519+证书握手。
- 头部位置由 profile 决定（Cookie / Authorization / 常见子协议值）；不出现 `x-ut-ticket`、`ut-v2` 等产品串。
- 旧 token 方案保留在 legacy 模式，且加时间戳+TTL，修正当前无过期问题。

### 7.3 诱饵路由（所有入口监听器）
- 新增 `cover.rs` 完整 HTTP/WS 处理，替代 `ws_server_upgrade` 的 callback 内固定 404：
  1. 有界读取 HTTP 请求头（限制大小/超时，防慢速攻击占用）；
  2. 命中合法 host/path/method + 有效 ticket（仅 WS/HTTP profile）→ 走隧道升级；
  3. 其余全部交给 decoy handler：反代到诱饵站或静态目录，**保留真实状态码、响应头、错误页与流式行为**；
  4. 隐蔽模式不在入口使用 64 字节盲嗅 + 2s 超时 fallback（`listener.rs::peek_or_proxy_preauth`），改为按 HTTP profile 解析路由；`raw` 模式保留旧逻辑。
- 所有未认证/错 ticket/错路径/Host 均返回与诱饵站一致的响应（不得 404 模板区分）。
- TLS 建议：**由独立 redirector（Nginx/Caddy/CDN 或已有诱饵站）终止 WebPKI TLS 并转发到内网 teamserver（私网/mTLS 隧道）**，以使用 nginx/CDN 的真实 TLS 指纹，规避 rustls ClientHello 特征；直连 Rust 监听时仅能做 rustls 参数对齐（ALPN/cipher/curve），列入 P2 评估。

### 7.4 去指纹清单（走线/磁盘/进程）
| 位置 | 现状 | V3 处理 |
| :--- | :--- | :--- |
| `ws.rs` 默认路径/头 | `/api/v1/stream`、`x-ut-ticket` | 移入 profile；隐蔽模式无产品默认；票据改签名+标准头 |
| `ws.rs` 未认证 | 固定 404 | 统一走诱饵响应 |
| `http.rs` | 固定 4 路径 + `number/length` + `Host: localhost` | legacy 保留；隐蔽 profile 用新封装或 HTTP/2 长流 |
| `protocol` 问候串 | `ut-v2-hello/ready` | 确认加密信封内后仍改为随机/协商值，消除常量 |
| 文件暂存 | `.undertow.part` | `transfer.staging_suffix` 可配置（默认仍兼容），隐蔽模板给中性名 |
| 进程/文件 | `undertow-node`、`node.log/pid/state` | daemon 路径可配置且无产品名默认；构建/部署建议可重命名二进制 |
| `Sec-WebSocket-Protocol` | 规划 `ut-v2, ut-tkt-...` | **否决**；使用常见无害子协议或 Cookie/Authorization |

### 7.5 Padding 与流量形态
- 帧级 padding 放在 AEAD 保护内，帧头携带 padding 长度并纳入 AAD/长度校验；
- bucket 大小与 jitter 按诱饵站真实流量基线配置，禁止固定节拍/固定 bucket 形成新指纹；
- 重连采用 `min(max_backoff, base * 2^n) ± jitter`；默认上限与最大重试/过期策略见工作流 D；
- 不用无界 padding 防止带宽异常。

### 7.6 可选 DNS 通道（P3）
- 仅作 bootstrap/小流量控制：`WireMode::Dns`，TXT/A 承载，base32 子域 + 随机标签 + 查询节流；不做主数据面；默认不启用。

### 7.7 验收
- 抓包/字符串扫描：隐蔽模式下报文中不出现任何产品标识串；
- 主动探测一致性测试：随机路径、错票据、非 HTTP、错 Host、TLS 握手后直接关闭，与直接访问诱饵站对比状态码/头/错误页/延迟；
- 票据重放：重启进程 / 过期 / 填满缓存后重放均拒绝；
- fail-closed：profile/TLS/证书任一失败，无 raw/明文回退；
- padding：长度认证正确、无解析越界、带宽开销 ≤ 配置上限。

---

## 8. 工作流 D：节点后台运行与生命周期（P1）

### 8.1 CLI 与配置
CLI：`--daemon`、`--foreground`、`--pid-file`、`--log-file`、`--log-level`、`--status`、`--stop`、`--cleanup`（或 `--uninstall`）。

`node.toml`（v2）新增：
```toml
[daemon]
enabled = true
pid_file = "/run/user/1000/.svc-a.pid"   # 可配置，默认不含产品名
log_file = "/var/log/.svc-a.log"
log_level = "info"
log_max_size_mb = 20
log_rotate_keep = 5
redact = true                           # 目标地址/命令/凭据脱敏

[lifecycle]
restore_listeners = "off"               # off | saved | auto（auto 需服务端授权+TTL）
reconnect_base_secs = 3
reconnect_max_secs = 300
max_retries = 0                          # 0 = 不限（配合 ttl 使用）
ttl_secs = 0                             # >0 到期自动停止/清理
```

### 8.2 实现要点
- `#[tokio::main]` 改为 `fn main()` 同步入口：先解析参数/daemon 脱离/setsid/重定向 stdio/关闭继承 fd，再构建 Tokio runtime。
- 因 workspace `unsafe_code = "forbid"`，脱离终端通过受审计的第三方安全封装（如 `daemonize` / `rustix` 安全 API）实现，不引入本仓库 unsafe。
- 父进程等待子进程就绪握手（pipe/状态），子进程启动失败（端口占用/配置错误）父进程返回非 0；启动成功即退出。
- PID 锁：`create_new` + 文件锁；`status` 报告 PID/运行时长；`stop` 发信号前校验 `/proc/<pid>/exe` 或进程启动时间，防 PID 复用误杀；PID/日志/状态文件 `0600`、`O_NOFOLLOW`、原子写。
- 信号：`SIGTERM/SIGINT` 优雅退出并清理 PID；`SIGHUP` 仅对白名单字段（日志级别、重连参数等）事务式重载，失败保留旧配置；secret/connect/pubkey/证书变更要求显式重启。
- 守护重连：不允许静默改写显式 `--reconnect 0`；daemon+connect 模式要求重连开启，使用抖动指数退避；`ttl_secs`/`max_retries` 到点停止或清理（kill-switch）。
- `restore_listeners`：`off` 默认；`saved` 仅恢复为待启用模板；`auto` 必须服务端授权且带 TTL，禁止无人值守自动重开内网监听。
- 清理：`--cleanup` 停止进程、删除 PID/state/log/temp/服务注册，保留身份文件需显式确认；用于行动收尾。
- Windows：`CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS` 做基础脱离；生产/服务化后续接 `windows-service`；容器/只读 FS 场景明确报错或降级到前台。

### 8.3 验收
- 父进程退出后子进程存活，SSH 断开不退出；重复启动拒绝；陈旧 PID 接管；`--stop` 优雅退出并删 PID；
- 日志轮转、脱敏生效；`ps` 看不到 secret；配置错误时父进程返回非 0；
- 断链退避重连、TTL 到期退出、`restore_listeners` 三种策略行为正确；
- `--cleanup` 后 pid/state/log/temp 全部清理。

---

## 9. 工作流 E：操作者管理面与审计（P1）

1. **管理面默认形态**：Unix socket `0600`（Linux/macOS）或命名管道（Windows）；TCP 管理口仅在显式配置时启用，需 `admin-token` 且绑定明确管理网/回环；V3 Web 控制台默认 **只读**，写操作走 CLI/UDS 或需二次鉴权。
2. **操作者模型**：`operators.toml`（`0600`）存 hashed token + 角色（viewer/operator/admin）；所有管理与写操作记录 `audit.jsonl`（append-only、`0600`、包含 operator/action/target/result/时间，敏感值脱敏）；高危操作二次确认。
3. **防浏览器侧攻击**（若启用本地 HTTP 控制台）：
   - 每次启动生成随机端口/会话 token；校验 `Origin`/`Host` 白名单（防 DNS rebinding）；
   - Cookie `SameSite=Strict; HttpOnly` + CSRF token；拒绝跨站简单请求；
   - 页面/命令生成绝不内联 secret（仅引用 `0600` 文件路径），不写 URL、不进剪贴板模板的可疑参数。
4. **生成接入命令**：只输出 `--config`/`--secret-file`/`--id-file` 引用，避免 `--secret`、`--socks5-proxyp` 等明文进 argv 与 shell history；对必须交互的凭据走一次性文件。
5. **REPL**：history 可禁用或落 `0600` 并脱敏；`attach` 也走操作者 token。

验收：无凭据时管理 API 全部拒绝；跨站/错误 Origin 请求被拒；审计能还原操作者与动作；生成的命令中不含明文密钥。

---

## 10. 配置/CLI 变更总表

| 组件 | 新增/变更 |
| :--- | :--- |
| node | `[security] enrollment_token_file, node_cert_file, allow_legacy_psk`；`[wire.profile]`；`[daemon]`；`[lifecycle]`；`[transfer] staging_suffix`；CLI `--daemon/--status/--stop/--cleanup/--profile/--rotation-file` |
| server | `[identity]`（轮换宽限期）；`[fleet] state_file`；`[control] operators_file, audit_file`；`[wire.profile]`；CLI `enroll-token`、`rotate-identity`、`fleet-state export/import` |
| 配置版本 | 升级 `version = 2`；加载器兼容读取 v1 并告警；严格 `deny_unknown_fields` 保持 |
| 角色模板 | `relay-edge`（默认关 shell/file、deny_private_targets=true）、`internal-node`（显式 allow-cidr）、`full`（显式声明） |

---

## 11. 分阶段实施计划

| 阶段 | 范围 | 主要交付 | 依赖 |
| :--- | :--- | :--- | :--- |
| P1 身份体系 | 工作流 A + B | `fleet.rs` 证书/吊销快照/签发；`preauth` MutualCert；enroll/rotate/fleet-state；负向测试 | 无 |
| P2 隐蔽接入 | 工作流 C | `profile.rs`/`cover.rs`/`padding.rs`；ticket v3；诱饵路由；去指纹；fail-closed；主动探测测试 | profile 配置与握手可独立于 P1 并行，但 ticket v3 依赖 P1 证书 |
| P3 节点常驻 | 工作流 D | `daemon.rs`/`state.rs`/`cleanup.rs`；PID/log/信号/清理；生命周期与重连策略 | 无（可与 P1/P2 并行） |
| P4 管理面 | 工作流 E | 操作者 token/RBAC/审计；UDS 默认；Web 控制台只读+CSRF/Origin；生成命令脱敏 | 依赖配置框架 |
| P5 加固与可选 | 轮换自动化、主备快照同步、TLS 指纹/redirector 模板、padding 调优、DNS 通道 | 文档 + 工具 + 可选模块 | P1~P4 |

每阶段完成条件：代码 + 单测 + 集成/e2e 矩阵 + 文档更新 + `cargo test/clippy` 全绿，既有 legacy 模式回归通过。

---

## 12. 测试矩阵（在现有 `scripts/e2e_full_matrix.py` 基础上扩展）

1. **身份负向**：盗取节点 A 全部文件不能以 B 连接/注册；无 token 不能注册；吊销 serial 失败；跨节点 E2E 不可解。
2. **轮换/备机**：计划内轮换新旧根共存→旧根失效；旧服失陷场景带外换根；备用机旧版本快照拒绝；吊销同步。
3. **主动探测一致性**：随机路径/错票据/错 Host/非 HTTP/TLS 指纹对比诱饵站；响应状态/头/错误页/延迟容差。
4. **票据重放**：过期、重启后、缓存满后重放全部拒绝。
5. **降级与 fail-closed**：profile/TLS/证书失败不回落 raw/明文；缺 `server_pubkey` 在隐蔽/daemon 模式拒绝启动。
6. **daemon 生命周期**：脱离/单实例/陈旧 PID/status/stop/信号/SIGHUP 事务重载/日志轮转/脱敏/清理/容器降级。
7. **走线禁用词**：pcap 或 wire 捕获中无产品标识串（默认 profile）。
8. **生命周期策略**：抖动退避、max_retries、ttl 到期、restore_listeners 三策略、auto 需服务端授权+TTL。
9. **管理面**：无 token/错 token/跨 Origin/DNS rebinding 风格 Host/CSRF 拒绝；操作者审计；生成命令不含明文 secret。
10. **既有回归**：raw/ws/http/quic + TLS 全矩阵、文件断点续传、多级路由、吊销、零信任 v2 测试全部保持通过。

---

## 13. 残余风险（明确记录）

- **TLS 指纹**：rustls 默认 ClientHello 与浏览器/CDN 不同；优先由 redirector/CDN 终止 TLS；直连模式仅能做到参数对齐，不承诺完全一致。
- **基础设施信誉**：新域名、CT 日志、证书年龄、被动 DNS、IP 信誉属于代码之外的关联面；优先复用老域名/证书与独立 redirector。
- **CDN/域前置**：SNI≠Host 可能被 CDN 421/封禁，且可能超出 CDN ToS；需在授权范围与部署文档中明确。
- **DNS 通道**：高熵子域、TXT 频率、NXDOMAIN、解析器限速都是可观测特征，仅作低带宽备用。
- **流量关联**：多节点同一域名/指纹/节拍仍可被关联；需多 front 域/分散出口，属于部署策略。
- **共享根密钥的备机**：HA 可用性与最小信任半径存在权衡；本方案默认主活+签名快照，若强制热备需接受同根风险并制定轮换 SOP。
- **主机取证**：本方案不承诺隐藏本机内存/磁盘文件痕迹；通过最小化日志、0600、清理命令与 TTL 降低影响面。

---

## 14. 待拍板事项

1. **身份体系**：确认采用“每节点证书 + 短 TTL 续期”（推荐），还是只做“一节点一 PSK”的轻量方案？
2. **Legacy PSK**：保留迁移期兼容开关（默认关闭、隐蔽/daemon 禁），还是 V3 直接移除？
3. **管理面**：默认 UDS-only（推荐）+ Web 只读；还是保留 localhost Web 写操作（需按工作流 E 加 token/Origin/CSRF）？
4. **`restore_listeners` 默认**：`off`（推荐）还是 `saved`？
5. **主备同步**：接受“单活 + 签名快照冷备”（推荐），还是要求热备共享状态（接受同根密钥风险）？
6. **TLS 指纹**：接受“redirector/CDN 终止 TLS（推荐）+ Rust 直连为次优”，还是投入做 Rust 侧 TLS 指纹模拟？
7. **实施顺序**：按 P1→P5 顺序，还是先做 P2/P3（隐蔽通道 + daemon）再回头补身份体系？

---

## 15. 实施完成状态（按推荐决策全部落地）

用户已确认 7 项推荐决策并指示开工，P1～P5 全部实现并测试通过（分支 `feat/redteam-infra-v3`）：

| 阶段 | 决策项 | 落地状态与位置 | 关键测试 |
| :--- | :--- | :--- | :--- |
| P1 | 1. 每节点证书 + 短 TTL 续期 | ✅ `undertow-protocol/src/fleet/*`、`undertow-transport/src/cert_hs.rs`、`undertow-server/src/fleet.rs`、`app/fleet_api.rs`、`node/src/fleet.rs` | `transport/tests/cert_auth.rs`、`server/tests/fleet_identity.rs`、`fleet_cli_e2e.rs` |
| P1/P2 | 2. Legacy PSK 仅显式迁移开关、禁回退明文 | ✅ `--require-cert` 服务端严格拒绝 PSK；节点 bundle 模式默认禁 PSK（`--allow-legacy-psk` 显式开启）；隐蔽 WS 永不回退 TCP；`0x01` 信封改每跳 `link_key` + 每节点 `envelope_key`（`envelope.rs`） | `stolen_node_cert_cannot_impersonate_sibling_or_join_via_psk`、混合迁移回归 |
| P4 | 3. 管理面默认 UDS + Web 只读 | ✅ UDS `0600` 默认 `uds-owner`；`operators.rs` 哈希 token + viewer/operator/admin RBAC；`web_console.rs` 严格只读（非读请求 405）、严格 CSP/Host/Origin/Sec-Fetch-Site 防护 | `server/tests/operator_web_security.rs` |
| P3 | 4. `restore_listeners` 默认 `off` | ✅ `off` / `saved`（只存模板）/ `auto`（须 `ListenerRestoreGrantV1` 签名 TTL 授权），CLI `restore-grant` | `node_daemon.rs`、`lifecycle_state` 单测 |
| P1 | 5. 主活 + 签名快照冷备 | ✅ `FleetStateSnapshot` 根签名 + 单调 `revision` 防回滚 + 吊销并集合并；`--fleet-read-only` 拒绝本地签发 | `cold_standby_snapshot_revocation_serial_and_readonly_enforcement` |
| P2 | 6. redirector/CDN 终止 TLS，WebPKI 校验 | ✅ `deploy/nginx-redirector.conf`、`deploy/Caddyfile`；`tls.rs` `build_client_tls_config_webpki` + 严格 SNI `wrap_tls_client_strict`；`--tls-webpki` | `webpki_tls_rejects_self_signed_and_scans_get_decoy_or_close` |
| 全部 | 7. P1 → P5 顺序 | ✅ P1～P5 依次提交，阶段回归全绿后进入下一阶段 | 见下 |

### 全协议覆盖情况
- **库内全栈测试**：`fleet_identity.rs`（raw→ws、wss→http、http→quic、quic→raw 异构 3 级链 + 末端 SOCKS5）；`hardening_v5.rs`（`raw`、`raw+TLS`、`ws`、`wss`、`http`、`http+TLS`、`quic` 7 种线级组合在**纯证书模式**下逐一验证 Shell、Forward、SOCKS5、文件上传/下载 SHA-256）；`covert_fleet.rs`（Cookie / Bearer / Subprotocol 三种鉴权头 + WSS + Padding 多级隧道 + SOCKS5）。
- **真实 OS 进程矩阵**：
  - `scripts/e2e_full_matrix.py`（原有 7 大真实进程场景，7 种线级与 TLS 组合、SOCKS5/HTTP 代理、端口复用回退、GBK 双转码、5 层双分支异构级联恢复、16 流反向压测、QUIC→WSS→RAW 零信任沙箱与审计）；
  - `scripts/e2e_v3_matrix.py`（新增 3 大 V3 真实进程场景：证书离线签发 + WS 在线 token 注册 + 文件 SHA-256 + 吊销；隐蔽 profile 诱饵站探针对比 + 节点 `--daemon` 完整生命周期与防重复；`--connect-endpoints` 多网关跳过死服与伪服容灾）。

### 超出原方案补强项（实施中发现并修复）
- **在线注册信道加密**：采用临时 X25519 DH + 服务端根签名握手加密注册请求，token 和节点密钥持有证明不以明文上线；服务端响应加密返回 bundle。
- **信封密钥混合拓扑精确对称**：`0x01` 信封按 `HI`/`TEMP_UUID` 用本跳 `link_key`，控制器与注册节点之间用每节点随机 `envelope_key`（中继不可读，持某节点密钥无法解密兄弟节点引导载荷），legacy 链路保持原 PSK key。
- **多实例同目录隔离**：默认 fleet 状态文件名派生为 `<根id文件名stem>.fleet_state.json`，避免同目录多个服务端实例互相覆盖状态文件。
- **PID 防误杀与 staging 权限**：`--stop` 通过 `/proc/<pid>/cmdline` 或 `/bin/ps` 校验目标确为 `--daemon-child` 才发信号；文件暂存强制 `0600` 且支持自定义中性后缀。
