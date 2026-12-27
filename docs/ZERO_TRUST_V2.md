# Undertow Zero-Trust V2：安全模型、运维加固与单应用打包

> **V3 延伸文档**：每节点证书身份、WireProfile 隐蔽接入、节点后台 daemon、RBAC 与只读 Web 控制台见 [`OPS_RUNBOOK_V3.md`](./OPS_RUNBOOK_V3.md)，架构设计见 [`REDTEAM_INFRA_V3.md`](./REDTEAM_INFRA_V3.md)。

本文档说明 `feat/zero-trust-v2` 分支引入的协议加密、零信任身份与管理面隔离、节点最小权限沙箱、配置与审计能力，以及**客户端单应用打包规范**。

---

## 一、传输协议与加密分层

三种传输载体均可**独立运行完整链路**，也可按跳混联：

| 模式 | 外层载体 | 链路加密 | 典型场景 |
| :--- | :--- | :--- | :--- |
| `raw` | 纯 TCP（可叠加 `--tls-enable`） | 默认逐跳 X25519 + PSK 挑战握手 + `ChaCha20-Poly1305` 逐跳 AEAD | 内网直连、免证书高速级联 |
| `ws` / `wss` | 标准 RFC 6455 WebSocket（支持 `--ws-path` 自定义路径） | `wss` 为标准 TLS 1.3（支持 `--tls-cert`/`--tls-key` 真实证书与 `--tls-pin-sha256` 指纹固定） | 接入标准 Nginx / Caddy 反代 |
| `quic` | 原生 UDP QUIC（`quinn`，TLS 1.3，ALPN `h3`） | 原生强制 TLS 1.3 | 弱网/高丢包链路：单连接 **16 路原生单向数据流 + 独立控制流 + RFC 9221 原生 UDP 数据报**，彻底消除流间队头阻塞 |

安全信封与数据面性能规则：
- **QUIC 原生多流与数据报**：握手完成后，保活/拓扑信令独占主双向流（Stream 0），`Forward`/`Backward`/`SOCKS5 TCP`/文件/终端按会话或 `seq` 哈希分片至 16 条独立原生 QUIC 单向流，MTU 内的 `SOCKS5 UDP` 直接走 RFC 9221 `QUIC DATAGRAM`（超 MTU 大包自动无缝回退至可靠流）。
- **双向大文件断点续传与零拷贝负载**：上传与下载均先写入同目录 `<dest>.undertow.part` 暂存文件并在完成后原子重命名（绝不暴露半成品损坏文件）；中断重传时自动对已有 `.undertow.part` 执行流式 **SHA-256 前缀校验**（`O(1)` 内存，1-RTT 协商），一致则仅续传剩余分片，源文件若已变更则自动回退全量重传；协议层数据帧采用 `Bytes` 引用计数零拷贝切片。
- 帧的 `sender || accepter || message_type` 作为 AEAD 的 AAD 参与认证，篡改路由头或类型即认证失败。
- **跨跳端到端（E2E）隔离**：Controller 与各 Node 之间通过 `E2eKeyAnnounce` / `E2eKeyEstablish` 完成临时 X25519 密钥协商（节点身份 Ed25519 签名），业务载荷在 Controller 与目标 Node 之间使用 `0x02` E2E 信封（计数器 nonce + 滑动防重放窗口）加密封装，中间中继节点只做 `Forward` 零解密透传。
- **防降级与断链韧性**：`E2eKeyring` 维护与当前会话绑定的入站锁——一旦从某 sender 收到有效 `0x02` 帧，非引导类消息拒绝回退到 `0x01` bootstrap 信封（丢弃该帧，绝不交付给业务层）；同时单帧 AEAD/重放/过期密钥失败只丢弃单帧，不再误拆整条多跳根链路。
- 解压采用自适应 LZ4（小包与高熵数据直接直发），强制解压尺寸上限防御解压炸弹，已移除 `md-5` 静态令牌。

---

## 二、三类凭据物理隔离与信任模型

| 凭据 | 用途 | 严禁用于 |
| :--- | :--- | :--- |
| **`-s` / `--secret`（或 `--secret-file` / `UNDERTOW_SECRET`）** | 数据面节点入网 PSK 与帧加密派生 | 严禁用于 TCP 管理口 `--control-addr` 鉴权 |
| **服务端 Ed25519 公钥（`--server-pubkey`）** | 节点锚定真实控制端身份，防止他人拿着泄漏的 `-s` 冒充服务端控制被动节点 | 只有公钥，不包含私钥 |
| **`--admin-token` / `--admin-token-file` / `UNDERTOW_ADMIN_TOKEN`** | TCP 管理口独立管理凭据 | 绝不回退到数据面 `-s` |

**信任边界说明**：
- 仅传 `-s` 的兼容模式下，所有持有相同 `-s` 的参与方共享信任基础；只有为节点配置 `--server-pubkey` 后，节点才严格验证服务端 Ed25519 签名，握手签名验证失败**绝不降级重连到未锚定服务端**。
- 服务端通过 `--id-file <path>` 指定持久化 Ed25519 身份（文件不存在时自动生成，`0600`；已存在文件若是 `0644`/软链接/非普通文件则拒绝启动；文件损坏时拒绝启动并**绝不静默覆盖私钥**）。

---

## 三、身份、吊销与 REPL 管理命令

- **节点身份 `--id-file`**：持久化 `<uuid>:<ed25519_pkcs8_hex>`（原子写入 `0600`）；只读/容器文件系统写入失败时降级为内存身份继续运行。重启进程可保留 UUID 与身份密钥。
- **持久化吊销 `--revocation-file <path>`**：
  - 保存被吊销的 UUID 与绑定的 Ed25519 公钥（JSON，`version = 1`，原子 temp+fsync+rename 写入，`0600`）。
  - 配置 `--id-file` 时若未显式指定 `--revocation-file`，默认派生到同一目录下的 `revocations.json`。
  - 启动时若吊销文件 JSON 损坏、版本不符、公钥 hex 非法或权限过宽，**直接拒绝启动（fail-closed）**。
  - 执行吊销时若文件落盘失败，命令向管理员返回错误（不会谎报“已永久吊销”），同时本进程内存仍保持封禁（fail-safe）。
- **REPL 管理命令**（本机控制台与 `attach` 均可用）：
  - `identity`：显示本服务端 Ed25519 公钥（64 位 hex），用于节点配置 `--server-pubkey`。
  - `revoke <id|uuid>`：按在线数字 ID（自动转换为稳定 UUID）或 UUID 吊销节点；立即断开连接、清除其 E2E 会话密钥并写入吊销文件。数字 ID 绝不作为持久化吊销键写入。
  - `revoked`：列出当前全部已吊销的 UUID 与公钥条目。

---

## 四、管理面（`--daemon` / `attach`）安全边界

| 接入方式 | 鉴权 | 传输保护 |
| :--- | :--- | :--- |
| Unix Domain Socket（`--control-socket`） | 内核文件权限（目录 `0700`、socket `0600`） | 本机 IPC（不经过网络） |
| TCP（`--control-addr <ip:port>`，含回环地址） | **强制要求独立非空 `--admin-token`**（无 token 时 `ControlServer` 拒绝启动） | X25519 + PSK 挑战握手后，全程 `ChaCha20-Poly1305` 双向计数器 nonce AEAD（`EncryptedControlStream`），同时强制抗重放、抗篡改与防截断 |

- 并发 TCP 控制握手上限 64，未通过握手的连接直接丢弃。
- 已用 `attach --control-addr ... -s <fleet-secret>` 的旧脚本需迁移为 `--admin-token`（或 `UNDERTOW_ADMIN_TOKEN` 环境变量）：**即使传入正确的 `-s`，TCP 管理口也会拒绝连接**。

---

## 五、防失陷客户端与节点最小权限沙箱

### 1. 服务端入站零信任防护（防止“一台客户端失陷波及服务端与兄弟节点”）
- **`BackwardStart` 反向穿透白名单**：完全忽略客户端报文中的 `uuid` 与 `lport`（字段标记为 `_untrusted_*`），只根据经 AEAD 认证的 `header.sender` 和 `rport` 查询服务端自己的 `BackwardRegistry`。只有操作员事先对该节点显式开启过 `backward` 映射，服务端才会去连接**服务端自己配置的 `lport`**；未登记、已删除、其他节点的映射一律拒绝且不产生任何本地 TCP 连接。
- **流与拓扑归属校验**：`ForwardData`/`ForwardFin`/`SocksTcpData`/`BackwardData` 等通过 `try_deliver_from` / `remove_if_owned_by` / `is_seq_owned_by` 校验 `seq` 归属，越权投递或关闭流直接丢弃；`MyInfo` 只更新 `header.sender` 自身详情；`ChildUuidReq` 强制 `parent_uuid == sender` 并受每节点子节点配额（1024）限制；`NodeOffline` 只能上报自身或自身下属子树，跨分支伪造直接拒绝。
- **E2E 会话清除边界**：节点离线/子树清理时只清除该子树节点的 E2E 密钥，绝不因单根故障触发全局清理而误删其它健康根节点的会话密钥。

### 2. 节点侧能力锁死与出口/文件沙箱（`undertow-node`）
| 参数 | 作用 |
| :--- | :--- |
| `--disable-shell` / `--disable-ssh` / `--disable-file` | 彻底关闭对应能力；收到请求立即回 `ok=0`/`FileDownRes{ok:0}` 拒绝，不创建子进程、不创建文件、不产生网络连接 |
| `--file-root <dir>` | 所有上传/下载路径必须位于该目录内；拦截绝对路径越界、`../` 穿越、父目录符号链接逃逸、目标文件/悬空符号链接逃逸 |
| `--deny-private-targets` | 阻断回环、RFC1918 私网、链路本地、ULA、CGNAT、组播、保留地址以及云元数据（`169.254.0.0/16`、`fd00:ec2::254`），自动归一化 IPv4-mapped IPv6 |
| `--allow-cidr <cidr>`（可重复） | 仅允许访问白名单 CIDR 内的目标；非法 CIDR 在启动阶段直接报错 |

网络防重绑定保证：SOCKS5、Forward、SSH、SSHTunnel 均使用**通过策略校验的同一份 `SocketAddr` 列表**直连目标 IP，不会在校验通过后再把原始域名交给连接库二次 DNS 解析。

---

## 六、声明式 TOML 配置（`--config`）与密钥优先级

配置文件要求（服务端与节点一致）：
- 必须包含 `version = 1`（不支持版本直接报错）。
- 严格 `#[serde(deny_unknown_fields)]`：**字段拼写错误立即报错**，防止安全配置项静默失效。
- 在 Unix 上强制文件为**非符号链接的普通文件且权限为 `0600` 或 `0400`**（组/其他用户任何权限位存在即拒绝启动）。
- **不允许在 TOML 中写明文密钥或 Token**（`secret = "..."` 会被当作未知字段拒绝），只能引用 `secret_file` / `admin_token_file` 路径。

密钥加载严格优先级（高优先级绝不静默回退到低优先级覆盖显式空文件）：
1. 显式 CLI 文件：`--secret-file` / `--admin-token-file`（均要求 `0600` 权限；读取失败或管理 token 为空立即报错）
2. 显式 CLI 值：非空 `--secret` / `--admin-token`
3. 环境变量：`UNDERTOW_SECRET` / `UNDERTOW_ADMIN_TOKEN`
4. TOML 引用：`[security].secret_file` / `[control].admin_token_file`

节点示例（`node.toml`）：
```toml
version = 1

[network]
connect = "10.0.0.5:9999"
up = "quic"
down = "ws"
tls_enable = false

[security]
secret_file = "/etc/undertow/fleet.secret"
id_file = "/etc/undertow/node.identity"
server_pubkey = "<服务端 identity 命令输出的 64 位 hex 公钥>"

[sandbox]
disable_shell = true
disable_ssh = true
file_root = "/srv/undertow-share"
deny_private_targets = true
allow_cidrs = ["10.20.0.0/16"]
```
对应可写 `0600` 的密钥文件后启动：`undertow-node --config node.toml`。

---

## 七、`attach --json` 与审计日志（`--audit-log`）

### `attach --json`
- 以 NDJSON（每行一个完整 JSON 对象）输出到 stdout，stdout 不混入任何非 JSON 文本、prompt 或 ANSI 颜色序列。
- 事件类型：`command`（命令回显）、`output`（异步输出）、`command_done`（含 `ok`/`exit`/`in_session`/`lines`）、`error`（含稳定 `code`）、`completed`（含 `success`）。命令失败时进程退出码非 0。
- 自动脱敏：`pass=`、`password=`、`secret=`、`token=` 等 `key=value` 值替换为 `***`；命令回显中的 `socks <addr> <user> <pass>` 与 `ssh` 位置参数口令替换为 `***`。
- 非交互模式：通过 `-e` 传入命令或从非交互 stdin 读取命令行；若收到服务端交互式 prompt，返回 `interactive_prompt_not_supported` 错误并失败退出（绝不挂起等待输入）。

### `--audit-log <path>`（也可由 TOML `[audit] path` 配置）
- JSONL 格式，`0600` 权限创建与追加，拒绝覆盖软链接或权限过宽的已存在文件。
- 每条记录字段：`schema_version`（固定 `1`）、`timestamp_unix_ms`、`action`、`outcome`（`success`/`denied`/`error`）、可选 `subject_id`、`actor_id`、`detail`（自动脱敏与过滤控制字符，所有换行经 JSON 转义，单条记录永远只占一行）。
- 记录事件：节点上线/重连/下线（`node_online`/`node_reonline`/`node_offline`）、节点吊销（`node_revoked`）、TCP 控制口鉴权成功/失败（`control_access_accepted`/`control_access_rejected`）、SOCKS/Forward/Backward 隧道开启与关闭（`tunnel_opened`/`tunnel_closed`）。
- 审计文件不记录共享密钥、管理 token、SOCKS 密码、私钥或交互式终端内容。审计写入失败会在服务端日志输出 `WARN` 告警。

---

## 八、客户端单应用打包规范（严格约束）

**硬性要求：客户端打包后，压缩包内有且仅有一个独立可执行程序。**

由 `scripts/package_client.py` 在打包阶段机器强制保证：
1. 归档内成员数**严格等于 1**，且文件名为裸文件名 `undertow-node`（Windows 为 `undertow-node.exe`）——**不包含** `undertow-server`、不包含任何辅助进程/子二进制、不包含脚本、README、DLL/dylib 或目录项。校验失败脚本以非零退出。
2. 通过 cargo 构建时仅执行 `cargo build --release -p undertow-node`（只构建客户端包）。
3. musl 构建强制解析 ELF 程序头，验证**不存在 `PT_INTERP` 与 `PT_DYNAMIC`**（纯静态链接、无动态加载器与 libc 依赖）。
4. 所有功能内联在单一二进制内，节点运行时**不调用任何外部 sidecar 或 Python 脚本**（`scripts/pty_bridge.py` 仅用于测试机驱动控制台测试，不进入发布包，也不被 `undertow-node` 引用）。

使用方式：
```bash
# 本机平台单文件打包（产物在 dist/client/undertow-client-<platform>.tar.gz）
make package-client

# 编译期按需裁剪最小攻击面节点（默认开启 ws,quic,ssh,file,shell；--no-default-features 仅保留 raw/tls + Forward/Backward/SOCKS5）
cargo build --release -p undertow-node --no-default-features
cargo build --release -p undertow-node --no-default-features --features quic,file

# 指定预编译二进制打包（例如已有 musl 静态编译产物）
python3 scripts/package_client.py \
  --target x86_64-unknown-linux-musl \
  --binary /path/to/undertow-node \
  --expect-static

# 仅校验已有压缩包是否满足“严格只有一个文件”
python3 scripts/package_client.py --verify-only dist/client/<archive>.tar.gz
```

CI 保障（`.github/workflows/ci.yml`）：
- `client-package` 矩阵（Linux x86_64、macOS arm64、Windows x86_64）分别构建客户端并在上传 artifact 前运行 Python 解包断言（归档成员严格为 `['undertow-node']` / `['undertow-node.exe']`）并独立运行 `--help`。
- `client-musl-static-package` 在 Alpine（musl）容器内构建静态 `undertow-node`，执行 ELF `PT_INTERP`/`PT_DYNAMIC` 检查与解包唯一文件断言后直接运行二进制。
- 集成测试 `client_package_has_exactly_one_app_and_runs_standalone` 将唯一解包出的二进制放进空目录，独立启动并完成完整连接、E2E 握手与端口转发。

---

## 九、本轮明确未纳入的范围

为避免扩大高风险能力面，本分支刻意未实现以下能力：
- 节点本地交互式 Shell 的原生 PTY 分配与窗口尺寸同步（`ShellResize` 协议消息保留，节点端处理保持无副作用空实现；现有 Shell 维持既有管道桥接模式）。
- 断线或服务端重启后自动重建/重挂隧道监听器的 `--state-file` 期望状态自愈持久化。
- 任何用于规避安全监测/DPI 的流量伪装、反检测欺骗特性。
