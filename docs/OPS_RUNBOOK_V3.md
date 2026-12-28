# Undertow V3 红队基础设施运维手册（Runbook）

> 适用基线：`feat/redteam-infra-v3`（在 `main@57074dc` 基础上完成 P1～P5 重构）
> 前置阅读：`docs/ZERO_TRUST_V2.md`（零信任边界）、`docs/REDTEAM_INFRA_V3.md`（架构设计书）
> 使用范围：仅限书面授权的红队/渗透测试与安全演练基础设施。

---

## 0. 默认决策速查

| 项 | V3 默认行为 |
| :--- | :--- |
| 节点身份 | 支持**每节点独立证书 `NodeCert`**（默认 7 天 TTL），同时保留 legacy PSK 兼容 |
| Legacy PSK | 库默认兼容；一旦使用 `--node-bundle` / `--enroll-token-file` 或 `--require-cert`，节点端默认拒绝 PSK 回退（除非显式 `--allow-legacy-psk`）；`--require-cert` 服务端强制拒绝一切 PSK 握手，永不回退明文 |
| 管理面 | 本机优先 Unix Domain Socket（目录 `0700`、socket `0600`）；TCP 管理口需外层独立 `--admin-token` PSK，配置了 `--operators-file` 后还要求会话内 `login token=...` |
| 本地 Web 控制台 | **默认不启动**；`--web-console` 默认只读模式，加 `--web-manage` 启用基于 `operators.toml` 的 RBAC 管理（共享 `web.token` 永远降级为只读 `viewer`），加 `--web-allow-exec` 仅向具名 `admin` 开放原生 PTY Web 终端；默认只绑 `127.0.0.1`（非回环强制配 `--web-tls-cert`/`--web-tls-key`） |
| `restore_listeners` | 默认 **`off`**（重启不恢复运行期动态监听）；`saved` 只存模板不自动绑；`auto` 必须持有效服务端签名 TTL 授权 |
| 隐藏/守护模式凭据 | `--daemon` 禁止命令行出现 `-s/--secret/--socks5-proxyp`，必须走 `secret_file` / TOML |
| TLS 校验 | `--tls-webpki` 使用系统根证书并严格校验域名/SNI，绝不回退自签；证书钉扎用 `--tls-pin-sha256` |
| 文件暂存 | 默认 `.undertow.part`（可用 `--staging-suffix` 改中性名），落盘强制 `0600`，完成原子 rename |

---

## 1. 构建与产物

推荐使用 rustup 工具链（避免本机 Homebrew 动态库链接问题）：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=stable
cargo build --release -p undertow-server -p undertow-node
```

产物：`target/release/undertow-server`、`target/release/undertow-node`（release 已开启 `strip`、`lto`、`opt-level=z`）。

---

## 2. 每节点证书体系上线流程

### 2.1 方式 A：离线预签发（推荐用于隔离内网深层节点）
不依赖节点提前连通服务端；签发结果通过 `0600` bundle 文件分发。

1. 在目标节点（或分发机上）生成节点身份并获取公钥：
   ```bash
   undertow-node --init-identity ./node.id
   # 输出:
   # uuid=<10位初始标识>
   # pubkey=<64位Ed25519公钥hex>
   ```
2. 在服务端**在线控制台或 `attach`** 中签发 bundle（推荐在线签发，避免多个进程同时写同一 `fleet_state.json`）：
   ```bash
   undertow-server attach --control-socket /run/undertow/server.sock \
     -e "issue-cert <pubkey_hex> /path/to/node.bundle 604800 relay"
   ```
   - 离线静态子命令也可用（服务端未运行同一 state 文件时）：
     ```bash
     undertow-server issue-cert --id-file /etc/undertow/root.id \
       --node-pubkey <pubkey_hex> --out /path/to/node.bundle --ttl-secs 604800
     ```
   - 输出包含 `uuid=<节点正式UUID>`，bundle 文件权限 `0600`，内含根签名证书 + 每节点随机 `envelope_key`。
3. 把 `node.bundle` 与 `node.id` 分发到目标节点（`0600`），节点启动（无需 `-s` PSK，无需 `--enroll-token-file`）：
   ```bash
   undertow-node -c <server_or_parent_ip:port> -up wss \
     --node-bundle /path/node.bundle --id-file /path/node.id \
     --server-pubkey <根公钥hex> --reconnect 3 --heartbeat-timeout 15
   ```
   - 节点证书里绑定的 `uuid` 即正式 UUID（跨进程重启不变，即使 `id_file` 原先写的是临时前缀也会被 bundle 校正并原子回写）。
   - 证书续期：再次对同一 `node_pubkey` 执行 `issue-cert`，服务端复用原 `uuid` 与 `envelope_key`、签发新 `serial` 与新过期时间；把新 bundle 替换落盘并重启节点即可。

### 2.2 方式 B：在线一次性 Token 注册（适合可达服务端/CDN 入口的新节点）
1. 签发一次性令牌（默认 TTL 600 秒）：
   ```bash
   undertow-server enroll-token --id-file /etc/undertow/root.id --out /tmp/enroll.token --ttl-secs 600
   # 或在运行中的服务端 REPL/attach:
   # enroll-token /path/enroll.token 600 relay
   ```
2. 把 `enroll.token`（`0600`）分发到节点并执行：
   ```bash
   undertow-node -c <server_host:port> -up wss \
     --enroll-token-file /tmp/enroll.token \
     --node-bundle /etc/undertow/node.bundle \
     --id-file /etc/undertow/node.id \
     --server-pubkey <根公钥hex> --reconnect 3 --heartbeat-timeout 15
   ```
   - 在线注册通道本身使用**临时 X25519 DH 加密 + 服务端根签名验证**：令牌与节点私钥持有证明（`proof_sig`）均密文传输，主动 MITM 偷不到令牌。
   - 注册成功后 bundle 落盘；下次重启（即便命令里还带着 `--enroll-token-file`）**优先读取已有 bundle**，不会重复核销令牌。
   - 令牌 `serial` 一经使用即原子记入服务端 `used_enroll_serials` 并落盘到 `<根id stem>.fleet_state.json`——**即使服务端进程重启，重放同一令牌也会失败**（已有自动化测试覆盖）。

### 2.3 隔离内网子节点如何挂到上级节点
- 上级节点先由服务端开启下游监听：
  ```bash
  undertow-server attach --control-socket <sock> -e "use <上级uuid>" -e "listen 0 127.0.0.1:<port>" -e "back"
  ```
  （也可在交互式 `attach` 中用 `use <id|uuid>` 后 `listen` 选择普通监听。）
- 下级节点同样持有自己的 bundle（`issue-cert` 离线签发），`-c` 指向上级节点的 `ip:port`，其 `upstream` 使用与上级 `downstream` 一致的传输协议（`raw`/`ws`/`quic`/TLS 及 `--profile` 若开启）。
- 上级节点通过**逐跳证书握手**验证下级证书（同一 Fleet Root、未过期、未吊销、`relay` scope），并强制下级 HI 中的 UUID 等于其证书 UUID；控制器再通过端到端 `E2eKeyAnnounce` 核验 `UUID ↔ 公钥 ↔ 证书 serial` 绑定与 scope。

---

## 3. 隐蔽传输层（`WireProfile` + 诱饵站 + Ticket v3）

### 3.1 `profile.toml` 示例（WS over TLS，适配 CDN / Nginx / Caddy）

```toml
name = "ops-events"
mode = "ws"
host = "api.example.com"          # HTTP Host / SNI 默认来源（也可由 --domain 指定 SNI）
path = "/api/v2/events"           # 必须非默认产品路径
auth_kind = "cookie"              # cookie | bearer | subprotocol
auth_name = "sid"                 # cookie 名称
subprotocol_value = "chat"        # auth_kind=subprotocol 时的首个常规子协议值
tls_webpki = true                 # 直连 TLS 时启用 WebPKI + 域名校验（由 CDN 终止 TLS 到内网源站时源站可关）

[headers]
User-Agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"

[decoy]
kind = "proxy"                    # proxy（反代到真实 HTTP 站点）| static（本地目录）
upstream = "127.0.0.1:8081"       # decoy static 时配 root = "/srv/www"

[padding]
buckets = [512, 2048, 8192, 32768]
max_pad = 128
jitter_ms = 10
```

规则与安全保证：
- 鉴权头只使用标准 `Cookie` / `Authorization: Bearer` / `Sec-WebSocket-Protocol`（**不再使用** `x-ut-ticket`，也**不使用** `ut-v2` 子协议前缀）。
- 凭证为 **Ticket v3**：`Ed25519` 签名的短 TTL 令牌（默认 30 秒，可配 5～300 秒），绑定请求路径哈希 + 16 字节随机 nonce + 带 TTL 的重放缓存。过期、路径不符、改签名、重放均拒绝。
- 服务端只在 `signer_pub` 属于**已注册且证书未过期未吊销的节点**时放行升级；其余任何情况（错路径、错 Host、无票、错票、重放票、非 GET、非 WS 请求）**统一进入诱饵处理**，返回与直接访问诱饵站一致的响应，而不是固定 404。
- **Fail-closed**：客户端升级失败或 101/Accept 校验失败直接报错，绝不退回裸 TCP/明文。
- 配置文件与 TOML 校验均为 `deny_unknown_fields`，非法 header 名/控制字符、保留头覆盖会在启动时直接报错。

### 3.2 服务端与节点启用

服务端 TOML（`server.toml`，`0600`，`version = 2`）：
```toml
version = 2

[network]
listen = "127.0.0.1:18443"      # 内网源站只绑回环；公网 TLS 由 Nginx/Caddy/CDN 终止
down = "ws"
tls_enable = false              # 若源站直连 TLS 则改 true 并配 tls_cert/tls_key

[security]
identity_file = "/var/lib/undertow/root.id"
revocation_file = "/var/lib/undertow/revocations.json"

[fleet]
require_cert = true
allow_legacy_psk = false

[control]
socket = "/run/undertow/server.sock"
```

也可以用 `--profile profile.toml` 直接在 CLI 指定（TOML 内联 `[profile]` 段同样支持）。

节点 TOML（`node.toml`，`0600`）：
```toml
version = 2

[network]
connect = "api.example.com:443"
up = "ws"
down = "ws"
tls_enable = true
domain = "api.example.com"
heartbeat_timeout = 15
connect_endpoints = ["api-b.example.com:443", "api-c.example.com:443"]  # 可选静态主备网关

[security]
id_file = "/etc/undertow/node.id"
secret_file = "/etc/undertow/fleet.secret"   # 证书模式下仅作为非证书链路兜底，证书链路不用
server_pubkey = "<64hex根公钥>"

[fleet]
bundle_file = "/etc/undertow/node.bundle"
allow_legacy_psk = false

[daemon]
pid_file = "/run/user/1000/svc.pid"
log_file = "/var/log/svc.log"
log_level = "info"
log_max_size_mb = 20
log_rotate_keep = 5

[lifecycle]
restore_listeners = "off"
reconnect_base_secs = 3
reconnect_max_secs = 120
max_retries = 0
ttl_secs = 0
```

启动：
```bash
# 前台（调试或交给 systemd/supervisord）
undertow-node --config /etc/undertow/node.toml --profile /etc/undertow/profile.toml --foreground

# 后台守护（自动重连、脱离会话）
undertow-node --daemon --config /etc/undertow/node.toml --profile /etc/undertow/profile.toml
```

### 3.3 过 CDN / Redirector 推荐拓扑

- **Nginx / Caddy 终止 WebPKI TLS**（模板见 `deploy/nginx-redirector.conf`、`deploy/Caddyfile`）：
  - 公网 443 由真实 Nginx/Caddy 处理，TLS 指纹与正常网站一致；
  - 只把 `location = /api/v2/events` 反代到内网源站 `127.0.0.1:18443`（`Host` 透传、Upgrade 头透传），其余路径直接反代到真实业务站；
  - 源站双层认证仍然生效：外层 CDN/源站 TLS + 内层 Ticket v3 + `MutualCert` 双向证书握手 + E2E 端到端密钥协商，**CDN 或 TLS 中间盒不能解密业务载荷，也不能冒充控制端**（节点固定了 `trust_roots` / `--server-pubkey`）。
- **直连 TLS（次优）**：源站 `--tls-enable --tls-cert fullchain.pem --tls-key privkey.pem` 直接终止 TLS；客户端 `--tls-webpki` 严格验证公网证书与域名，或用 `--tls-pin-sha256` 钉住指纹。

---

## 4. 节点后台运行、恢复策略与清理

### 4.1 进程控制命令

| 命令 | 说明 |
| :--- | :--- |
| `undertow-node --daemon --config node.toml` | 重新 exec 自身，`process_group(0)` + `setsid` 完全脱离会话，`flock` 独占 PID 文件，父进程等就绪后退出 |
| `undertow-node --foreground --config node.toml` | 强制前台运行（覆盖 TOML `daemon.enabled=true`；systemd 用） |
| `undertow-node --status --pid-file <path>` | 输出运行状态；运行中退出码 `0`，未运行 `1` |
| `undertow-node --stop --pid-file <path>` | 先校验目标 PID 命令行含 `--daemon-child`（Linux `/proc/<pid>/cmdline`，其他 Unix `/bin/ps`），防 PID 复用误杀；发 `SIGTERM` 等待优雅退出，超时才升级 `SIGKILL` |
| `undertow-node --cleanup --pid-file <path> --log-file <path>` | 先停止运行中的 daemon，再删除 PID、日志（含轮转 `.1`..`.16`）与 `.state` 状态文件；**保留**身份文件 |
| `... --cleanup --cleanup-secrets` | 显式额外删除 `id_file` 和 `node.bundle`（行动收尾卸载时用） |

安全与故障特性：
- 同 PID 文件重复 `--daemon` 会立即失败返回非零，不影响原实例；
- `--daemon` 下命令行携带明文 `-s` 或 `--socks5-proxyp` 会直接拒绝启动；
- PID 锁通过内核 `flock` 持有，即使进程被 `kill -9`，锁也随内核释放，重启不会死锁（PID 文件自动视为陈旧并接管）；
- 子进程启动失败（端口占用、配置非法、bundle 与身份不匹配）会写回错误原因并让**父进程返回非零退出码**，不会谎报启动成功；
- 日志文件 `0600`、大小轮转，父目录自动 `0700`。

### 4.2 SIGHUP、TTL 与重连退避

- `kill -HUP <pid>`：事务式重读 `--config` TOML。仅热更新 `daemon.log_level`；TOML 语法错误或日志级别非法时**保留旧配置并继续运行**（改密钥/证书/上游地址需重启进程）。
- `lifecycle.ttl_secs`（`>0`）：节点进程存活达到指定秒数后自动触发优雅关闭并清理 PID 文件（行动自毁/定时退场）。
- `lifecycle.max_retries`（`>0`）+ `reconnect_max_secs`：连续重连失败达到次数后放弃重连并退出进程（防止长期失陷信标无限回连）；未配 `reconnect_max_secs` 时保持原有固定间隔重连（兼容旧行为），配置了则使用 **50%～150% 抖动指数退避**。
- 不显式给 `--reconnect 0` 时，daemon 模式默认重连间隔为 3 秒；显式传 `--reconnect 0` 尊重用户选择。

### 4.3 监听器重启恢复策略（`[lifecycle].restore_listeners`）

| 模式 | 运行期 `listen` 动态监听 | 进程/主机重启后行为 |
| :--- | :--- | :--- |
| `off`（默认） | 不写入 `.state` 文件 | 不自动重绑 |
| `saved` | 写入 `0600` `.state` JSON 模板 | **不自动重绑**；管理员通过服务端再次 `listen` 一键恢复 |
| `auto` | 写入 `.state` 模板 | 仅对持有**未过期且由服务端根私钥签名**授权的地址自动重绑 |

签发 `auto` 授权文件（服务端 CLI）：
```bash
# 为节点 <uuid> 的已规范化监听地址（注意 .state 里存的是规范化地址如 127.0.0.1:9000 或 0.0.0.0:9000）签发 3600s 授权
undertow-server restore-grant \
  --id-file /etc/undertow/root.id \
  --uuid <10位UUID> \
  --listen <规范化监听地址> \
  --out /path/grants.list \
  --ttl-secs 3600
```
- 同一个 `--out` 文件可对多个不同 `--listen` 地址重复执行以累加（同一 `(uuid, listen)` 自动去重覆盖）；
- 节点 TOML 指定 `restore_grants_file = "/path/grants.list"`、`restore_listeners = "auto"`，以及 `server_pubkey`（或 bundle 自带信任根）用于验签授权；
- 授权过期、签名不符、UUID 不符或监听地址不在授权内 → **拒绝自动绑定**（有测试验证无授权与有授权两种情形）。

---

## 5. 吊销、身份轮换与服务端迁移

### 5.1 单节点吊销（推荐立即响应）
```bash
undertow-server attach --control-socket <sock> -e "revoke <uuid或数字id>"
```
- 立即下发关闭指令、断开根连接、清理子树拓扑与 E2E 会话密钥；
- 持久化到 `revocations.json`：`uuids`、`pubkeys_hex` 以及证书 **`serials`**（均 `0600` 原子写入）；
- 证书握手会同时检查吊销 UUID、公钥和 serial；配置了 `revocation_file` 的节点本地监听也会按 mtime 热加载该文件拒绝已吊销证书；
- 吊销文件损坏或权限非 `0600`/`0400` 时服务端拒绝启动（fail-closed）。

### 5.2 多网关静态容灾（节点主动换网关）
- 节点配置 `network.connect_endpoints = ["gw-a.example.com:443", "gw-b.example.com:443"]` 或 CLI `--connect-endpoints a:443,b:443`：
  - 首个连接地址尝试主网关，失败后按列表轮询切换后续候选地址（重连时同样轮询）；
  - **安全保证**：无论切到哪个网关 IP/域名，逐跳 `MutualCert` 都强制要求对端证书链到节点的 `trust_roots`（且 TLS 校验域名/指纹），E2E 也强制验证根签名——备用网关被劫持成假服务器时，节点握手直接失败并继续轮询，**绝不会把控制权交给假服务器**（已有跳过死服与伪服的集成/真实进程测试）。

### 5.3 场景 A：计划内服务端迁移（旧服务器完全可信、可控）
适用于机房割接、云主机主动搬迁、公网 IP 更换：
1. 备份 `/etc/undertow/root.id`、`revocations.json`、`<stem>.fleet_state.json`（私钥与 bundle 的 `envelope_key` 均属高敏材料，备份离线加密保存）；
2. 新服务器导入同一 `root.id`（若仅需换机器 IP，直接拷同份 `id-file` 到新机器即可让所有未换钥节点无感信任——因为节点锚定的是公钥而非机器 IP）；
3. 如果需要**更换信任根密钥本身**（例如怀疑旧私钥有暴露风险但旧服仍可操作）：
   ```bash
   # 在运行中的旧服务端控制台生成新根密钥、签发双签名轮换记录并进入宽限期：
   rotate-identity /path/new_root.id /path/rotation.rec 86400
   ```
   - 轮换记录同时包含**旧根签名（授权交棒）**和**新根签名（证明持有新私钥）**，两者缺一不可；
   - 节点侧把 `rotation.rec` 作为 `--rotation-file` 传入（或合入 `trust_roots`）后，信任集合变为 `{旧根, 新根}`；
   - 新服务端以 `--id-file /path/new_root.id --rotation-file /path/rotation.rec` 启动（复用原 `fleet_state` 文件），启动时会验证轮换签名链，宽限期内同时信任新旧根；
   - 切换 DNS 回源或 CDN 回源 IP（TTL 建议 60s，节点 `--heartbeat-timeout 15`）→ 节点断链重连自动落到新服，多级内网子树只需第 1 级入口机切换即可级联回线；
   - 宽限期到期后 `trust_roots()` 自动剔除旧根，完成切根。

### 5.4 场景 B：旧服务器已被封禁 / 疑似被取证失陷（不可信）
**铁律：不要拷贝旧 `id-file` 到新服，也不要使用基于旧根签名的 `rotate-identity` 或旧根分发的轮换记录**——攻击者若拿到旧根私钥同样能伪造合法轮换签名！

正确流程：
1. **废弃旧信任根**：在新服务器生成全新 `root.id`（全新 Ed25519 根密钥）；
2. **吊销旧根签发的全部节点身份**：旧根私钥视为泄露；
3. **为每个节点重新生成身份密钥与证书**（或至少用新根重新 `issue-cert` 并对每个节点更换 `id_file` 密钥）；
4. **带外重新分发**：通过可信渠道（不经过失陷旧服）把新 `node.bundle`、新 `id_file`、新配置与**新 `server_pubkey`** 下发到各节点（这也是离线 `issue-cert` 适合批量重新签发的原因）；
5. 新服启用 `--require-cert` 并导入重新签发的状态；切换独立 Redirector / CDN 回源 / 新域名到新 IP（优先复用未被关联的老域名与证书，新域名会立即出现在 CT 证书透明度日志中）；
6. 旧服若还能短暂触达，执行关停；若不能触达，因所有节点已换用新信任根且旧根作废，旧服即使被蓝队控制也无法再指挥已迁移节点。

### 5.5 冷备（Cold Standby）与签名状态快照
- 主服导出快照（含绑定、证书、每节点 `envelope_key`、吊销与已用令牌 serial、信任根、单调 `revision`，根签名，`0600` 落盘）：
  ```bash
  undertow-server attach --control-socket <sock> -e "fleet-snapshot /secure/backup/fleet.snap"
  # 或离线子命令:
  undertow-server fleet-snapshot --id-file /etc/undertow/root.id --out /secure/backup/fleet.snap
  ```
- 备用机导入快照后以**只读冷备模式**启动（拒绝本地 `enroll`/`issue-cert`/吊销写入，防止状态分叉）：
  ```bash
  undertow-server -l 127.0.0.1:9999 --require-cert \
    --id-file /path/root.id \
    --fleet-state /var/lib/undertow/standby_fleet.json \
    --fleet-snapshot /secure/backup/fleet.snap \
    --fleet-read-only
  ```
  （`--fleet-read-only` 阻止的是本机 mint/签发类状态分叉；把主服新快照导入同步由运维脚本/流程控制，导入逻辑做 `revision` 单调检查**拒绝旧版本回滚**，且吊销列表只做**并集合并**——导入旧快照绝不会把已吊销节点洗白。）
- 备用机正式接管流量前，去掉 `--fleet-read-only` 并以主身份启动（单活原则：不要让两个可写实例同时用同一根密钥对外签发，除非接受同根风险并严格单向同步）。
- 导入快照命令：`fleet-import <snapshot_path>`（REPL/attach）或 `undertow-server fleet-import --id-file ... --snapshot ...`。

---

## 6. 操作者管理面与 RBAC

### 6.1 生成 `operators.toml`（只存 SHA-256 哈希，不存明文 token）
```bash
undertow-server operator-token --name alice --role admin --out /secure/alice.token
undertow-server operator-token --name bob --role operator --out /secure/bob.token
undertow-server operator-token --name carol --role viewer --out /secure/carol.token
```
- 每条命令把原始随机 token 写入 `--out`（`0600`），stdout **只输出 `token_sha256` TOML 段**（绝不打印原始 token）；
- 把输出的多段 `[[operators]]` 合并进 `operators.toml` 顶部加 `version = 1`，保存为 `0600`：
  ```toml
  version = 1

  [[operators]]
  name = "alice"
  role = "admin"
  token_sha256 = "<64hex>"

  [[operators]]
  name = "bob"
  role = "operator"
  token_sha256 = "<64hex>"
  ```
- 服务端启动加 `--operators-file /secure/operators.toml`（文件权限非 `0600`/`0400` 或格式错误直接拒绝启动）；运行中修改该文件会在下一次鉴权时按 mtime **热加载**生效。

### 6.2 角色权限矩阵

| 角色 | 允许的操作 |
| :--- | :--- |
| `viewer` | `detail`、`topo`、`tunnels`、`status`、`identity`、`revoked`、`fleet-roots`、`use`、`help`、`back`、`exit`/`detach` |
| `operator` | `viewer` 全部 + `listen`、`connect`、`socks`/`stopsocks`、`forward`/`stopforward`、`backward`/`stopbackward`、`upload`、`download`、`shell`、`ssh`、`sshtunnel`、`addmemo`/`delmemo` |
| `admin` | `operator` 全部 + `revoke`、`enroll-token`、`issue-cert`、`rotate-identity`、`fleet-snapshot`、`fleet-import`、`shutdown`、`shutdown-server` |

- **默认拒绝未知命令（按 `admin` 处理）**：未来新增命令未明确分级前不会意外暴露给低权限角色；
- 交互式 `shell`/`ssh` 会话建立时先校验角色（`operator`），进入会话后的按键不再被误判为控制命令。

### 6.3 使用方式
- **本机 Unix Socket（推荐）**：`undertow-server attach --control-socket <sock>`。Socket 文件为 `0600`、目录 `0700` 由内核 ACL 保护；默认身份 `uds-owner`（`Admin`），所有非交互命令仍写入审计（`actor_id = uds-owner`）。也可以用 `login token=...` 在 UDS 会话中切换为具名操作者以便审计归属。
- **TCP 管理口（跨机/容器共享）**：
  ```bash
  # 服务端: --control-addr 127.0.0.1:9989 --admin-token-file /secure/admin_psk (0600) --operators-file ...
  # 操作者双层凭据连接:
  undertow-server attach --control-addr <ip:port> --admin-token-file /secure/admin_psk \
    --operator-token-file /secure/bob.token -e detail -e "use 0"
  ```
  - 第一层：`--admin-token` 作为预认证 PSK 加密控制传输（`X25519 + ChaCha20-Poly1305`）；
  - 第二层：连接后在加密控制流内自动发送首条 `login token=...` 命令完成操作者身份认证（配置了 `--operators-file` 的 TCP 会话在登录前只允许 `help`/`exit` 等，其他一律拒绝）；
  - 交互式 TTY 中直接输入 `login token=<你的token>` 即可登录。

### 6.4 审计日志（`--audit-log <path>`，0600 JSONL）
- 新增审计动作：`operator_command`、`fleet_cert_issued`、`fleet_token_issued`、`fleet_identity_rotated`、`fleet_snapshot_exported` 以及已有的 `policy_denied` / `control_access_*`；
- 每条命令审计包含 `actor_id`（操作者名）和 `subject_id`（**仅命令动词**，例如 `socks`），**绝不记录原始参数**——因此不会把 `login` 的 token、SSH 密码、密钥口令写进审计文件（已有自动化测试断言审计文件中不包含任何明文 token）。

---

## 7. Web 控制台 V4（RBAC 管理、托管分发与企业级观测）

启动（推荐默认仅绑本机回环 + 经 SSH 隧道访问，或绑定公网时提供 HTTPS 证书）：
```bash
undertow-server ... --web-console --web-manage --web-allow-exec \
  --web-bind 127.0.0.1:7070 --operators-file /etc/undertow/operators.toml \
  --node-bins-dir /etc/undertow/node-bins
```
- **分层权限与防误触**：
  - 默认（不带 `--web-manage`）：严格只读（任何非 `/login` 写请求返回 `405`）。
  - `--web-manage`：仅具名 `operators.toml` 账号（`operator`/`admin`）可写，共享 `web.token` 永久锁定只读；所有变更接口强校验同源 `Origin` / `Sec-Fetch-Site` 与会话级 `X-Undertow-CSRF` 令牌。
  - `--web-allow-exec`：仅具名 `admin` 可开启 WebSocket 交互式终端（原生 PTY + `SHELL_RESIZE` 自适应窗口，输入输出绝不落盘审计日志，且与 CLI REPL 互斥防静默抢占）。
  - 非回环绑定强制要求原生 HTTPS（`--web-tls-cert` + `--web-tls-key`），自动启用 `__Host-ut_session` `Secure; HttpOnly; SameSite=Strict` Cookie 与 HSTS。
- **V4 / P1-P3 核心后台能力**：
  - **节点接入与级联闭环**：服务端配置 `--node-bins-dir` 后，自动在 `ws`/`wss` 端口通过短时效 `_utb` 令牌托管跨平台一键下载安装脚本与双重 SHA-256 校验（非法令牌与普通探测完全不可区分）；支持在拓扑详情/级联引导中查看节点上报的 **OS/Arch 与多网卡内网 IP 一键速选**，并可直接经隧道把托管 `undertow-node` 程序**一键推送至任意在线中继节点**。
  - **代理池、L3 TUN 与多租户治理**：单端口同时兼容 SOCKS5/HTTP CONNECT；支持多节点代理池与域名/CIDR 分流、L3 TUN 虚拟网卡子网路由、多租户独立代理账号（PBKDF2 哈希、并发/限速/流量配额/有效期/节点与 CIDR 白名单）、目标出口 ACL 防 SSRF，以及 OpenResty 兼容的入口动态 IP 敲门加白（`/api/v1/allowlist/knock` 使用与登录令牌严格隔离的 `api_key_sha256`）。
  - **监控、告警、HA 与在线账号管理**：内置 Prometheus `/metrics`（Bearer 鉴权）与 10 分钟吞吐趋势图；支持飞书/钉钉/Telegram/Slack/通用 HTTPS 告警 Webhook（严格防 SSRF 与 DNS 重绑定）；支持 Primary/Standby 热备状态同步与一键升主；管理员可在「安全与集群 → 操作员账号与访问令牌」在线创建操作员、轮换登录令牌/API Key 与删除账号（原子 `0600` 写入 `operators.toml`，立即吊销目标会话，禁止自删或删除最后一名管理员）。
- **严格 CSP 与浏览器安全**：全站零内联脚本与零内联样式（`script-src 'self'; style-src 'self'`），`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、凭据响应头 `Cache-Control: no-store`。

---

## 8. 重启恢复行为汇总（对照运维常见问题）

假设服务端与内网节点都配置了持久化身份（`id_file` + bundle / TOML）和 `--reconnect`：
- **服务端进程重启（内网机器没关机）**：
  - 多级内网节点之间的连接和下级监听**不中断**；第 1 级入口节点触发重连连回服务端后，整棵子树在秒级级联恢复，**节点 UUID 100% 不变**（bundle 绑定 UUID，且服务端 `fleet_state` 持久化了 UUID↔公钥绑定和重连编号 history 之外的稳定身份）；
  - 已吊销节点、已核销的一次性 token 在服务端重启后**仍然有效**（落盘持久化）；
  - 服务端之前人工开启的 SOCKS5 / 正向 / 反向业务隧道按零信任规则**不自动后台自启**，需人工重新开启（避免重启后无人值守暴露内网业务口）；如需保存模板可用 `saved` 状态或运维脚本一键点亮。
- **内网某节点进程/主机重启**：
  - 启动参数或 `node.toml` 里的监听口会恢复；动态运行期开的下级 `listen` 口按 `restore_listeners` 策略（默认 `off` 不恢复，`auto` 需有效签名授权）；
  - 业务隧道按安全归零处理，重连后不会盲目把内网端口暴露出来；节点 UUID 与身份密钥因 `id_file`/bundle 保持不变。

---

## 9. 测试与验证命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=stable CARGO_INCREMENTAL=0

# 1) 全工作区单测 + 集成测试（含架构门禁 DAG/行数/锁封装、线级协议互操作、身份安全等）
cargo test --workspace

# 2) Clippy 全目标零告警
cargo clippy --workspace --all-targets -- -D warnings

# 3) 原有 7 大真实进程全协议全功能矩阵（raw/TLS、ws/WSS、http/HTTPS、quic、代理、端口复用、GBK、5层树、多流反向）
cargo build --release -p undertow-server -p undertow-node
python3 scripts/e2e_full_matrix.py --skip-build

# 4) V3 新增真实进程矩阵（证书在线/离线签发、WS 注册与吊销、隐蔽诱饵对比、daemon 全流程、多网关抗伪服容灾）
python3 scripts/e2e_v3_matrix.py --skip-build
```

---

## 10. 已知残余风险与边界（如实记录）

1. **TLS 指纹**：若源站直接由 Rust `rustls` 终止 TLS，其 ClientHello（JA3/JA4、扩展顺序、ALPN）与浏览器/Nginx 仍有差异；高对抗网络优先用 `deploy/` 下的 Nginx/Caddy redirector 或 CDN 终止 TLS。`--tls-webpki` 解决证书链与域名校验（信任问题），不改变 ClientHello 指纹。
2. **重连与流量统计特征**：Padding buckets 与抖动指数退避只能弱化固定包长和固定重连节拍，不能消除长连接流量模型本身；应避免把相同 SNI、相同首包时长、固定字节速率的多节点同时汇聚在单一入口。
3. **基础设施信誉与 CT 日志**：新申请证书的域名会立刻进入 CT 公开日志；新域名注册信息、DNS 解析历史、IP 归属都在代码可控范围之外。
4. **节点本地取证**：本工具降低磁盘痕迹（日志脱敏与精简、最小化默认日志级别、`0600`、`.state` 可配置路径、可自定义 `.part` 后缀与 `--cleanup` 清理），但不承诺抵御专业主机取证（内存镜像、文件系统日志残留、swap 等）。行动结束务必执行 `--cleanup`（需要彻底卸载身份时加 `--cleanup-secrets`）。
5. **Legacy 迁移模式**：`--allow-legacy-psk` 只应在明确的迁移窗口临时开启；长期运行的渗透基础设施应统一使用 `--require-cert`（或节点侧 bundle + 默认禁 PSK）。混合 PSK 父节点下挂证书深层子节点的极端混插拓扑中，非证书链路的 `0x01` 引导信封仍按 legacy 规则处理；纯证书部署无此限制。
6. **多操作者 TCP 管理口**：外层仍共用同一份 `--admin-token` 传输 PSK（防外部端口扫描与握手洪泛），内层才用个人 token 区分身份与 RBAC。因此持有外层 `admin-token` 的人能完成加密通道握手但仍无法执行命令（过不了 `login` 与 RBAC）；管理口令文件也应与操作者个人 token 分开保管。
