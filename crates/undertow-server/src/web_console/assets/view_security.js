'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.security = function (st, h) {
  const esc = h.esc;
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const ha = snap.ha_status || {
    role: 'standalone',
    configured: false,
    sync_interval_secs: 10,
    auto_promote_after_failures: 0,
    applied_revision: 0,
    exported_revision: 0,
    consecutive_failures: 0,
    fleet_read_only: !!fleet.read_only
  };
  const tel = st.telemetry || { interval_secs: 5, summary: {}, points: [] };
  const tSum = tel.summary || {};
  const tPts = tel.points || [];
  const wh = st.webhooks || { scope: 'summary_only', count: snap.webhooks_count || 0, enabled_count: 0, load_error: null, items: [] };
  const audit = st.audit || { scope: 'summary_only', health: snap.audit_health || {}, items: [] };
  const health = audit.health || {};
  const canFleet = h.hasCap('fleet_admin');
  const canGrant = h.hasCap('listeners_admin');
  const canAuditDetail = h.hasCap('audit_detail');
  const byId = Object.fromEntries((st.nodes || []).map((n) => [n.id, n]));
  const originUrl = window.location.origin;
  const metricsCmd = `curl -fsS -H "Authorization: Bearer $(cat <操作员令牌文件>)" ${originUrl}/metrics`;

  const chanLabel = (c) => ({
    feishu: '飞书',
    dingtalk: '钉钉',
    telegram: 'Telegram',
    slack: 'Slack',
    generic: '通用 JSON'
  }[c] || c);

  const whEventLabel = (ev) => ({
    node_offline: '节点离线',
    node_reonline: '节点重连',
    security_alert: '安全拦截',
    pool_failover: '代理池切换',
    quota_exceeded: '配额耗尽',
    ha_alert: '主备告警',
    test: '测试'
  }[ev] || ev);

  const haRoleMeta = (role) => role === 'primary'
    ? { cls: 'ok', text: '主控 (Primary)' }
    : role === 'standby'
      ? { cls: 'warn', text: '热备 (Standby)' }
      : { cls: '', text: '单机模式 (Standalone)' };

  const renderThroughputChart = () => {
    if (tPts.length < 2) {
      return `<div class="chart-wrap"><p class="xs">实时采集器每 ${esc(tel.interval_secs || 5)} 秒记录一次全网吞吐与延迟（当前已采集 ${esc(tPts.length)} 个样本，稍候自动绘制近 10 分钟趋势曲线）。</p></div>`;
    }
    const W = 640, H = 128, padT = 10, padB = 10;
    const maxBps = Math.max(1024, ...tPts.map((p) => Math.max(Number(p.tx_bps || 0), Number(p.rx_bps || 0))));
    const n = tPts.length;
    const xAt = (i) => ((i / (n - 1)) * W).toFixed(1);
    const yAt = (v) => (H - padB - (Math.min(maxBps, Number(v || 0)) / maxBps) * (H - padT - padB)).toFixed(1);
    const txLine = tPts.map((p, i) => `${xAt(i)},${yAt(p.tx_bps)}`).join(' ');
    const rxLine = tPts.map((p, i) => `${xAt(i)},${yAt(p.rx_bps)}`).join(' ');
    const baseY = (H - padB).toFixed(1);
    const txArea = `0,${baseY} ${txLine} ${W},${baseY}`;
    const rxArea = `0,${baseY} ${rxLine} ${W},${baseY}`;
    const firstTs = h.fmtTime(tPts[0].ts_ms);
    const lastTs = h.fmtTime(tPts[n - 1].ts_ms);
    return `<div class="chart-wrap">
      <div class="chart-head">
        <div class="chart-legend">
          <span class="chart-leg-item"><span class="swatch-tx"></span>上行速率 ${esc(h.fmtBytes(tSum.tx_bps || 0))}/s</span>
          <span class="chart-leg-item"><span class="swatch-rx"></span>下行速率 ${esc(h.fmtBytes(tSum.rx_bps || 0))}/s</span>
        </div>
        <span class="xs mono">峰值刻度 ${esc(h.fmtBytes(maxBps))}/s · ${esc(firstTs)} → ${esc(lastTs)}（${esc(n)} 点）</span>
      </div>
      <svg class="chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="近 10 分钟代理吞吐速率趋势图">
        <line class="chart-grid" x1="0" y1="${padT}" x2="${W}" y2="${padT}"/>
        <line class="chart-grid" x1="0" y1="${Math.round(H / 2)}" x2="${W}" y2="${Math.round(H / 2)}"/>
        <line class="chart-grid" x1="0" y1="${baseY}" x2="${W}" y2="${baseY}"/>
        <polygon class="chart-area-tx" points="${txArea}"/>
        <polygon class="chart-area-rx" points="${rxArea}"/>
        <polyline class="chart-line-tx" points="${txLine}"/>
        <polyline class="chart-line-rx" points="${rxLine}"/>
      </svg>
    </div>`;
  };

  const actionLabel = (a) => ({
    control_access_accepted: '控制台登录',
    control_access_rejected: '鉴权/登录被拒',
    tunnel_opened: '开启代理或映射',
    tunnel_closed: '停止代理或映射',
    node_online: '节点首次上线',
    node_reonline: '节点断线重连',
    node_offline: '节点离线',
    operator_command: '管理配置变更',
    policy_denied: '安全策略拦截',
    node_revoked: '吊销节点身份',
    fleet_token_issued: '签发接入令牌',
    fleet_cert_issued: '签发节点证书',
    fleet_snapshot_exported: '冷备快照操作',
    session_opened: '开启交互终端',
    session_closed: '关闭交互终端'
  }[a] || a);

  const detailLabel = (d) => {
    if (!d) return '';
    const map = {
      admin: '管理员身份',
      operator: '操作员身份',
      viewer: '只读身份',
      invalid_token: '令牌无效',
      rate_limited: '触发登录限流',
      web_socks_started: '开启 SOCKS5 / HTTP 代理',
      web_socks_stopped: '停止 SOCKS5 / HTTP 代理',
      web_forward_started: '新建正向端口映射',
      web_forward_stopped: '停止正向端口映射',
      web_backward_started: '新建反向端口映射',
      web_backward_stopped: '停止反向端口映射',
      tunnel_auto_restore_on: '设为重启自动恢复',
      tunnel_auto_restore_off: '取消重启自动恢复',
      web_shell_session_opened: '打开 Web Shell 终端',
      web_ssh_session_opened: '打开 Web SSH 终端',
      web_terminal_session_closed: '关闭 Web 交互终端',
      web_file_upload_started: '发起文件上传',
      web_file_download_started: '发起文件拉取',
      web_file_job_cancelled: '取消文件任务',
      allowlist_enforced_on: '开启入口动态加白',
      allowlist_enforced_off: '关闭入口动态加白',
      allowlist_knock_granted: 'API Key 敲门加白',
      allowlist_ip_revoked: '撤销白名单 IP',
      proxy_acl_updated_enabled: '启用目标出口 ACL',
      proxy_acl_updated_disabled: '关闭目标出口 ACL',
      memo_updated: '修改节点备注',
      web_listener_removed: '停止动态监听',
      web_active_dial_removed: '断开主动外连',
      server_listener_stopped: '控制端监听已停止',
      server_active_dial_stopped: '主动外连已断开',
      web_enroll_token_issued: '签发一次性接入令牌',
      restore_grant_issued: '签发监听恢复授权',
      web_snapshot_exported: '导出机密冷备快照',
      snapshot_imported: '导入冷备快照',
      ttl_expired_stopped: '限时隧道到期自动关闭',
      proxy_accounts_require_auth_on: '开启代理全局强制租户认证',
      proxy_accounts_require_auth_off: '取消代理全局强制租户认证',
      proxy_account_deleted: '删除代理租户账号',
      webhook_updated: '更新告警 Webhook',
      webhook_deleted: '删除告警 Webhook',
      webhook_tested: '测试发送告警 Webhook'
    };
    if (map[d]) return map[d];
    if (d.startsWith('proxy_account_created:')) return '新建代理租户账号';
    if (d.startsWith('proxy_account_updated:')) return '更新代理租户账号';
    if (d.startsWith('proxy_account_usage_reset:')) return '清零代理租户流量';
    if (d.startsWith('proxy_account_quota_exceeded:')) return '代理租户流量配额耗尽';
    if (d.startsWith('webhook_created:')) return '添加告警 Webhook';
    if (d.startsWith('ha_promoted_to_primary:')) return '热备提升为主控 (' + d.slice(23) + ')';
    if (d.startsWith('ha_manual_sync_ok:')) return 'HA 手动同步完成 (' + d.slice(18) + ')';
    if (d.startsWith('ha_bundle_applied:')) return '应用 HA 同步状态包 (' + d.slice(18) + ')';
    if (d.startsWith('ha_sync_failed:')) return 'HA 同步失败';
    if (d.startsWith('pool_failover')) return '代理池成员故障转移';
    if (d.startsWith('web_listener_added:')) return '新增动态监听 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('server_listener_started:')) return '启动监听 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('web_active_dial_added:')) return '新增主动连入 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('server_active_dial_started:')) return '启动主动连入 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('serial=')) return '证书序号 #' + d.slice(7);
    return d;
  };

  const subjectLabel = (s) => {
    if (!s) return '—';
    const cleanId = s.replace(/^(?:socks|forward|backward):/, '');
    if (byId[cleanId]) {
      const nd = byId[cleanId];
      return `#${nd.numeric_id} ${nd.hostname || cleanId} (${cleanId})`;
    }
    const map = {
      web_login: '控制台登录',
      proxy_allowlist: '入口动态白名单',
      proxy_acl: '目标出口 ACL',
      proxy_accounts: '多租户代理账号',
      ha_controller: 'HA 控制端集群'
    };
    return map[s] || s;
  };

  const outcomeLabel = (o) => ({
    success: '成功',
    denied: '已拦截',
    error: '失败'
  }[o] || o);

  return `<div class="bar">
    <div>
      <h1>安全与集群中心</h1>
      <p class="sub mt-xs">管理控制端根身份、离线证书签发、节点吊销记录、机密冷备与脱敏审计流。</p>
    </div>
    ${(canFleet || canGrant) ? `<div class="row wrap">
      ${canFleet ? `<button class="btn" data-act="open-issue-cert">离线签发证书</button>` : ''}
      ${canGrant ? `<button class="btn" data-act="open-restore-grant">签发恢复授权</button>` : ''}
      ${canFleet ? `<button class="btn" data-act="open-snapshot-modal">导入冷备快照</button>` : ''}
      ${canFleet ? `<button class="btn primary" data-act="export-snapshot">导出冷备快照</button>` : ''}
    </div>` : ''}
  </div>

  <div class="two-eq">
    <section class="card">
      <div class="card-head"><h2>身份与信任策略</h2><span class="tag ${fleet.read_only ? 'warn' : 'ok'}">${fleet.read_only ? '冷备只读副本' : '主节点 · 可写'}</span></div>
      <div class="card-body">
        <dl class="kv">
          <dt>控制端根指纹</dt><dd class="mono">${esc(h.shortFp(fleet.server_pubkey || ''))} <button class="inline-copy" data-copy="${esc(fleet.server_pubkey || '')}">复制</button></dd>
          <dt>信任根数量</dt><dd>${esc((fleet.trust_roots || []).length)} 个</dd>
          <dt>认证策略</dt><dd>${fleet.require_cert ? '<span class="tag ok">强制 V3 证书</span>' : '<span class="tag warn">兼容 PSK + 证书</span>'}</dd>
          <dt>在线一次性登记</dt><dd>${fleet.enroll_enabled ? '已启用' : '已禁用'}</dd>
          <dt>集群修订号</dt><dd class="mono">#${esc(fleet.revision || '0')}</dd>
          <dt>已登记节点证书</dt><dd>${esc(fleet.known_nodes || 0)} 台</dd>
          <dt>操作员账号源</dt><dd>${snap.operators_configured ? (snap.operators_healthy ? '<span class="tag ok">operators.toml 正常</span>' : '<span class="tag red">异常（已暂停写权限）</span>') : '<span class="tag">共享令牌（仅只读）</span>'}</dd>
        </dl>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><h2>吊销统计与机密冷备</h2><span class="tag">三维度独立记录</span></div>
      <div class="card-body stack">
        <div class="row wrap gap-sm">
          <span class="tag ${Number(fleet.revoked_uuids || 0) > 0 ? 'red' : ''}">吊销 UUID：${esc(fleet.revoked_uuids || 0)}</span>
          <span class="tag ${Number(fleet.revoked_pubkeys || 0) > 0 ? 'red' : ''}">吊销公钥：${esc(fleet.revoked_pubkeys || 0)}</span>
          <span class="tag ${Number(fleet.revoked_serials || 0) > 0 ? 'red' : ''}">吊销证书序号：${esc(fleet.revoked_serials || 0)}</span>
        </div>
        <p class="xs">同一台设备被吊销时，系统会同时封禁其 UUID、公钥和证书序号，三项独立统计不重复相加。</p>
        <div class="notice warn"><b>机密冷备提醒</b>：冷备快照包含节点通信密钥，仅用于主备迁移恢复，请以 0600 权限离线保管，切勿通过聊天工具发送。</div>
      </div>
    </section>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>实时监控指标与趋势（Prometheus <code>/metrics</code>）</h2>
        <span class="tag blue">每 ${esc(tel.interval_secs || 5)}s 采样</span>
      </div>
      <button class="btn ghost sm" data-act="toggle-metrics-cmd">${st.showMetricsCmd ? '收起抓取命令' : 'Prometheus 抓取命令'}</button>
    </div>
    <div class="card-body stack">
      <div class="kpi-grid">
        <div class="kpi-box">
          <span class="kpi-lbl">在线节点 / 活跃连接</span>
          <span class="kpi-val">${esc(tSum.nodes_online ?? (st.nodes || []).length)} 台 / ${esc(tSum.active_conns || 0)} 条</span>
          <span class="xs">累计重连 ${esc(tSum.total_reconnects || 0)} 次</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">实时吞吐（TX / RX）</span>
          <span class="kpi-val">${esc(h.fmtBytes(tSum.tx_bps || 0))}/s · ${esc(h.fmtBytes(tSum.rx_bps || 0))}/s</span>
          <span class="xs">累计 ${esc(h.fmtBytes(tSum.total_tx_bytes || 0))} / ${esc(h.fmtBytes(tSum.total_rx_bytes || 0))}</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">节点心跳延迟 (p50 / p95)</span>
          <span class="kpi-val">${tSum.rtt_p50_ms !== null && tSum.rtt_p50_ms !== undefined ? `${esc(tSum.rtt_p50_ms)} / ${esc(tSum.rtt_p95_ms ?? tSum.rtt_p50_ms)} ms` : '—'}</span>
          <span class="xs">${tSum.rtt_p99_ms !== null && tSum.rtt_p99_ms !== undefined ? `p99 ${esc(tSum.rtt_p99_ms)} ms` : '等待心跳采样'}</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">安全拦截 / 告警投递</span>
          <span class="kpi-val">${esc(tSum.security_denials_total || 0)} 次拦截</span>
          <span class="xs">告警成功 ${esc(tSum.webhook_success_total || 0)} · 失败 ${esc(tSum.webhook_error_total || 0)}${tSum.webhook_ssrf_blocked_total ? ` · SSRF 拦截 ${esc(tSum.webhook_ssrf_blocked_total)}` : ''}</span>
        </div>
      </div>
      ${renderThroughputChart()}
      ${st.showMetricsCmd ? `<div class="stack gap-xs">
        <p class="xs">受鉴权保护的 Prometheus 0.0.4 指标端点（可直接在 Prometheus <code>scrape_configs</code> 中配置 <code>authorization.credentials_file</code>）：</p>
        <div class="code-wrap"><div class="pre">${esc(metricsCmd)}</div><button class="copy-btn" data-copy="${esc(metricsCmd)}">复制</button></div>
      </div>` : ''}
    </div>
  </section>

  <div class="two-eq">
    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>控制端高可用与主备同步 (HA)</h2>
          <span class="tag ${haRoleMeta(ha.role).cls}">${esc(haRoleMeta(ha.role).text)}</span>
        </div>
        ${canGrant && ha.role === 'standby' ? `<div class="row wrap">
          <button class="btn sm" data-act="ha-sync-now">立即同步</button>
          <button class="btn danger-outline sm ${st.armedAct === 'ha-promote' ? 'armed' : ''}" data-act="ha-promote" data-label="提升为主控" data-armed-label="再按确认升主">${st.armedAct === 'ha-promote' ? '再按确认升主' : '提升为主控'}</button>
        </div>` : ''}
      </div>
      <div class="card-body stack">
        ${ha.last_error ? `<div class="notice red">最近同步异常：${esc(ha.last_error)}</div>` : ''}
        <dl class="kv">
          <dt>集群写入状态</dt><dd>${ha.fleet_read_only ? '<span class="tag warn">只读待命（不抢占端口）</span>' : '<span class="tag ok">活跃可写</span>'}</dd>
          ${ha.primary_url_redacted ? `<dt>主控同步源</dt><dd class="mono">${esc(ha.primary_url_redacted)}</dd>` : ''}
          <dt>同步修订号</dt><dd class="mono">${ha.role === 'standby' ? `已同步 #${esc(ha.applied_revision || 0)}` : `已导出 #${esc(ha.exported_revision || 0)}`}</dd>
          <dt>同步周期 / 自动升主</dt><dd>每 ${esc(ha.sync_interval_secs || 10)}s · ${ha.auto_promote_after_failures ? `连续失败 ${esc(ha.auto_promote_after_failures)} 次自动升主` : '手动升主（防脑裂）'}</dd>
          ${ha.last_sync_ok_ms ? `<dt>最近同步成功</dt><dd class="mono">${esc(h.fmtTime(ha.last_sync_ok_ms))}${ha.consecutive_failures ? ` · 连续失败 ${esc(ha.consecutive_failures)} 次` : ''}</dd>` : ''}
          ${ha.promoted_at_ms ? `<dt>升主时间</dt><dd class="mono">${esc(h.fmtTime(ha.promoted_at_ms))}</dd>` : ''}
        </dl>
        <p class="xs">使用相同根密钥 (<code>server.id</code>) 启动热备节点（<code>--ha-role standby --ha-primary-url ...</code>），状态包经 Ed25519 签名与 AEAD 加密同步；节点配置多入口 <code>--connect-endpoints</code> 可在升主后自动无感切流。</p>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>多通道实时告警 Webhook</h2>
          <span class="tag ${wh.count ? 'blue' : ''}">${esc(wh.enabled_count || 0)} / ${esc(wh.count || 0)} 启用</span>
        </div>
        ${canGrant ? `<button class="btn sm primary" data-act="open-webhook-modal">+ 添加告警通道</button>` : ''}
      </div>
      ${wh.load_error ? `<div class="card-body"><div class="notice red">${esc(wh.load_error)}</div></div>` : ''}
      ${wh.scope === 'full' && (wh.items || []).length ? `<div class="table-wrap">
        <table class="table">
          <thead><tr><th>通道 / 名称</th><th>脱敏地址</th><th>订阅事件 / 冷却</th><th>投递状态</th>${canGrant ? '<th>操作</th>' : ''}</tr></thead>
          <tbody>
            ${wh.items.map((w) => {
              const delAct = 'wh-del:' + w.id;
              const delArmed = st.armedAct === delAct;
              return `<tr>
                <td><b>${esc(w.name)}</b><div class="row gap-xs mt-xs"><span class="tag blue">${esc(chanLabel(w.channel))}</span><span class="tag ${w.enabled ? 'ok' : ''}">${w.enabled ? '启用' : '停用'}</span></div></td>
                <td class="mono xs">${esc(w.url_redacted)}${w.has_secret ? '<div class="xs">已配置签名密钥</div>' : ''}</td>
                <td><div class="row wrap gap-xs">${(w.events || []).map((ev) => `<span class="tag">${esc(whEventLabel(ev))}</span>`).join('')}</div><div class="xs mt-xs">冷却 ${esc(w.cooldown_secs)}s</div></td>
                <td><div class="mono xs">成功 ${esc(w.sent_ok)} · 失败 ${esc(w.sent_err)}</div>${w.last_error ? `<div class="xs">${esc(w.last_error)}</div>` : w.last_status ? `<div class="xs">HTTP ${esc(w.last_status)}</div>` : ''}</td>
                ${canGrant ? `<td><div class="row gap-sm">
                  <button class="btn link sm" data-act="wh-test:${esc(w.id)}">测试</button>
                  <button class="btn sm" data-act="wh-toggle:${esc(w.id)}:${w.enabled ? '0' : '1'}">${w.enabled ? '停用' : '启用'}</button>
                  <button class="btn danger-outline sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="再按确认删除">${delArmed ? '再按确认删除' : '删除'}</button>
                </div></td>` : ''}
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>` : `<div class="card-body"><p class="xs">${wh.scope === 'summary_only' && wh.count ? `当前已配置 ${esc(wh.count)} 条告警通道（启用 ${esc(wh.enabled_count || 0)} 条）；配置详情仅对具名管理员可见。` : '支持飞书、钉钉、Telegram、Slack 与通用 JSON Webhook。内置强制 HTTPS、私网/回环/云元数据 IP 阻断及直连防 DNS 重绑定保护，密钥与 URL 凭据加密落盘且永不回显。'}</p></div>`}
    </section>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>审计记录（已自动脱敏）</h2>
        <span class="tag ${health.file_configured ? (health.writable ? 'ok' : 'red') : 'warn'}">${health.file_configured ? (health.writable ? '日志落盘正常' : '日志写入异常') : '仅内存留存（未配日志文件）'}</span>
        ${audit.scope === 'self' ? '<span class="tag blue">仅展示本人操作</span>' : ''}
      </div>
      ${canAuditDetail ? `<div class="row wrap">
        <button class="btn sm" data-act="audit-pause">${st.auditPaused ? '恢复自动刷新' : '暂停自动刷新'}</button>
        <div class="seg" data-seg="audit-view">
          <button data-act="audit-view:summary" aria-pressed="${st.auditView === 'summary'}">摘要</button>
          <button data-act="audit-view:json" aria-pressed="${st.auditView === 'json'}">JSONL</button>
        </div>
      </div>` : ''}
    </div>
    ${!canAuditDetail ? `<div class="card-body">
      <dl class="kv">
        <dt>持久化日志</dt><dd>${health.file_configured ? '已开启' : '未开启'}</dd>
        <dt>已记录总条数</dt><dd>${esc(health.total_recorded || 0)} 条</dd>
      </dl>
    </div>` : st.auditView === 'json' ? `<div class="jlog">
      ${(audit.items || []).map((a) => `<div>${esc(JSON.stringify(a))}</div>`).join('') || '<div>暂无审计事件</div>'}
    </div>` : `<div>
      ${(audit.items || []).map((a) => {
        const dText = detailLabel(a.detail);
        return `<div class="audit-row">
        <span class="mono xs">${esc(h.fmtTime(a.timestamp_unix_ms))}</span>
        <b>${esc(actionLabel(a.action))}</b>
        <span class="sub mono">${esc(subjectLabel(a.subject_id))}</span>
        <span class="xs">操作者：${esc(a.actor_id || '系统')}${dText ? ' · ' + esc(dText) : ''}</span>
        <span class="dot ${a.outcome === 'success' ? 'on' : a.outcome === 'denied' ? 'warn' : 'red'}">${esc(outcomeLabel(a.outcome))}</span>
      </div>`;
      }).join('') || '<div class="center-cell sub">暂无审计事件。</div>'}
    </div>`}
  </section>`;
};
