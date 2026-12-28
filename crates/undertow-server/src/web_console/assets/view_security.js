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
  const ops = st.operators || { configured: !!snap.operators_configured, file_backed: false, scope: 'summary_only', count: 0, items: [] };
  const audit = st.audit || { scope: 'summary_only', health: snap.audit_health || {}, items: [] };
  const health = audit.health || {};
  const canFleet = h.hasCap('fleet_admin');
  const canGrant = h.hasCap('listeners_admin');
  const canOpsEdit = canGrant && ops.scope === 'full' && ops.file_backed && snap.operators_healthy !== false && ha.role !== 'standby';
  const adminOpsCount = (ops.items || []).filter((o) => o.role === 'admin').length;
  const canAuditDetail = h.hasCap('audit_detail');
  const byId = Object.fromEntries((st.nodes || []).map((n) => [n.id, n]));
  const originUrl = window.location.origin;
  const metricsCmd = `curl -fsS -H "Authorization: Bearer $(cat <操作员令牌文件>)" ${originUrl}/metrics`;

  const opRoleBadge = (r) => r === 'admin'
    ? '<span class="tag blue">管理员 (admin)</span>'
    : r === 'operator'
      ? '<span class="tag ok">操作员 (operator)</span>'
      : '<span class="tag">只读 (viewer)</span>';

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
      : { cls: '', text: '单机模式' };

  const renderThroughputChart = () => {
    if (tPts.length < 2) {
      return `<div class="chart-wrap"><p class="xs">每 ${esc(tel.interval_secs || 5)} 秒采集一次吞吐与延迟（已采集 ${esc(tPts.length)} 点，稍候自动绘制趋势）。</p></div>`;
    }
    const W = 640, H = 136, padT = 10, padB = 10;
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
          <span class="chart-leg-item"><span class="swatch-tx"></span>上行 ${esc(h.fmtBytes(tSum.tx_bps || 0))}/s</span>
          <span class="chart-leg-item"><span class="swatch-rx"></span>下行 ${esc(h.fmtBytes(tSum.rx_bps || 0))}/s</span>
        </div>
        <span class="xs mono">峰值 ${esc(h.fmtBytes(maxBps))}/s · ${esc(firstTs)} → ${esc(lastTs)}</span>
      </div>
      <svg class="chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="近 10 分钟吞吐趋势图">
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
    control_access_rejected: '鉴权被拒',
    tunnel_opened: '开启代理/映射',
    tunnel_closed: '停止代理/映射',
    node_online: '节点上线',
    node_reonline: '节点重连',
    node_offline: '节点离线',
    operator_command: '配置变更',
    policy_denied: '策略拦截',
    node_revoked: '吊销身份',
    fleet_token_issued: '签发令牌',
    fleet_cert_issued: '签发证书',
    fleet_snapshot_exported: '冷备快照',
    session_opened: '开启终端',
    session_closed: '关闭终端'
  }[a] || a);

  const detailLabel = (d) => {
    if (!d) return '';
    const map = {
      admin: '管理员',
      operator: '操作员',
      viewer: '只读',
      invalid_token: '令牌无效',
      rate_limited: '触发限流',
      web_socks_started: '开启 SOCKS5 / HTTP 代理',
      web_socks_stopped: '停止 SOCKS5 / HTTP 代理',
      web_forward_started: '新建正向映射',
      web_forward_stopped: '停止正向映射',
      web_backward_started: '新建反向映射',
      web_backward_stopped: '停止反向映射',
      tunnel_auto_restore_on: '开启重启恢复',
      tunnel_auto_restore_off: '关闭重启恢复',
      web_shell_session_opened: '打开 Shell 终端',
      web_ssh_session_opened: '打开 SSH 终端',
      web_terminal_session_closed: '关闭交互终端',
      web_file_upload_started: '发起文件上传',
      web_file_download_started: '发起文件拉取',
      web_file_job_cancelled: '取消文件任务',
      allowlist_enforced_on: '开启入口加白',
      allowlist_enforced_off: '关闭入口加白',
      allowlist_knock_granted: 'API Key 敲门加白',
      allowlist_ip_revoked: '撤销白名单 IP',
      proxy_acl_updated_enabled: '启用目标出口 ACL',
      proxy_acl_updated_disabled: '关闭目标出口 ACL',
      memo_updated: '修改备注',
      web_listener_removed: '停止动态监听',
      web_active_dial_removed: '断开主动外连',
      server_listener_stopped: '监听已停止',
      server_active_dial_stopped: '主动外连已断开',
      web_enroll_token_issued: '签发接入令牌',
      restore_grant_issued: '签发恢复授权',
      web_snapshot_exported: '导出冷备快照',
      snapshot_imported: '导入冷备快照',
      ttl_expired_stopped: '限时隧道到期关闭',
      proxy_accounts_require_auth_on: '开启代理强制认证',
      proxy_accounts_require_auth_off: '取消代理强制认证',
      proxy_account_deleted: '删除租户账号',
      webhook_updated: '更新告警 Webhook',
      webhook_deleted: '删除告警 Webhook',
      webhook_tested: '测试发送告警',
      web_proxy_pool_stopped: '停止代理池',
      proxy_pool_stopped: '代理池已停止'
    };
    if (map[d]) return map[d];
    if (d.startsWith('proxy_account_created:')) return '新建租户账号';
    if (d.startsWith('proxy_account_updated:')) return '更新租户账号';
    if (d.startsWith('proxy_account_usage_reset:')) return '清零租户流量';
    if (d.startsWith('proxy_account_quota_exceeded:')) return '租户流量配额耗尽';
    if (d.startsWith('webhook_created:')) return '添加告警 Webhook';
    if (d.startsWith('ha_promoted_to_primary:')) return '热备升主 (' + d.slice(23) + ')';
    if (d.startsWith('ha_manual_sync_ok:')) return 'HA 手动同步 (' + d.slice(18) + ')';
    if (d.startsWith('ha_bundle_applied:')) return '应用 HA 状态包 (' + d.slice(18) + ')';
    if (d.startsWith('ha_sync_failed:')) return 'HA 同步失败';
    if (d.startsWith('pool_failover')) return '代理池故障转移';
    if (d.startsWith('web_proxy_pool_created')) return '新建代理池';
    if (d.startsWith('proxy_pool ')) return '代理池已启动';
    if (d.startsWith('web_node_bin_push_started:')) return '直推节点程序 (' + d.slice(26) + ')';
    if (d.startsWith('operator_created:')) return '添加操作员 (' + d.slice(17) + ')';
    if (d.startsWith('operator_rotated:')) return '轮换操作员令牌 (' + d.slice(17) + ')';
    if (d.startsWith('operator_deleted:')) return '删除操作员 (' + d.slice(17) + ')';
    if (d.startsWith('web_listener_added:')) return '新增监听 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('server_listener_started:')) return '启动监听 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('web_active_dial_added:')) return '新增主动连入 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('server_active_dial_started:')) return '启动主动连入 (' + d.split(':')[1].toUpperCase() + ')';
    if (d.startsWith('serial=')) return '证书 #' + d.slice(7);
    return d;
  };

  const subjectLabel = (s) => {
    if (!s) return '—';
    const cleanId = s.replace(/^(?:socks|forward|backward):/, '');
    if (byId[cleanId]) {
      const nd = byId[cleanId];
      return `#${nd.numeric_id} ${nd.hostname || cleanId}`;
    }
    const map = {
      web_login: '控制台登录',
      proxy_allowlist: '入口白名单',
      proxy_acl: '出口 ACL',
      proxy_accounts: '多租户代理账号',
      ha_controller: 'HA 集群'
    };
    return map[s] || s;
  };

  const outcomeLabel = (o) => ({
    success: '成功',
    denied: '已拦截',
    error: '失败'
  }[o] || o);

  const totalRevoked = Number(fleet.revoked_uuids || 0) + Number(fleet.revoked_pubkeys || 0) + Number(fleet.revoked_serials || 0);

  return `<div class="page-head">
    <div>
      <h1>安全与集群</h1>
      <p class="sub mt-xs">实时监控指标、主备同步、多通道告警与脱敏审计。</p>
    </div>
    ${(canFleet || canGrant) ? `<div class="row wrap">
      ${canFleet ? `<button class="btn sm" data-act="open-issue-cert">签发证书</button>` : ''}
      ${canGrant ? `<button class="btn sm" data-act="open-restore-grant">恢复授权</button>` : ''}
      ${canFleet ? `<button class="btn sm" data-act="open-snapshot-modal">导入冷备</button>` : ''}
      ${canFleet ? `<button class="btn sm" data-act="export-snapshot">导出冷备</button>` : ''}
    </div>` : ''}
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>运行指标与吞吐趋势</h2>
        <span class="xs">Prometheus <code>/metrics</code> · 每 ${esc(tel.interval_secs || 5)}s 采样</span>
      </div>
      <button class="btn ghost sm" data-act="toggle-metrics-cmd">${st.showMetricsCmd ? '收起抓取命令' : '抓取命令'}</button>
    </div>
    <div class="card-body stack">
      <div class="kpi-grid">
        <div class="kpi-box">
          <span class="kpi-lbl">在线节点 / 活跃连接</span>
          <span class="kpi-val">${esc(tSum.nodes_online ?? (st.nodes || []).length)} / ${esc(tSum.active_conns || 0)}</span>
          <span class="xs">重连 ${esc(tSum.total_reconnects || 0)} 次</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">实时吞吐 (TX / RX)</span>
          <span class="kpi-val">${esc(h.fmtBytes(tSum.tx_bps || 0))}/s</span>
          <span class="xs">下行 ${esc(h.fmtBytes(tSum.rx_bps || 0))}/s · 累计 ${esc(h.fmtBytes(tSum.total_tx_bytes || 0))} / ${esc(h.fmtBytes(tSum.total_rx_bytes || 0))}</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">心跳延迟 (p50 / p95)</span>
          <span class="kpi-val">${tSum.rtt_p50_ms !== null && tSum.rtt_p50_ms !== undefined ? `${esc(tSum.rtt_p50_ms)} / ${esc(tSum.rtt_p95_ms ?? tSum.rtt_p50_ms)} ms` : '—'}</span>
          <span class="xs">${tSum.rtt_p99_ms !== null && tSum.rtt_p99_ms !== undefined ? `p99 ${esc(tSum.rtt_p99_ms)} ms` : '等待采样'}</span>
        </div>
        <div class="kpi-box">
          <span class="kpi-lbl">安全拦截</span>
          <span class="kpi-val">${esc(tSum.security_denials_total || 0)}</span>
          <span class="xs">告警成功 ${esc(tSum.webhook_success_total || 0)} · 失败 ${esc(tSum.webhook_error_total || 0)}${tSum.webhook_ssrf_blocked_total ? ` · SSRF 拦截 ${esc(tSum.webhook_ssrf_blocked_total)}` : ''}</span>
        </div>
      </div>
      ${renderThroughputChart()}
      ${st.showMetricsCmd ? `<div class="code-wrap"><div class="pre">${esc(metricsCmd)}</div><button class="copy-btn" data-copy="${esc(metricsCmd)}">复制</button></div>` : ''}
    </div>
  </section>

  <div class="two-eq">
    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>高可用与主备同步 (HA)</h2>
          <span class="tag ${haRoleMeta(ha.role).cls}">${esc(haRoleMeta(ha.role).text)}</span>
        </div>
        ${canGrant && ha.role === 'standby' ? `<div class="row wrap">
          <button class="btn sm" data-act="ha-sync-now">立即同步</button>
          <button class="btn primary sm ${st.armedAct === 'ha-promote' ? 'armed' : ''}" data-act="ha-promote" data-label="提升为主控" data-armed-label="再按确认升主">${st.armedAct === 'ha-promote' ? '再按确认升主' : '提升为主控'}</button>
        </div>` : ''}
      </div>
      <div class="card-body stack">
        ${ha.last_error ? `<div class="notice red">同步异常：${esc(ha.last_error)}</div>` : ''}
        <dl class="kv">
          <dt>写入状态</dt><dd>${ha.fleet_read_only ? '<span class="tag warn">只读待命</span>' : '<span class="tag ok">活跃可写</span>'}</dd>
          ${ha.primary_url_redacted ? `<dt>主控地址</dt><dd class="mono">${esc(ha.primary_url_redacted)}</dd>` : ''}
          <dt>同步修订号</dt><dd class="mono">#${esc(ha.role === 'standby' ? (ha.applied_revision || 0) : (ha.exported_revision || 0))}</dd>
          <dt>同步周期 / 切换策略</dt><dd>${esc(ha.sync_interval_secs || 10)}s · ${ha.auto_promote_after_failures ? `失败 ${esc(ha.auto_promote_after_failures)} 次自动升主` : '手动升主'}</dd>
          ${ha.last_sync_ok_ms ? `<dt>最近同步</dt><dd class="mono">${esc(h.fmtTime(ha.last_sync_ok_ms))}${ha.consecutive_failures ? ` · 失败 ${esc(ha.consecutive_failures)} 次` : ''}</dd>` : ''}
          ${ha.promoted_at_ms ? `<dt>升主时间</dt><dd class="mono">${esc(h.fmtTime(ha.promoted_at_ms))}</dd>` : ''}
        </dl>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>告警 Webhook</h2>
          ${wh.count ? `<span class="xs">${esc(wh.enabled_count || 0)} / ${esc(wh.count)} 启用</span>` : ''}
        </div>
        ${canGrant ? `<button class="btn ${ha.role === 'standby' ? '' : 'primary'} sm" data-act="open-webhook-modal">+ 添加告警通道</button>` : ''}
      </div>
      ${wh.load_error ? `<div class="card-body"><div class="notice red">${esc(wh.load_error)}</div></div>` : ''}
      ${wh.scope === 'full' && (wh.items || []).length ? `<div class="table-wrap">
        <table class="table">
          <thead><tr><th>通道 / 名称</th><th>脱敏地址</th><th>事件 / 冷却</th><th>投递</th>${canGrant ? '<th>操作</th>' : ''}</tr></thead>
          <tbody>
            ${wh.items.map((w) => {
              const delAct = 'wh-del:' + w.id;
              const delArmed = st.armedAct === delAct;
              return `<tr>
                <td><b>${esc(w.name)}</b><div class="row gap-xs mt-xs"><span class="tag blue">${esc(chanLabel(w.channel))}</span>${!w.enabled ? '<span class="tag">已停用</span>' : ''}</div></td>
                <td class="mono xs">${esc(w.url_redacted)}${w.has_secret ? '<div class="xs">已签名</div>' : ''}</td>
                <td><div class="row wrap gap-xs">${(w.events || []).map((ev) => `<span class="tag">${esc(whEventLabel(ev))}</span>`).join('')}</div><div class="xs mt-xs">${esc(w.cooldown_secs)}s 冷却</div></td>
                <td><div class="mono xs">${esc(w.sent_ok)} / ${esc(w.sent_err)}</div>${w.last_error ? `<div class="xs">${esc(w.last_error)}</div>` : w.last_status ? `<div class="xs">HTTP ${esc(w.last_status)}</div>` : ''}</td>
                ${canGrant ? `<td><div class="row gap-sm">
                  <button class="btn link sm" data-act="wh-test:${esc(w.id)}">测试</button>
                  <button class="btn sm" data-act="wh-toggle:${esc(w.id)}:${w.enabled ? '0' : '1'}">${w.enabled ? '停用' : '启用'}</button>
                  <button class="btn danger-outline sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="再按确认删除">${delArmed ? '再按确认删除' : '删除'}</button>
                </div></td>` : ''}
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>` : `<div class="card-body"><p class="sub">${wh.scope === 'summary_only' && wh.count ? `已配置 ${esc(wh.count)} 条告警通道（仅管理员可见详情）。` : '支持飞书、钉钉、Telegram、Slack 与通用 JSON；仅允许公网 HTTPS 并自动防 SSRF。'}</p></div>`}
    </section>
  </div>

  ${ops.configured ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>操作员账号与访问令牌</h2>
        <span class="xs">${esc(ops.count || 0)} 名操作员${ops.file_backed ? ' · 0600 原子落盘' : ' · 只读内存源'}</span>
      </div>
      ${canOpsEdit ? `<button class="btn sm" data-act="open-op-create">+ 添加操作员</button>` : ''}
    </div>
    ${ops.scope === 'full' && (ops.items || []).length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>操作员</th><th>角色权限</th><th>代理敲门 API Key</th>${canOpsEdit ? '<th>操作</th>' : ''}</tr></thead>
        <tbody>
          ${ops.items.map((o) => {
            const delAct = 'op-del:' + o.name;
            const delArmed = st.armedAct === delAct;
            const delBlocked = !!o.is_current || (o.role === 'admin' && adminOpsCount <= 1);
            const delTip = o.is_current ? '不可删除当前登录账号' : (o.role === 'admin' && adminOpsCount <= 1) ? '至少保留一名管理员' : '';
            return `<tr>
              <td><b class="mono">${esc(o.name)}</b>${o.is_current ? ' <span class="tag">当前登录</span>' : ''}</td>
              <td>${opRoleBadge(o.role)}</td>
              <td>${o.has_api_key ? '<span class="tag ok">已启用（严格隔离）</span>' : '<span class="xs">未配置</span>'}</td>
              ${canOpsEdit ? `<td><div class="row gap-sm">
                <button class="btn sm" data-act="open-op-rotate:${esc(o.name)}">轮换令牌</button>
                <button class="btn danger-outline sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="再按确认删除" ${delBlocked ? `disabled title="${esc(delTip)}"` : ''}>${delArmed ? '再按确认删除' : '删除'}</button>
              </div></td>` : ''}
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>` : `<div class="card-body"><p class="sub">${ops.scope === 'summary_only' ? `已配置 ${esc(ops.count || 0)} 名命名操作员（仅管理员可查看与轮换令牌）。` : '当前未加载命名操作员。'}</p></div>`}
  </section>` : ''}

  <div class="two-eq">
    <section class="card">
      <div class="card-head">
        <h2>身份与信任策略</h2>
        <span class="tag ${fleet.read_only ? 'warn' : 'ok'}">${fleet.read_only ? '只读副本' : '主节点'}</span>
      </div>
      <div class="card-body">
        <dl class="kv">
          <dt>根指纹</dt><dd class="mono">${esc(h.shortFp(fleet.server_pubkey || ''))} <button class="inline-copy" data-copy="${esc(fleet.server_pubkey || '')}">复制</button></dd>
          <dt>认证策略</dt><dd>${fleet.require_cert ? '强制 V3 证书' : '兼容 PSK + 证书'} · ${esc((fleet.trust_roots || []).length)} 信任根</dd>
          <dt>已登记证书 / 修订</dt><dd>${esc(fleet.known_nodes || 0)} 台 · <span class="mono">#${esc(fleet.revision || '0')}</span></dd>
          <dt>操作员账号源</dt><dd>${snap.operators_configured ? (snap.operators_healthy ? 'operators.toml 正常' : '<span class="tag red">异常（已禁写）</span>') : '共享令牌（仅只读）'}</dd>
        </dl>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <h2>吊销记录与冷备</h2>
        ${totalRevoked > 0 ? `<span class="tag red">${totalRevoked} 条</span>` : ''}
      </div>
      <div class="card-body stack">
        <dl class="kv">
          <dt>吊销 UUID / 公钥 / 序号</dt><dd class="mono">${esc(fleet.revoked_uuids || 0)} / ${esc(fleet.revoked_pubkeys || 0)} / ${esc(fleet.revoked_serials || 0)}</dd>
          <dt>在线一次性登记</dt><dd>${fleet.enroll_enabled ? '已启用' : '已禁用'}</dd>
        </dl>
        <p class="xs">冷备快照含节点通信密钥，仅用于主备迁移，请以 0600 权限离线保管。</p>
      </div>
    </section>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>审计记录</h2>
        ${!health.file_configured ? '<span class="tag warn">仅内存留存</span>' : !health.writable ? '<span class="tag red">落盘异常</span>' : '<span class="xs">已脱敏 · 落盘正常</span>'}
        ${audit.scope === 'self' ? '<span class="tag blue">仅本人</span>' : ''}
      </div>
      ${canAuditDetail ? `<div class="row wrap">
        <button class="btn ghost sm" data-act="audit-pause">${st.auditPaused ? '恢复刷新' : '暂停刷新'}</button>
        <div class="seg" data-seg="audit-view">
          <button data-act="audit-view:summary" aria-pressed="${st.auditView === 'summary'}">摘要</button>
          <button data-act="audit-view:json" aria-pressed="${st.auditView === 'json'}">JSONL</button>
        </div>
      </div>` : ''}
    </div>
    ${!canAuditDetail ? `<div class="card-body">
      <dl class="kv">
        <dt>持久化日志</dt><dd>${health.file_configured ? '已开启' : '未开启'}</dd>
        <dt>累计记录</dt><dd>${esc(health.total_recorded || 0)} 条</dd>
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
        <span class="xs">${esc(a.actor_id || '系统')}${dText ? ' · ' + esc(dText) : ''}</span>
        <span class="dot ${a.outcome === 'success' ? 'on' : a.outcome === 'denied' ? 'warn' : 'red'}">${esc(outcomeLabel(a.outcome))}</span>
      </div>`;
      }).join('') || '<div class="center-cell sub">暂无审计事件。</div>'}
    </div>`}
  </section>`;
};
