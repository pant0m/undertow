'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.security = function (st, h) {
  const esc = h.esc;
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const audit = st.audit || { scope: 'summary_only', health: snap.audit_health || {}, items: [] };
  const health = audit.health || {};
  const canFleet = h.hasCap('fleet_admin');
  const canGrant = h.hasCap('listeners_admin');
  const canAuditDetail = h.hasCap('audit_detail');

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
      ${canFleet ? `<button class="btn" data-act="export-snapshot">导出冷备快照</button>` : ''}
      ${canFleet ? `<button class="btn primary" data-act="open-snapshot-modal">导入冷备快照</button>` : ''}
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
          <span class="tag red">吊销 UUID：${esc(fleet.revoked_uuids || 0)}</span>
          <span class="tag red">吊销公钥：${esc(fleet.revoked_pubkeys || 0)}</span>
          <span class="tag red">吊销证书序号：${esc(fleet.revoked_serials || 0)}</span>
        </div>
        <p class="xs">同一台设备被吊销时，系统会同时封禁其 UUID、公钥和证书序号，三项独立统计不重复相加。</p>
        <div class="notice warn"><b>机密冷备提醒</b>：冷备快照包含节点通信密钥，仅用于主备迁移恢复，请以 0600 权限离线保管，切勿通过聊天工具发送。</div>
      </div>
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
        <div class="seg">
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
      ${(audit.items || []).map((a) => `<div class="audit-row">
        <span class="mono xs">${esc(h.fmtTime(a.timestamp_unix_ms))}</span>
        <b>${esc(actionLabel(a.action))}</b>
        <span class="sub mono">${esc(a.subject_id || '—')}</span>
        <span class="xs">操作者：${esc(a.actor_id || '系统')}${a.detail ? ' · ' + esc(a.detail) : ''}</span>
        <span class="dot ${a.outcome === 'success' ? 'on' : a.outcome === 'denied' ? 'warn' : 'red'}">${esc(outcomeLabel(a.outcome))}</span>
      </div>`).join('') || '<div class="center-cell sub">暂无审计事件。</div>'}
    </div>`}
  </section>`;
};
