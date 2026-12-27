'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.security = function (st, h) {
  const esc = h.esc;
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const audit = st.audit || { scope: 'summary_only', health: snap.audit_health || {}, items: [] };
  const health = audit.health || {};
  const canAdmin = h.hasCap('fleet_admin');
  const canAuditDetail = h.hasCap('audit_detail');

  return `<div class="bar">
    <div>
      <h1>安全与集群中心</h1>
      <p class="sub mt-xs">核对服务端根身份、Fleet 信任根、独立计数的吊销集合、机密冷备与脱敏审计流。</p>
    </div>
    <div class="row wrap">
      ${canAdmin ? `
        <button class="btn" data-act="open-restore-grant">签发恢复授权</button>
        <button class="btn" data-act="open-snapshot-modal">冷备快照核验导入</button>
      ` : '<span class="tag">集群信任变更仅限具名 admin</span>'}
    </div>
  </div>

  <div class="two-eq">
    <section class="card">
      <div class="card-head"><h2>身份与信任策略</h2><span class="tag ${fleet.read_only ? 'warn' : 'ok'}">${fleet.read_only ? '冷备只读副本' : '主节点 · 可写'}</span></div>
      <div class="card-body">
        <dl class="kv">
          <dt>服务端根指纹</dt><dd class="mono">${esc(h.shortFp(fleet.server_pubkey || ''))}</dd>
          <dt>Fleet 信任根数量</dt><dd>${esc((fleet.trust_roots || []).length)} 个</dd>
          <dt>认证策略</dt><dd>${fleet.require_cert ? '<span class="tag ok">强制 V3 证书</span>' : '<span class="tag warn">兼容 PSK + 证书</span>'}</dd>
          <dt>在线一次性登记</dt><dd>${fleet.enroll_enabled ? '已启用' : '已禁用'}</dd>
          <dt>集群修订号</dt><dd class="mono">${esc(fleet.revision || '0')}</dd>
          <dt>已登记节点证书</dt><dd>${esc(fleet.known_nodes || 0)} 台</dd>
          <dt>操作员身份源</dt><dd>${snap.operators_configured ? (snap.operators_healthy ? '<span class="tag ok">operators.toml 正常</span>' : '<span class="tag red">异常（已暂停写权限）</span>') : '<span class="tag">未配置（共享令牌仅 viewer）</span>'}</dd>
        </dl>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><h2>吊销统计与机密冷备</h2><span class="tag">三集合独立计数</span></div>
      <div class="card-body stack">
        <div class="row wrap gap-sm">
          <span class="tag red">吊销 UUID：${esc(fleet.revoked_uuids || 0)}</span>
          <span class="tag red">吊销公钥：${esc(fleet.revoked_pubkeys || 0)}</span>
          <span class="tag red">吊销证书序号：${esc(fleet.revoked_serials || 0)}</span>
        </div>
        <p class="xs">UUID、公钥、证书序号是三个独立集合，不相加冒充设备数量。</p>
        <div class="notice warn"><b>冷备快照属机密备份</b>：<code>FleetStateSnapshot</code> 含节点 <code>envelope_key</code> 密钥材料，签名仅证完整性，严禁公开预览或置入普通临时目录。</div>
      </div>
    </section>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>审计记录（已脱敏）</h2>
        <span class="tag ${health.file_configured ? (health.writable ? 'ok' : 'red') : 'warn'}">${health.file_configured ? (health.writable ? '0600 落盘正常' : '审计写入异常') : '未配置持久化日志文件（仅内存环）'}</span>
        ${audit.scope === 'self' ? '<span class="tag blue">仅展示本人归属事件</span>' : ''}
      </div>
      ${canAuditDetail ? `<div class="row wrap">
        <button class="btn sm" data-act="audit-pause">${st.auditPaused ? '恢复界面刷新' : '暂停界面刷新'}</button>
        <div class="seg">
          <button data-act="audit-view:summary" aria-pressed="${st.auditView === 'summary'}">摘要</button>
          <button data-act="audit-view:json" aria-pressed="${st.auditView === 'json'}">JSONL</button>
        </div>
      </div>` : '<span class="tag">viewer 仅可见健康摘要</span>'}
    </div>
    ${!canAuditDetail ? `<div class="card-body">
      <dl class="kv">
        <dt>持久化文件</dt><dd>${health.file_configured ? '已配置' : '未配置'}</dd>
        <dt>已记录总条数</dt><dd>${esc(health.total_recorded || 0)} 条（内存环丢弃 ${esc(health.ring_dropped || 0)} 条）</dd>
      </dl>
    </div>` : st.auditView === 'json' ? `<div class="jlog">
      ${(audit.items || []).map((a) => `<div>${esc(JSON.stringify(a))}</div>`).join('') || '<div>暂无可见审计事件</div>'}
    </div>` : `<div>
      ${(audit.items || []).map((a) => `<div class="audit-row">
        <span class="mono xs">${esc(h.fmtTime(a.timestamp_unix_ms))}</span>
        <b>${esc(a.action)}</b>
        <span class="sub mono">${esc(a.subject_id || '—')}</span>
        <span class="xs">主体：${esc(a.actor_id || 'system')}${a.detail ? ' · ' + esc(a.detail) : ''}</span>
        <span class="dot ${a.outcome === 'success' ? 'on' : a.outcome === 'denied' ? 'warn' : 'red'}">${esc(a.outcome)}</span>
      </div>`).join('') || '<div class="center-cell sub">暂无可见审计事件。</div>'}
    </div>`}
  </section>`;
};
