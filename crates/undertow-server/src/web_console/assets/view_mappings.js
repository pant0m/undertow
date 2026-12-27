'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.mappings = function (st, h) {
  const esc = h.esc;
  const tunnels = st.tunnels || [];
  const desired = st.desiredTunnels || [];
  const allow = st.allowlist || { enforced: false, count: 0, items: [] };
  const canManage = h.hasCap('tunnels_write');
  const canAdmin = h.hasCap('fleet_admin');

  const cntSocks = tunnels.filter((t) => t.kind === 'socks').length;
  const cntFwd = tunnels.filter((t) => t.kind === 'forward').length;
  const cntBwd = tunnels.filter((t) => t.kind === 'backward').length;
  const list = tunnels.filter((t) =>
    (st.mapFilterKind === 'all' || t.kind === st.mapFilterKind) &&
    (st.mapFilterNode === 'all' || t.node_id === st.mapFilterNode)
  );
  const byId = Object.fromEntries((st.nodes || []).map((n) => [n.id, n]));
  const pendingDesired = desired.filter((d) => d.restore_status && d.restore_status.state !== 'active' && d.restore_status.state !== 'restored');
  const originUrl = window.location.origin;

  return `<div class="bar">
    <div>
      <h1>代理与端口映射</h1>
      <p class="sub mt-xs">箭头方向表示访问入口指向目标服务；新建规则默认在服务端重启后自动恢复（0600 持久化，已吊销节点不恢复）。</p>
    </div>
    <div class="row wrap">
      ${canManage && st.nodes.length ? `
        <button class="btn" data-act="open-socks-modal">+ 新建 SOCKS5</button>
        <button class="btn primary" data-act="open-map-modal:${esc(st.selectedId && byId[st.selectedId] ? st.selectedId : st.nodes[0].id)}">+ 新建端口映射</button>
      ` : ''}
    </div>
  </div>

  ${pendingDesired.length ? `<div class="notice warn">检测到 <b>${pendingDesired.length}</b> 条持久化隧道规则正在等待节点回连或恢复异常，详见下方持久化状态表。</div>` : ''}

  <div class="dir-grid">
    <button class="dir-card" data-act="map-kind:socks" aria-pressed="${st.mapFilterKind === 'socks'}">
      <div class="bar"><span class="xs">动态多目标代理</span><span class="tag blue">${cntSocks} 条</span></div>
      <div class="arrow-line"><span>控制服务器端口</span><span class="arr"></span><span>按请求目标决定</span></div>
      <p class="xs">SOCKS5 TCP + UDP 转发，口令加密保存不进入投影。</p>
    </button>
    <button class="dir-card" data-act="map-kind:forward" aria-pressed="${st.mapFilterKind === 'forward'}">
      <div class="bar"><span class="xs">正向映射 (Forward)</span><span class="tag blue">${cntFwd} 条</span></div>
      <div class="arrow-line"><span>控制服务器端口</span><span class="arr"></span><span>节点内网目标</span></div>
      <p class="xs">从控制服务器端口经目标节点访问其可达内网。</p>
    </button>
    <button class="dir-card" data-act="map-kind:backward" aria-pressed="${st.mapFilterKind === 'backward'}">
      <div class="bar"><span class="xs">反向映射 (Backward)</span><span class="tag blue">${cntBwd} 条</span></div>
      <div class="arrow-line"><span>节点侧监听端口</span><span class="arr"></span><span>控制服务器目标</span></div>
      <p class="xs">在节点侧监听并回传至控制服务器（后端无字节统计时显示未上报）。</p>
    </button>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>活跃代理与映射 <span class="xs">显示 ${list.length} / 全部 ${tunnels.length} 条</span></h2>
        ${st.mapFilterNode !== 'all' ? `<span class="tag blue">筛选节点：${esc(st.mapFilterNode)} <button class="btn link sm" data-act="map-node:all">清除</button></span>` : ''}
      </div>
      <div class="seg">
        ${[['all', '全部'], ['socks', 'SOCKS5'], ['forward', '正向'], ['backward', '反向']].map(([k, l]) => `<button data-act="map-kind:${k}" aria-pressed="${st.mapFilterKind === k}">${l}</button>`).join('')}
      </div>
    </div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>所属节点</th><th>类型</th><th>访问入口 → 目标服务</th><th>重启策略</th><th class="num">活跃连接</th><th class="num">发 / 收字节</th><th>操作</th></tr></thead>
        <tbody>
          ${list.length ? list.map((t) => {
            const nd = byId[t.node_id];
            const kLabel = t.kind === 'socks' ? 'SOCKS5' : t.kind === 'forward' ? '正向' : '反向';
            const stopAct = t.kind === 'socks'
              ? `stop-socks:${t.node_id}`
              : t.kind === 'forward'
                ? `stop-fwd:${t.node_id}:${t.choice}`
                : `stop-bwd:${t.node_id}:${t.choice}`;
            return `<tr>
              <td><b>${esc(nd ? (nd.hostname || nd.id) : t.node_id)}</b><div class="xs mono">${esc(t.node_id)}</div></td>
              <td><span class="tag ${t.kind === 'socks' ? 'blue' : ''}">${kLabel}</span></td>
              <td><span class="mono">${esc(t.source_label)}</span> → <span class="mono">${esc(t.target_label)}</span></td>
              <td>${t.desired_rule_id && canManage
                ? `<button class="tag ${t.auto_restore ? 'ok' : ''}" data-act="toggle-auto:${esc(t.desired_rule_id)}:${t.auto_restore ? '0' : '1'}">${t.auto_restore ? '常驻 · 自动恢复' : '仅本次会话'}</button>`
                : `<span class="tag ${t.auto_restore ? 'ok' : ''}">${t.auto_restore ? '常驻 · 自动恢复' : '仅本次会话'}</span>`}</td>
              <td class="num">${esc(t.active_conns)}</td>
              <td class="num">${t.tx_bytes !== null && t.tx_bytes !== undefined ? `${esc(h.fmtBytes(t.tx_bytes))} / ${esc(h.fmtBytes(t.rx_bytes))}` : '<span class="xs">未上报</span>'}</td>
              <td>
                <div class="row gap-sm">
                  <button class="btn link sm" data-act="snippet:${esc(t.kind)}:${esc(t.source_label)}">脱敏用法</button>
                  ${canManage ? `<button class="btn danger-outline sm" data-act="${esc(stopAct)}">停止</button>` : ''}
                </div>
              </td>
            </tr>`;
          }).join('') : `<tr><td colspan="7" class="center-cell sub">当前筛选条件下没有活跃代理或端口映射。</td></tr>`}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>入口动态 IP 白名单（独立 API Key 敲门 · OpenResty 兼容）</h2>
        <span class="tag ${allow.enforced ? 'ok' : ''}">${allow.enforced ? '已开启入口拦截' : '默认关闭（未拦截）'}</span>
      </div>
      ${canAdmin ? `<button class="btn sm" data-act="allowlist-policy:${allow.enforced ? '0' : '1'}">${allow.enforced ? '关闭入口强制加白' : '开启入口强制加白'}</button>` : ''}
    </div>
    <div class="card-body stack">
      <p class="xs">仅作用于控制服务器入口的 SOCKS5 与正向映射端口（节点间与反向映射不受影响）。用户需使用 <code>operators.toml</code> 中与登录令牌完全隔离的独立 <code>api_key_sha256</code> 敲门加白：</p>
      <div class="pre">curl -fsS -X POST ${esc(originUrl)}/api/v1/allowlist/knock -H "Authorization: Bearer $(cat my_proxy_api.key)"</div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>已加白来源 IP</th><th>归属操作员</th><th class="num">剩余有效期</th><th>操作</th></tr></thead>
          <tbody>
            ${(allow.items || []).length ? allow.items.map((a) => `<tr>
              <td class="mono"><b>${esc(a.ip)}</b></td>
              <td>${esc(a.owner)}</td>
              <td class="num">${esc(a.remaining_secs)} s</td>
              <td>${canManage ? `<button class="btn danger-outline sm" data-act="allowlist-revoke:${esc(a.ip)}">立即撤白</button>` : '<span class="xs">只读</span>'}</td>
            </tr>`).join('') : `<tr><td colspan="4" class="center-cell sub">${h.hasCap('audit_detail') ? '当前暂无活跃白名单 IP（已登记条目：' + esc(allow.count) + '）。' : 'viewer 仅可见白名单总数：' + esc(allow.count) + ' 条。'}</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  </section>`;
};
