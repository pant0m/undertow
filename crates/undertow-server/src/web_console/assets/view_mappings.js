'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.mappings = function (st, h) {
  const esc = h.esc;
  const tunnels = st.tunnels || [];
  const desired = st.desiredTunnels || [];
  const allow = st.allowlist || { enforced: false, count: 0, items: [], user_stats: [] };
  const acl = (st.snapshot && st.snapshot.proxy_acl) || {
    enabled: false, block_cloud_metadata: true, block_loopback: false, block_private_lan: false,
    allow_rules: [], deny_rules: [], denied_count: 0
  };
  const canManage = h.hasCap('tunnels_write');
  const canAcl = h.hasCap('proxy_acl_admin');
  const pools = (st.snapshot && st.snapshot.proxy_pools) || [];
  const poolsLoadErr = (st.snapshot && st.snapshot.proxy_pools_load_error) || null;
  const tuns = (st.snapshot && st.snapshot.tun_interfaces) || [];
  const acctRes = st.proxyAccounts || {
    scope: 'summary_only',
    require_auth: !!(st.snapshot && st.snapshot.proxy_accounts_require_auth),
    count: (st.snapshot && st.snapshot.proxy_accounts_count) || 0,
    enabled_count: 0,
    load_error: null,
    items: []
  };
  const stratLabel = (s) => s === 'failover' ? '主备故障转移' : s === 'round_robin' ? '轮询分摊' : '最低延迟优先';
  const fmtRate = (bps) => !bps ? '不限速' : `${h.fmtBytes(bps)}/s`;
  const fmtDate = (ms) => {
    if (!ms) return '永不过期';
    const d = new Date(Number(ms));
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };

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
  const knockCmd = `curl -fsS -X POST ${originUrl}/api/v1/allowlist/knock -H "Authorization: Bearer $(cat <你的代理API密钥文件>)"`;

  const hasPools = pools.length > 0 || !!poolsLoadErr;
  const hasTuns = tuns.length > 0;
  const hasAccts = (acctRes.count || 0) > 0 || !!acctRes.require_auth || !!acctRes.load_error;
  const hasAcl = acl.enabled || !!acl.load_error || (acl.denied_count || 0) > 0 || (acl.allow_rules && acl.allow_rules.length > 0) || (acl.deny_rules && acl.deny_rules.length > 0);
  const hasAllow = allow.enforced || (allow.items && allow.items.length > 0) || (allow.user_stats && allow.user_stats.length > 0) || st.showAllowGuide;

  const fmtTtl = (secs) => {
    if (secs === null || secs === undefined) return '';
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
    return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
  };

  const poolsCard = hasPools ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>多节点代理池</h2>
        <span class="xs">${pools.length} 个</span>
      </div>
      ${canManage && st.nodes.length ? `<button class="btn sm" data-act="open-pool-modal">+ 新建代理池</button>` : ''}
    </div>
    ${poolsLoadErr ? `<div class="card-body"><div class="notice red">${esc(poolsLoadErr)}</div></div>` : ''}
    ${pools.length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>名称 / 入口</th><th>调度策略</th><th>成员在线</th><th>分流 / 限流</th><th class="num">连接</th><th class="num">上行 / 下行</th><th>操作</th></tr></thead>
        <tbody>
          ${pools.map((p) => {
            const stopAct = 'stop-pool:' + p.id;
            const armed = st.armedAct === stopAct;
            const onlineCnt = (p.online_members || []).length;
            const totalCnt = (p.members || []).length;
            const memberNames = (p.members || []).map((u) => {
              const nd = byId[u];
              const hits = (p.per_member_hits && p.per_member_hits[u]) || 0;
              return `${nd ? ('#' + nd.numeric_id) : u.slice(0, 6)}(${hits})`;
            }).join(' · ');
            return `<tr>
              <td><b>${esc(p.name)}</b><div class="xs mono">${esc(p.listen_addr)}${p.has_auth ? ' · 需认证' : ''}</div></td>
              <td><span>${esc(stratLabel(p.strategy))}</span>${p.auto_restore ? '<div class="xs">重启恢复</div>' : ''}</td>
              <td><span class="tag ${onlineCnt > 0 ? 'ok' : 'red'}">${onlineCnt} / ${totalCnt}</span><div class="xs mono">${esc(memberNames)}</div></td>
              <td><span class="xs">${(p.rules || []).length ? `${(p.rules || []).length} 条规则` : '默认池调度'} · ${esc(p.max_conns)} 连接 · ${esc(fmtRate(p.bandwidth_limit_bps))}</span></td>
              <td class="num">${esc(p.active_conns)} / ${esc(p.total_conns)}</td>
              <td class="num">${esc(h.fmtBytes(p.tx_bytes))} / ${esc(h.fmtBytes(p.rx_bytes))}</td>
              <td>
                <div class="row gap-sm">
                  <button class="btn link sm" data-act="snippet:socks:${esc('控制端 ' + p.listen_addr)}">用法</button>
                  ${canManage ? `<button class="btn danger-outline sm ${armed ? 'armed' : ''}" data-act="${esc(stopAct)}" data-label="停止" data-armed-label="再按确认停止">${armed ? '再按确认停止' : '停止'}</button>` : ''}
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>` : ''}
  </section>` : '';

  const tunCard = hasTuns ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>TUN 虚拟网卡（L3 透明路由）</h2>
        <span class="xs">${tuns.length} 张</span>
      </div>
      ${canAcl ? `<button class="btn sm" data-act="open-tun-modal">+ 创建 TUN</button>` : ''}
    </div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>网卡 / 地址</th><th>CIDR 子网路由</th><th class="num">活跃 TCP / UDP</th><th class="num">收发流量</th><th>操作</th></tr></thead>
        <tbody>
          ${tuns.map((t) => {
            const stopAct = 'stop-tun:' + t.name;
            const armed = st.armedAct === stopAct;
            const routesHtml = (t.routes || []).length
              ? t.routes.map((r) => {
                  const targetTxt = r.kind === 'pool'
                    ? ('代理池 ' + r.pool_id)
                    : (byId[r.node_uuid] ? ('#' + byId[r.node_uuid].numeric_id + ' ' + (byId[r.node_uuid].hostname || r.node_uuid)) : r.node_uuid);
                  const delAct = `del-tun-route:${t.name}:${r.id}`;
                  const delArmed = st.armedAct === delAct;
                  return `<div class="row wrap gap-xs"><span class="tag blue mono">${esc(r.cidr)}</span><span class="xs">→ ${esc(targetTxt)}</span>${canAcl ? `<button class="btn link sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="确认删除">${delArmed ? '确认删除' : '删除'}</button>` : ''}</div>`;
                }).join('')
              : '<span class="xs">尚未添加网段路由</span>';
            return `<tr>
              <td><b>${esc(t.name)}</b><div class="xs mono">${esc(t.cidr)} · MTU ${esc(t.mtu)}${t.virtual_only ? ' · 虚拟态' : ''}</div></td>
              <td><div class="stack gap-xs">${routesHtml}</div></td>
              <td class="num">${esc(t.active_tcp)} / ${esc(t.active_udp)}${t.acl_denied ? `<div class="xs">拦截 ${esc(t.acl_denied)}</div>` : ''}</td>
              <td class="num">${esc(h.fmtBytes(t.rx_bytes))} / ${esc(h.fmtBytes(t.tx_bytes))}</td>
              <td>
                <div class="row gap-sm">
                  ${canAcl ? `<button class="btn sm" data-act="open-tun-route-modal:${esc(t.name)}">+ 路由</button>` : ''}
                  ${canAcl ? `<button class="btn danger-outline sm ${armed ? 'armed' : ''}" data-act="${esc(stopAct)}" data-label="销毁" data-armed-label="再按确认销毁">${armed ? '再按确认销毁' : '销毁'}</button>` : ''}
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
  </section>` : '';

  const acctsCard = hasAccts ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>多租户代理账号</h2>
        <span class="xs">${esc(acctRes.count || 0)} 个${acctRes.count ? `（${esc(acctRes.enabled_count || 0)} 可用）` : ''}</span>
        ${acctRes.require_auth ? '<span class="tag ok">强制认证</span>' : ''}
      </div>
      ${canAcl ? `<div class="row wrap">
        ${acctRes.require_auth
          ? `<button class="btn sm ${st.armedAct === 'acct-policy:0' ? 'armed' : ''}" data-act="acct-policy:0" data-label="取消强制认证" data-armed-label="再按确认取消">${st.armedAct === 'acct-policy:0' ? '再按确认取消' : '取消强制认证'}</button>`
          : `<button class="btn sm" data-act="acct-policy:1">开启强制认证</button>`}
        <button class="btn sm" data-act="open-account-modal">+ 新建账号</button>
      </div>` : ''}
    </div>
    ${acctRes.load_error ? `<div class="card-body"><div class="notice red">${esc(acctRes.load_error)}</div></div>` : ''}
    ${acctRes.scope === 'full' && (acctRes.items || []).length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>账号 / 备注</th><th>状态 / 有效期</th><th>流量配额 (TX + RX)</th><th>并发 / 限速</th><th>授权范围</th>${canAcl ? '<th>操作</th>' : ''}</tr></thead>
        <tbody>
          ${acctRes.items.map((a) => {
            const used = Number(a.used_tx_bytes || 0) + Number(a.used_rx_bytes || 0);
            const quota = Number(a.quota_bytes || 0);
            const pct = quota > 0 ? Math.min(100, Math.round((used / quota) * 100)) : 0;
            const barCls = pct >= 95 ? 'red' : pct >= 80 ? 'warn' : '';
            const statusTag = !a.enabled
              ? '<span class="tag">已停用</span>'
              : a.expired
                ? '<span class="tag red">已过期</span>'
                : a.quota_exhausted
                  ? '<span class="tag red">配额耗尽</span>'
                  : '<span class="tag ok">正常</span>';
            const delAct = 'acct-del:' + a.id;
            const delArmed = st.armedAct === delAct;
            const scopeParts = [];
            if ((a.allowed_nodes || []).length) scopeParts.push(`节点/池 ${a.allowed_nodes.length} 个`);
            if ((a.allowed_cidrs || []).length) scopeParts.push(`CIDR ${a.allowed_cidrs.join(', ')}`);
            return `<tr>
              <td><b>${esc(a.username)}</b>${a.note ? `<div class="xs">${esc(a.note)}</div>` : ''}</td>
              <td>${statusTag}<div class="xs">${esc(fmtDate(a.expires_at_ms))}</div></td>
              <td>
                <div class="mono xs">${esc(h.fmtBytes(used))}${quota > 0 ? ` / ${esc(h.fmtBytes(quota))} (${pct}%)` : ' · 不限'}</div>
                ${quota > 0 ? `<svg class="quota-svg" viewBox="0 0 100 6" aria-hidden="true"><rect class="quota-track" x="0" y="0" width="100" height="6" rx="3"/><rect class="quota-fill ${barCls}" x="0" y="0" width="${pct}" height="6" rx="3"/></svg>` : ''}
              </td>
              <td><div class="mono xs">${esc(a.active_conns)} / ${esc(a.max_conns)}</div><div class="xs">${esc(fmtRate(a.bandwidth_limit_bps))}${a.denied_conns ? ` · 拒 ${esc(a.denied_conns)}` : ''}</div></td>
              <td><span class="xs">${scopeParts.length ? esc(scopeParts.join(' · ')) : '全部'}</span></td>
              ${canAcl ? `<td><div class="row gap-sm">
                <button class="btn link sm" data-act="acct-reset:${esc(a.id)}">清零</button>
                <button class="btn sm" data-act="acct-toggle:${esc(a.id)}:${a.enabled ? '0' : '1'}">${a.enabled ? '停用' : '启用'}</button>
                <button class="btn danger-outline sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="再按确认删除">${delArmed ? '再按确认删除' : '删除'}</button>
              </div></td>` : ''}
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>` : `<div class="card-body"><p class="sub">${acctRes.scope === 'summary_only' ? `共有 ${esc(acctRes.count)} 个租户账号（详细列表仅管理员可见）。` : '已启用强制认证，点击右上角创建首个租户账号。'}</p></div>`}
  </section>` : '';

  const aclCard = hasAcl ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>目标出口 ACL（SSRF 防护）</h2>
        <span class="tag ${acl.load_error ? 'red' : acl.enabled ? 'ok' : ''}">${acl.load_error ? '故障封闭拦截中' : acl.enabled ? '拦截生效中' : '已配置未启用'}</span>
        ${acl.denied_count ? `<span class="tag warn">累计拦截 ${esc(acl.denied_count)} 次</span>` : ''}
      </div>
      ${canAcl ? `<button class="btn sm" data-act="open-acl-modal">编辑策略</button>` : ''}
    </div>
    <div class="card-body stack">
      ${acl.load_error ? `<div class="notice red">${esc(acl.load_error)}</div>` : ''}
      <div class="row wrap gap-sm">
        <span class="tag ${acl.enabled && acl.block_cloud_metadata ? 'ok' : ''}">云元数据：${acl.block_cloud_metadata ? '拦截' : '放行'}</span>
        <span class="tag ${acl.enabled && acl.block_loopback ? 'ok' : ''}">回环地址：${acl.block_loopback ? '拦截' : '放行'}</span>
        ${acl.block_private_lan ? `<span class="tag ${acl.enabled ? 'warn' : ''}">私网段：拦截</span>` : ''}
        ${(acl.allow_rules || []).length ? `<span class="tag ${acl.enabled ? 'blue' : ''}">仅允许：${esc(acl.allow_rules.join(', '))}</span>` : ''}
        ${(acl.deny_rules || []).length ? `<span class="tag ${acl.enabled ? 'red' : ''}">禁止：${esc(acl.deny_rules.join(', '))}</span>` : ''}
      </div>
    </div>
  </section>` : '';

  const allowCard = hasAllow ? `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>入口动态 IP 白名单</h2>
        ${allow.enforced ? '<span class="tag ok">拦截生效中</span>' : ''}
        ${allow.count ? `<span class="xs">已加白 ${esc(allow.count)} 个 IP</span>` : ''}
      </div>
      <div class="row wrap">
        ${!allow.enforced && !(allow.items || []).length && !(allow.user_stats || []).length ? `<button class="btn ghost sm" data-act="toggle-allow-guide">收起</button>` : ''}
        ${canAcl ? (allow.enforced
          ? `<button class="btn sm ${st.armedAct === 'allowlist-policy:0' ? 'armed' : ''}" data-act="allowlist-policy:0" data-label="关闭加白" data-armed-label="再按确认关闭">${st.armedAct === 'allowlist-policy:0' ? '再按确认关闭' : '关闭加白'}</button>`
          : `<button class="btn sm" data-act="allowlist-policy:1">开启入口加白</button>`) : ''}
      </div>
    </div>
    <div class="card-body stack">
      <div class="code-wrap"><div class="pre">${esc(knockCmd)}</div><button class="copy-btn" data-copy="${esc(knockCmd)}">复制</button></div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>已加白来源 IP</th><th>归属操作员</th><th class="num">剩余有效期</th>${canManage ? '<th>操作</th>' : ''}</tr></thead>
          <tbody>
            ${(allow.items || []).length ? allow.items.map((a) => {
              const revAct = 'allowlist-revoke:' + a.ip;
              const armed = st.armedAct === revAct;
              return `<tr>
                <td class="mono"><b>${esc(a.ip)}</b></td>
                <td>${esc(a.owner)}</td>
                <td class="num">${esc(fmtTtl(a.remaining_secs))}</td>
                ${canManage ? `<td><button class="btn danger-outline sm ${armed ? 'armed' : ''}" data-act="${esc(revAct)}" data-label="撤白" data-armed-label="再按确认撤白">${armed ? '再按确认撤白' : '撤白'}</button></td>` : ''}
              </tr>`;
            }).join('') : `<tr><td colspan="${canManage ? 4 : 3}" class="center-cell sub">${h.hasCap('audit_detail') ? '暂无活跃白名单 IP，敲门后自动出现。' : '当前共有 ' + esc(allow.count) + ' 个活跃白名单 IP。'}</td></tr>`}
          </tbody>
        </table>
      </div>
      ${(allow.user_stats || []).length ? `<div class="table-wrap">
        <table class="table">
          <thead><tr><th>归因操作员</th><th>最近来源 IP</th><th class="num">在线 IP</th><th class="num">活跃 / 总连接</th><th class="num">估算上行 / 下行</th></tr></thead>
          <tbody>
            ${allow.user_stats.map((u) => `<tr>
              <td><b>${esc(u.owner)}</b></td>
              <td class="mono">${esc(u.last_ip || '—')}</td>
              <td class="num">${esc(u.active_ips)}</td>
              <td class="num">${esc(u.active_conns)} / ${esc(u.total_conns)}</td>
              <td class="num">${esc(h.fmtBytes(u.tx_bytes))} / ${esc(h.fmtBytes(u.rx_bytes))}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>` : ''}
    </div>
  </section>` : '';

  const inactiveRows = [];
  if (!hasPools) {
    inactiveRows.push(`<div class="addon-row">
      <div class="addon-meta"><span class="addon-title">多节点代理池与智能分流</span><span class="sub">聚合多节点按延迟、主备或轮询调度，支持域名与 CIDR 分流。</span></div>
      ${canManage && st.nodes.length ? `<button class="btn sm" data-act="open-pool-modal">+ 新建代理池</button>` : '<span class="xs">需在线节点</span>'}
    </div>`);
  }
  if (!hasTuns) {
    inactiveRows.push(`<div class="addon-row">
      <div class="addon-meta"><span class="addon-title">TUN 虚拟网卡（L3 透明路由）</span><span class="sub">控制端创建虚拟网卡路由内网 CIDR，远端节点免 root。</span></div>
      ${canAcl ? `<button class="btn sm" data-act="open-tun-modal">+ 创建 TUN</button>` : '<span class="xs">仅管理员</span>'}
    </div>`);
  }
  if (!hasAccts) {
    inactiveRows.push(`<div class="addon-row">
      <div class="addon-meta"><span class="addon-title">多租户代理账号与配额治理</span><span class="sub">为成员签发独立代理凭据，按账号限制并发、带宽、总流量与网段。</span></div>
      ${canAcl ? `<div class="row wrap gap-sm">
        <button class="btn sm" data-act="acct-policy:1">强制认证</button>
        <button class="btn sm" data-act="open-account-modal">+ 新建账号</button>
      </div>` : '<span class="xs">仅管理员</span>'}
    </div>`);
  }
  if (!hasAcl) {
    inactiveRows.push(`<div class="addon-row">
      <div class="addon-meta"><span class="addon-title">代理目标出口 ACL（SSRF 防护）</span><span class="sub">限制代理可访问的目标域名与网段，阻断云元数据与敏感回环地址。</span></div>
      ${canAcl ? `<button class="btn sm" data-act="open-acl-modal">配置策略</button>` : '<span class="xs">未启用</span>'}
    </div>`);
  }
  if (!hasAllow) {
    inactiveRows.push(`<div class="addon-row">
      <div class="addon-meta"><span class="addon-title">入口动态 IP 白名单（API Key 敲门）</span><span class="sub">客户端凭独立 API Key 敲门加白后才放行入口代理（兼容 OpenResty）。</span></div>
      <div class="row wrap gap-sm">
        <button class="btn ghost sm" data-act="toggle-allow-guide">用法</button>
        ${canAcl ? `<button class="btn sm" data-act="allowlist-policy:1">开启加白</button>` : ''}
      </div>
    </div>`);
  }

  return `<div class="page-head">
    <div>
      <h1>代理与端口映射</h1>
      <p class="sub mt-xs">单端口同时识别 SOCKS5 (TCP/UDP) 与 HTTP 代理，支持常驻恢复或限时关闭。</p>
    </div>
    <div class="row wrap">
      ${canManage && st.nodes.length ? `
        <button class="btn" data-act="open-socks-modal">+ 新建代理</button>
        <button class="btn primary" data-act="open-map-modal:${esc(st.selectedId && byId[st.selectedId] ? st.selectedId : st.nodes[0].id)}">+ 新建端口映射</button>
      ` : ''}
    </div>
  </div>

  ${pendingDesired.length ? `<div class="notice warn">有 <b>${pendingDesired.length}</b> 条常驻规则等待对应节点上线后自动恢复。</div>` : ''}

  <div class="dir-grid">
    <button class="dir-card" data-act="map-kind-toggle:socks" aria-pressed="${st.mapFilterKind === 'socks'}">
      <span class="xs">SOCKS5 / HTTP 代理</span>
      <span class="dir-count">${cntSocks}</span>
      <span class="xs">控制端入口 → 按请求目标转发</span>
    </button>
    <button class="dir-card" data-act="map-kind-toggle:forward" aria-pressed="${st.mapFilterKind === 'forward'}">
      <span class="xs">正向映射 (Forward)</span>
      <span class="dir-count">${cntFwd}</span>
      <span class="xs">控制端端口 → 节点内网服务</span>
    </button>
    <button class="dir-card" data-act="map-kind-toggle:backward" aria-pressed="${st.mapFilterKind === 'backward'}">
      <span class="xs">反向映射 (Backward)</span>
      <span class="dir-count">${cntBwd}</span>
      <span class="xs">节点侧端口 → 控制端服务</span>
    </button>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>活跃代理与映射</h2>
        <span class="xs">${list.length} / ${tunnels.length} 条</span>
        ${st.mapFilterNode !== 'all' ? `<span class="tag blue">节点：${esc(byId[st.mapFilterNode] ? ('#' + byId[st.mapFilterNode].numeric_id + ' ' + byId[st.mapFilterNode].hostname) : st.mapFilterNode)} <button class="btn link sm" data-act="map-node:all">清除</button></span>` : ''}
      </div>
      <div class="seg" data-seg="map-kind">
        ${[['all', '全部'], ['socks', '代理'], ['forward', '正向'], ['backward', '反向']].map(([k, l]) => `<button data-act="map-kind:${k}" aria-pressed="${st.mapFilterKind === k}">${l}</button>`).join('')}
      </div>
    </div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>所属节点</th><th>类型</th><th>入口 → 目标</th><th>生命周期</th><th class="num">连接</th><th class="num">上行 / 下行</th><th>操作</th></tr></thead>
        <tbody>
          ${list.length ? list.map((t) => {
            const nd = byId[t.node_id];
            const kLabel = t.kind === 'socks' ? 'SOCKS5 / HTTP' : t.kind === 'forward' ? '正向' : '反向';
            const cleanTarget = String(t.source_label || '').replace(/^控制端\s*|^节点侧监听\s*/, '').trim();
            const stopAct = t.kind === 'socks'
              ? `stop-socks:${t.node_id}`
              : t.kind === 'forward'
                ? `stop-fwd:${t.node_id}:${t.choice}`
                : `stop-bwd:${t.node_id}:${t.choice}`;
            const armKey = t.kind === 'socks' ? stopAct : `${stopAct}|${cleanTarget}`;
            const armed = st.armedAct === armKey;
            const liveRem = t.expires_at_ms
              ? Math.max(0, Math.floor((Number(t.expires_at_ms) - Date.now()) / 1000))
              : t.remaining_secs;
            const ttlBadge = t.expires_at_ms
              ? `<span class="tag warn" data-ttl-exp="${esc(t.expires_at_ms)}" title="到期时间：${esc(h.fmtTime(t.expires_at_ms))}">限时 · 剩 ${esc(fmtTtl(liveRem))}</span>`
              : (t.desired_rule_id && canManage
                  ? `<button class="tag-toggle ${t.auto_restore ? 'ok' : ''}" data-act="toggle-auto:${esc(t.desired_rule_id)}:${t.auto_restore ? '0' : '1'}" title="切换重启自动恢复">${t.auto_restore ? '常驻恢复' : '本次会话'}</button>`
                  : `<span class="xs">${t.auto_restore ? '常驻恢复' : '本次会话'}</span>`);
            return `<tr>
              <td><b>${esc(nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : t.node_id)}</b><div class="xs mono">${esc(t.node_id)}</div></td>
              <td><span class="tag ${t.kind === 'socks' ? 'blue' : ''}">${kLabel}</span></td>
              <td><span class="mono">${esc(t.source_label)}</span> → <span class="mono">${esc(t.target_label)}</span></td>
              <td>${ttlBadge}</td>
              <td class="num">${esc(t.active_conns)}</td>
              <td class="num">${t.tx_bytes !== null && t.tx_bytes !== undefined ? `${esc(h.fmtBytes(t.tx_bytes))} / ${esc(h.fmtBytes(t.rx_bytes))}` : '<span class="xs">—</span>'}</td>
              <td>
                <div class="row gap-sm">
                  <button class="btn link sm" data-act="snippet:${esc(t.kind)}:${esc(t.source_label)}">用法</button>
                  ${canManage ? `<button class="btn danger-outline sm ${armed ? 'armed' : ''}" data-act="${esc(stopAct)}" data-target="${esc(cleanTarget)}" data-label="停止" data-armed-label="再按确认停止">${armed ? '再按确认停止' : '停止'}</button>` : ''}
                </div>
              </td>
            </tr>`;
          }).join('') : `<tr><td colspan="7" class="center-cell sub">当前没有活跃代理或端口映射。</td></tr>`}
        </tbody>
      </table>
    </div>
  </section>

  ${poolsCard}
  ${tunCard}
  ${acctsCard}
  ${aclCard}
  ${allowCard}

  ${inactiveRows.length ? `<section class="card">
    <div class="card-head">
      <h2>扩展能力</h2>
      <span class="xs">按需启用，启用后自动展开管理面板</span>
    </div>
    <div class="addon-list">${inactiveRows.join('')}</div>
  </section>` : ''}`;
};
