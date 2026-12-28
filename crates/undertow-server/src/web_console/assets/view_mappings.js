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
  const showAllowBody = allow.enforced || (allow.items && allow.items.length > 0) || (allow.user_stats && allow.user_stats.length > 0) || st.showAllowGuide;
  const showAclBody = acl.enabled || !!acl.load_error || (acl.denied_count || 0) > 0 || (acl.allow_rules && acl.allow_rules.length > 0) || (acl.deny_rules && acl.deny_rules.length > 0);

  const fmtTtl = (secs) => {
    if (secs === null || secs === undefined) return '';
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
    return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
  };

  return `<div class="bar">
    <div>
      <h1>代理与端口映射</h1>
      <p class="sub mt-xs">单端口同时支持 SOCKS5 (TCP/UDP) 与 HTTP 代理；支持常驻自动恢复或限时自动关闭。</p>
    </div>
    <div class="row wrap">
      ${canManage && st.nodes.length ? `
        <button class="btn" data-act="open-pool-modal">+ 新建代理池</button>
        <button class="btn" data-act="open-socks-modal">+ 新建代理</button>
        <button class="btn primary" data-act="open-map-modal:${esc(st.selectedId && byId[st.selectedId] ? st.selectedId : st.nodes[0].id)}">+ 新建端口映射</button>
      ` : ''}
    </div>
  </div>

  ${pendingDesired.length ? `<div class="notice warn">有 <b>${pendingDesired.length}</b> 条常驻规则正在等待对应节点上线后自动恢复。</div>` : ''}

  <div class="dir-grid">
    <button class="dir-card" data-act="map-kind-toggle:socks" aria-pressed="${st.mapFilterKind === 'socks'}">
      <div class="bar"><span class="xs">SOCKS5 / HTTP 代理</span><span class="tag blue">${cntSocks} 条</span></div>
      <div class="arrow-line"><span>控制端端口</span><span class="arr"></span><span>按请求目标决定</span></div>
      <p class="xs">单端口自动识别 SOCKS5 (TCP/UDP) 与 HTTP 代理，密码加密保存、永不回显明文。</p>
    </button>
    <button class="dir-card" data-act="map-kind-toggle:forward" aria-pressed="${st.mapFilterKind === 'forward'}">
      <div class="bar"><span class="xs">正向映射 (Forward)</span><span class="tag blue">${cntFwd} 条</span></div>
      <div class="arrow-line"><span>控制端端口</span><span class="arr"></span><span>节点内网目标</span></div>
      <p class="xs">从控制端端口经目标节点访问其可达内网服务。</p>
    </button>
    <button class="dir-card" data-act="map-kind-toggle:backward" aria-pressed="${st.mapFilterKind === 'backward'}">
      <div class="bar"><span class="xs">反向映射 (Backward)</span><span class="tag blue">${cntBwd} 条</span></div>
      <div class="arrow-line"><span>节点侧端口</span><span class="arr"></span><span>控制端目标</span></div>
      <p class="xs">在节点端监听并回传至控制端内网服务。</p>
    </button>
  </div>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>活跃代理与映射 <span class="xs">显示 ${list.length} / 全部 ${tunnels.length} 条</span></h2>
        ${st.mapFilterNode !== 'all' ? `<span class="tag blue">筛选节点：${esc(byId[st.mapFilterNode] ? ('#' + byId[st.mapFilterNode].numeric_id + ' ' + byId[st.mapFilterNode].hostname) : st.mapFilterNode)} <button class="btn link sm" data-act="map-node:all">清除</button></span>` : ''}
      </div>
      <div class="seg" data-seg="map-kind">
        ${[['all', '全部'], ['socks', '代理'], ['forward', '正向'], ['backward', '反向']].map(([k, l]) => `<button data-act="map-kind:${k}" aria-pressed="${st.mapFilterKind === k}">${l}</button>`).join('')}
      </div>
    </div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>所属节点</th><th>类型</th><th>访问入口 → 目标服务</th><th>生命周期</th><th class="num">连接</th><th class="num">上行 / 下行</th><th>操作</th></tr></thead>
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
                  ? `<button class="tag-toggle ${t.auto_restore ? 'ok' : ''}" data-act="toggle-auto:${esc(t.desired_rule_id)}:${t.auto_restore ? '0' : '1'}" title="点击切换服务端重启后是否自动恢复">${t.auto_restore ? '⇄ 常驻 · 自动恢复' : '⇄ 仅本次会话'}</button>`
                  : `<span class="tag ${t.auto_restore ? 'ok' : ''}">${t.auto_restore ? '常驻 · 自动恢复' : '仅本次会话'}</span>`);
            return `<tr>
              <td><b>${esc(nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : t.node_id)}</b><div class="xs mono">${esc(t.node_id)}</div></td>
              <td><span class="tag ${t.kind === 'socks' ? 'blue' : ''}">${kLabel}</span></td>
              <td><span class="mono">${esc(t.source_label)}</span> → <span class="mono">${esc(t.target_label)}</span></td>
              <td>${ttlBadge}</td>
              <td class="num">${esc(t.active_conns)}</td>
              <td class="num">${t.tx_bytes !== null && t.tx_bytes !== undefined ? `${esc(h.fmtBytes(t.tx_bytes))} / ${esc(h.fmtBytes(t.rx_bytes))}` : '<span class="xs" title="反向映射暂不统计字节数">—</span>'}</td>
              <td>
                <div class="row gap-sm">
                  <button class="btn link sm" data-act="snippet:${esc(t.kind)}:${esc(t.source_label)}">用法</button>
                  ${canManage ? `<button class="btn danger-outline sm ${armed ? 'armed' : ''}" data-act="${esc(stopAct)}" data-target="${esc(cleanTarget)}" data-label="停止" data-armed-label="再按确认停止">${armed ? '再按确认停止' : '停止'}</button>` : ''}
                </div>
              </td>
            </tr>`;
          }).join('') : `<tr><td colspan="7" class="center-cell sub">当前筛选条件下没有活跃代理或映射。</td></tr>`}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>多节点代理池与智能分流</h2>
        <span class="tag ${pools.length ? 'blue' : ''}">${pools.length} 个代理池</span>
      </div>
      ${canManage && st.nodes.length ? `<button class="btn sm" data-act="open-pool-modal">+ 新建代理池</button>` : ''}
    </div>
    ${poolsLoadErr ? `<div class="card-body"><div class="notice red">${esc(poolsLoadErr)}</div></div>` : ''}
    ${pools.length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>名称 / 入口</th><th>调度策略</th><th>成员在线</th><th>分流规则 / 限流</th><th class="num">连接</th><th class="num">上行 / 下行</th><th>操作</th></tr></thead>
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
              <td><span class="tag blue">${esc(stratLabel(p.strategy))}</span>${p.auto_restore ? '<div class="xs">重启自动恢复</div>' : ''}</td>
              <td><span class="tag ${onlineCnt > 0 ? 'ok' : 'red'}">${onlineCnt} / ${totalCnt} 在线</span><div class="xs mono">${esc(memberNames)}</div></td>
              <td><span class="xs">${(p.rules || []).length ? `${(p.rules || []).length} 条规则` : '默认走池调度'} · 上限 ${esc(p.max_conns)} 连接 · ${esc(fmtRate(p.bandwidth_limit_bps))}</span></td>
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
    </div>` : `<div class="card-body"><p class="xs">将多个在线节点聚合为单一 SOCKS5 / HTTP 入口，支持按最低延迟、主备故障转移或轮询自动切换，并可按域名与 CIDR 分流与限速。</p></div>`}
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>TUN 虚拟网卡（L3 透明路由 · 节点免 root）</h2>
        <span class="tag ${tuns.length ? 'blue' : ''}">${tuns.length} 张网卡</span>
      </div>
      ${canAcl ? `<button class="btn sm" data-act="open-tun-modal">+ 创建 TUN 网卡</button>` : ''}
    </div>
    ${tuns.length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>虚拟网卡 / 地址</th><th>CIDR 子网路由表（最长前缀匹配）</th><th class="num">活跃 TCP / UDP</th><th class="num">收发流量</th><th>操作</th></tr></thead>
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
              : '<span class="xs">尚未添加目标网段路由</span>';
            return `<tr>
              <td><b>${esc(t.name)}</b><div class="xs mono">${esc(t.cidr)} · MTU ${esc(t.mtu)}${t.virtual_only ? ' · 虚拟测试态' : ''}</div></td>
              <td><div class="stack gap-xs">${routesHtml}</div></td>
              <td class="num">${esc(t.active_tcp)} / ${esc(t.active_udp)}${t.acl_denied ? `<div class="xs">ACL 拦截 ${esc(t.acl_denied)}</div>` : ''}</td>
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
    </div>` : `<div class="card-body"><p class="xs">在控制端创建虚拟 TUN 网卡并将目标内网 CIDR 路由至任意在线节点或代理池；控制端内置用户态 TCP/UDP 协议栈，节点端完全免 root 即可透明直连内网。</p></div>`}
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>多租户代理账号与配额治理</h2>
        <span class="tag ${acctRes.count ? 'blue' : ''}">${esc(acctRes.count || 0)} 个账号${acctRes.count ? ` · ${esc(acctRes.enabled_count || 0)} 个可用` : ''}</span>
        <span class="tag ${acctRes.require_auth ? 'ok' : ''}">${acctRes.require_auth ? '全局强制租户认证' : '兼容无认证入口'}</span>
      </div>
      ${canAcl ? `<div class="row wrap">
        ${acctRes.require_auth
          ? `<button class="btn sm ${st.armedAct === 'acct-policy:0' ? 'armed' : ''}" data-act="acct-policy:0" data-label="取消全局强制认证" data-armed-label="再按确认取消强制">${st.armedAct === 'acct-policy:0' ? '再按确认取消强制' : '取消全局强制认证'}</button>`
          : `<button class="btn sm" data-act="acct-policy:1">开启全局强制认证</button>`}
        <button class="btn sm primary" data-act="open-account-modal">+ 新建租户账号</button>
      </div>` : ''}
    </div>
    ${acctRes.load_error ? `<div class="card-body"><div class="notice red">${esc(acctRes.load_error)}</div></div>` : ''}
    ${acctRes.scope === 'full' && (acctRes.items || []).length ? `<div class="table-wrap">
      <table class="table">
        <thead><tr><th>租户账号 / 备注</th><th>状态 / 有效期</th><th>流量配额 (上行 + 下行)</th><th>并发 / 限速</th><th>授权范围</th>${canAcl ? '<th>操作</th>' : ''}</tr></thead>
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
                  ? '<span class="tag red">配额已耗尽</span>'
                  : '<span class="tag ok">正常可用</span>';
            const delAct = 'acct-del:' + a.id;
            const delArmed = st.armedAct === delAct;
            const scopeParts = [];
            if ((a.allowed_nodes || []).length) scopeParts.push(`节点/池 ${a.allowed_nodes.length} 个`);
            if ((a.allowed_cidrs || []).length) scopeParts.push(`CIDR ${a.allowed_cidrs.join(', ')}`);
            return `<tr>
              <td><b>${esc(a.username)}</b>${a.note ? `<div class="xs">${esc(a.note)}</div>` : ''}</td>
              <td>${statusTag}<div class="xs">${esc(fmtDate(a.expires_at_ms))}</div></td>
              <td>
                <div class="mono xs">${esc(h.fmtBytes(used))}${quota > 0 ? ` / ${esc(h.fmtBytes(quota))} (${pct}%)` : ' · 不限配额'}</div>
                ${quota > 0 ? `<svg class="quota-svg" viewBox="0 0 100 6" aria-hidden="true"><rect class="quota-track" x="0" y="0" width="100" height="6" rx="3"/><rect class="quota-fill ${barCls}" x="0" y="0" width="${pct}" height="6" rx="3"/></svg>` : ''}
              </td>
              <td><div class="mono xs">${esc(a.active_conns)} / ${esc(a.max_conns)} 连接</div><div class="xs">${esc(fmtRate(a.bandwidth_limit_bps))}${a.denied_conns ? ` · 拒 ${esc(a.denied_conns)}` : ''}</div></td>
              <td><span class="xs">${scopeParts.length ? esc(scopeParts.join(' · ')) : '全部节点与目标'}</span></td>
              ${canAcl ? `<td><div class="row gap-sm">
                <button class="btn link sm" data-act="acct-reset:${esc(a.id)}">清零流量</button>
                <button class="btn sm" data-act="acct-toggle:${esc(a.id)}:${a.enabled ? '0' : '1'}">${a.enabled ? '停用' : '启用'}</button>
                <button class="btn danger-outline sm ${delArmed ? 'armed' : ''}" data-act="${esc(delAct)}" data-label="删除" data-armed-label="再按确认删除">${delArmed ? '再按确认删除' : '删除'}</button>
              </div></td>` : ''}
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>` : `<div class="card-body"><p class="xs">${acctRes.scope === 'summary_only' && acctRes.count ? `当前共有 ${esc(acctRes.count)} 个多租户代理账号（其中 ${esc(acctRes.enabled_count || 0)} 个可用）；详细账号列表与管理仅对具名管理员可见。` : '为团队成员或外部业务分配独立的 SOCKS5 / HTTP 代理凭据（PBKDF2 加密保存，绝不回显明文），按账号限制并发、带宽、总流量配额、有效期与允许访问的节点/网段。'}</p></div>`}
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>代理目标出口 ACL（SSRF 防护）</h2>
        <span class="tag ${acl.load_error ? 'red' : acl.enabled ? 'ok' : ''}">${acl.load_error ? '加载异常 · 已故障封闭拦截' : acl.enabled ? '已开启拦截' : '已关闭（当前放行）'}</span>
        ${acl.denied_count ? `<span class="tag warn" title="历史累计拦截次数">累计拦截 ${esc(acl.denied_count)} 次</span>` : ''}
      </div>
      ${canAcl ? `<button class="btn sm" data-act="open-acl-modal">${acl.enabled ? '编辑策略' : '配置并启用'}</button>` : ''}
    </div>
    ${showAclBody ? `<div class="card-body stack">
      ${acl.load_error ? `<div class="notice red">${esc(acl.load_error)}</div>` : ''}
      <div class="row wrap gap-sm">
        <span class="tag ${acl.enabled && acl.block_cloud_metadata ? 'ok' : ''}">云元数据 (169.254.169.254)：${acl.block_cloud_metadata ? (acl.enabled ? '拦截中' : '已配置（未生效）') : '放行'}</span>
        <span class="tag ${acl.enabled && acl.block_loopback ? 'ok' : ''}">回环 (127.0.0.1 / ::1)：${acl.block_loopback ? (acl.enabled ? '拦截中' : '已配置（未生效）') : '放行'}</span>
        ${acl.block_private_lan ? `<span class="tag ${acl.enabled ? 'warn' : ''}">私网段：${acl.enabled ? '拦截中' : '已配置（未生效）'}</span>` : ''}
        ${(acl.allow_rules || []).length ? `<span class="tag ${acl.enabled ? 'blue' : ''}">仅允许：${esc(acl.allow_rules.join(', '))}${acl.enabled ? '' : '（未生效）'}</span>` : ''}
        ${(acl.deny_rules || []).length ? `<span class="tag ${acl.enabled ? 'red' : ''}">禁止：${esc(acl.deny_rules.join(', '))}${acl.enabled ? '' : '（未生效）'}</span>` : ''}
      </div>
      <p class="xs">说明：对 IP 字面量由控制端实时判定，域名按名称规则匹配（若需限制解析后 IP 请配合节点 <code>--sandbox</code>）；仅对新建连接生效，不中断既有连接。</p>
    </div>` : ''}
  </section>

  <section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>入口动态 IP 白名单与估算流量（API Key 敲门）</h2>
        <span class="tag ${allow.enforced ? 'ok' : ''}">${allow.enforced ? '已开启入口拦截' : '默认关闭（未拦截）'}</span>
        ${allow.count ? `<span class="tag blue">已加白 ${esc(allow.count)} 个 IP</span>` : ''}
      </div>
      <div class="row wrap">
        ${!showAllowBody ? `<button class="btn ghost sm" data-act="toggle-allow-guide">展开敲门用法</button>` : (!allow.enforced && !(allow.items || []).length && !(allow.user_stats || []).length ? `<button class="btn ghost sm" data-act="toggle-allow-guide">收起</button>` : '')}
        ${canAcl ? (allow.enforced
          ? `<button class="btn sm ${st.armedAct === 'allowlist-policy:0' ? 'armed' : ''}" data-act="allowlist-policy:0" data-label="关闭入口加白" data-armed-label="再按确认关闭加白">${st.armedAct === 'allowlist-policy:0' ? '再按确认关闭加白' : '关闭入口加白'}</button>`
          : `<button class="btn sm" data-act="allowlist-policy:1">开启入口加白</button>`) : ''}
      </div>
    </div>
    ${showAllowBody ? `<div class="card-body stack">
      <p class="xs">仅作用于控制端入口的代理与正向映射端口（兼容 OpenResty）。使用独立的代理 API Key（默认初始化位于 <code>&lt;账号&gt;_proxy.key</code>，服务端仅存其 SHA-256 摘要）敲门后自动放行：</p>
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
            }).join('') : `<tr><td colspan="${canManage ? 4 : 3}" class="center-cell sub">${h.hasCap('audit_detail') ? '暂无活跃白名单 IP（敲门后自动出现）。' : '当前共有 ' + esc(allow.count) + ' 个活跃白名单 IP。'}</td></tr>`}
          </tbody>
        </table>
      </div>
      ${(allow.user_stats || []).length ? `<div class="stack">
        <p class="xs">按加白来源 IP 归因的 TCP 流量估算（仅供观测参考；共享 NAT 下归属最近敲门者，不含 UDP 流量）：</p>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>归因操作员</th><th>最近来源 IP</th><th class="num">在线 IP</th><th class="num">活跃 / 总连接</th><th class="num">估算 TCP 上行 / 下行</th></tr></thead>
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
        </div>
      </div>` : ''}
    </div>` : ''}
  </section>`;
};
