'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.topology = function (st, h) {
  const esc = h.esc;
  const nodes = st.nodes || [];
  const fleet = (st.snapshot && st.snapshot.fleet) || {};
  const canManage = h.hasCap('tunnels_write');
  const canMemo = h.hasCap('memo_write');
  const canAdmin = h.hasCap('fleet_admin');
  const canShutdown = h.hasCap('node_shutdown');
  const canRevoke = h.hasCap('node_revoke');
  const canExec = h.hasCap('web_terminal');

  if (!nodes.length) {
    return `<section class="card"><div class="empty">
      <span class="tag blue">当前无在线节点 · 服务端监听就绪</span>
      <h1>欢迎使用 Undertow，三步接入第一台节点</h1>
      <p class="sub">服务端根指纹 <code>${esc(h.shortFp(fleet.server_pubkey || ''))}</code> · 认证策略：${fleet.require_cert ? '强制 V3 证书' : '兼容 PSK + V3 证书'}。</p>
      <div class="row mt-sm">
        ${canAdmin
          ? `<button class="btn primary" data-act="open-onboard">+ 添加第一个节点</button>`
          : `<button class="btn" disabled>需具名 admin 签发节点接入凭证</button>`}
        <button class="btn" data-act="refresh">立即刷新状态</button>
      </div>
    </div></section>`;
  }

  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const depthOf = (n) => {
    let d = 1;
    let cur = n;
    const seen = new Set([n.id]);
    while (cur && cur.parent_id && byId[cur.parent_id] && !seen.has(cur.parent_id) && d < 6) {
      seen.add(cur.parent_id);
      cur = byId[cur.parent_id];
      d += 1;
    }
    return d;
  };
  const q = (st.search || '').trim().toLowerCase();
  const filtered = nodes.filter((n) => !q || n.id.toLowerCase().includes(q) || (n.hostname || '').toLowerCase().includes(q) || (n.memo || '').toLowerCase().includes(q) || (n.ip || '').toLowerCase().includes(q));
  const sel = (st.selectedId && byId[st.selectedId]) ? byId[st.selectedId] : (st.selectedId === 'ctrl' ? null : nodes[0]);
  if (!st.selectedId && nodes[0]) st.selectedId = nodes[0].id;

  const tiers = [[], [], []];
  for (const n of filtered) {
    const idx = Math.min(2, Math.max(0, depthOf(n) - 1));
    tiers[idx].push(n);
  }

  const graphHtml = `<div class="canvas-wrap"><div class="tier-board" id="ut-board">
    <svg class="wires" id="ut-wires" aria-hidden="true"></svg>
    <div class="tier-col">
      <div class="tier-hdr">控制服务器</div>
      <button class="node-card center" data-node="ctrl" data-act="select:ctrl" aria-pressed="${st.selectedId === 'ctrl'}">
        <span class="node-name">控制中心</span>
        <span class="xs mono">${esc(fleet.listen_addr || '本地控制服务')}</span>
        <span class="xs">${(st.snapshot && st.snapshot.roots ? st.snapshot.roots.length : 0)} 条根链路</span>
      </button>
    </div>
    ${['第 1 级 · 入口', '第 2 级 · 中继', '第 3+ 级 · 终端'].map((title, idx) => `<div class="tier-col">
      <div class="tier-hdr">${title}</div>
      ${tiers[idx].map((n) => `<button class="node-card" data-node="${esc(n.id)}" data-parent="${esc(n.parent_id || 'ctrl')}" data-act="select:${esc(n.id)}" aria-pressed="${st.selectedId === n.id}">
        <div class="bar gap-sm">
          <span class="node-name">#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</span>
          <span class="dot on">在线</span>
        </div>
        <div class="row wrap gap-sm">
          <span class="tag ${n.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${n.auth_mode === 'v3_cert' ? 'V3 证书' : '兼容 PSK'}</span>
          ${n.e2e_ready ? '<span class="tag blue">E2E</span>' : ''}
        </div>
        <span class="xs">${esc(n.memo || (n.user ? (n.user + '@' + n.ip) : n.ip))}</span>
      </button>`).join('')}
    </div>`).join('')}
  </div></div>`;

  const listHtml = `<div class="tree">
    <button class="tree-row" data-act="select:ctrl" aria-pressed="${st.selectedId === 'ctrl'}">
      <span class="tree-indent lvl-0"><b>控制中心</b><span class="xs">${esc(fleet.listen_addr || '')}</span></span>
      <span class="tag blue">本机</span><span class="xs mono">${esc(h.shortFp(fleet.server_pubkey || '').slice(0, 19))}</span><span class="dot on">运行中</span>
    </button>
    ${filtered.map((n) => {
      const lv = Math.min(5, depthOf(n));
      return `<button class="tree-row" data-act="select:${esc(n.id)}" aria-pressed="${st.selectedId === n.id}">
        <span class="tree-indent lvl-${lv}"><b>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</b>${n.memo ? `<span class="xs">· ${esc(n.memo)}</span>` : ''}</span>
        <span class="tag ${n.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${n.auth_mode === 'v3_cert' ? 'V3 证书' : '兼容 PSK'}</span>
        <span class="xs mono">${esc(n.ip)}</span>
        <span class="dot on">在线</span>
      </button>`;
    }).join('')}
  </div>`;

  let drawer = '';
  if (st.drawerOpen) {
    if (!sel || st.selectedId === 'ctrl') {
      drawer = `<aside class="card">
        <div class="drawer-sec">
          <div class="bar"><h2>控制中心</h2><button class="btn ghost sm" data-act="drawer:close">关闭</button></div>
          <dl class="kv">
            <dt>监听地址</dt><dd class="mono">${esc(fleet.listen_addr || '主动连接模式')}</dd>
            <dt>底层协议</dt><dd>${esc((fleet.wire_mode || 'raw').toUpperCase())}${fleet.tls_enable ? ' + TLS' : ''}</dd>
            <dt>认证策略</dt><dd>${fleet.require_cert ? '强制 V3 证书' : '兼容 PSK'}</dd>
            <dt>根指纹</dt><dd class="mono">${esc(h.shortFp(fleet.server_pubkey || ''))}</dd>
          </dl>
        </div>
        <div class="drawer-sec">
          <div class="notice">点击左侧任意在线节点，可就地改备注、一键开 SOCKS5、建双向映射、级联下级或吊销身份。</div>
        </div>
      </aside>`;
    } else {
      const nTunnels = (st.tunnels || []).filter((t) => t.node_id === sel.id);
      const exSocks = nTunnels.find((t) => t.kind === 'socks');
      const nJobs = (st.jobs || []).filter((j) => j.node_id === sel.id);
      drawer = `<aside class="card">
        <div class="drawer-sec">
          <div class="bar">
            <div><h2>#${esc(sel.numeric_id)} ${esc(sel.hostname || sel.id)}</h2><p class="xs mono">UUID: ${esc(sel.id)}</p></div>
            <button class="btn ghost sm" data-act="drawer:close">关闭</button>
          </div>
          <div class="row wrap gap-sm">
            <span class="dot on">在线</span>
            <span class="tag ${sel.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${sel.auth_mode === 'v3_cert' ? 'V3 证书' : '兼容 PSK'}</span>
            ${sel.e2e_ready ? '<span class="tag blue">E2E 已建立</span>' : '<span class="tag warn">E2E 协商中</span>'}
          </div>
          <div>
            <div class="bar">
              <span class="xs">备注 <span class="mono">${esc(sel.memo_etag)}</span></span>
              ${canMemo && !st.editingMemo ? `<button class="btn link sm" data-act="memo:edit">编辑</button>` : ''}
            </div>
            ${st.editingMemo ? `<div class="row gap-sm mt-xs">
              <input id="memo-input" class="input" value="${esc(st.memoDraft)}" placeholder="输入备注，Enter 保存，Esc 取消">
              <button class="btn primary sm" data-act="memo:save">保存</button>
              <button class="btn sm" data-act="memo:cancel">取消</button>
            </div>` : `<div class="mt-xs">${esc(sel.memo || '暂无备注')}</div>`}
          </div>
        </div>

        <div class="drawer-sec">
          <div class="bar"><h3>快捷操作</h3>${!canManage ? '<span class="tag">只读</span>' : ''}</div>
          ${canManage ? `<div class="quick-grid">
            <button class="btn ${exSocks ? '' : 'primary'}" data-act="quick-socks:${esc(sel.id)}">${exSocks ? '查看 SOCKS5' : '一键开 SOCKS5'}</button>
            <button class="btn" data-act="open-map-modal:${esc(sel.id)}">新建端口映射</button>
            <button class="btn" data-act="open-cascade:${esc(sel.id)}">级联下级节点</button>
            ${canExec
              ? `<button class="btn" data-act="open-term:${esc(sel.id)}">打开独立终端</button>`
              : `<button class="btn" disabled title="需 --web-allow-exec 且仅限具名 admin">终端（未授权）</button>`}
          </div>` : `<p class="xs">当前身份无管理写入权限。管理操作需启用 <code>--web-manage</code> 并使用 <code>operators.toml</code> 具名账号登录。</p>`}
          ${exSocks ? `<div class="notice ok mt-xs">SOCKS5 运行中：<code>${esc(exSocks.source_label)}</code></div>` : ''}
        </div>

        <div class="drawer-sec">
          <h3>关联记录</h3>
          <div class="bar"><span class="sub">代理与映射 <b>${nTunnels.length}</b> 条</span><button class="btn link sm" data-act="jump-maps:${esc(sel.id)}">管理 →</button></div>
          <div class="bar"><span class="sub">文件任务 <b>${nJobs.length}</b> 个</span><button class="btn link sm" data-act="jump-files:${esc(sel.id)}">查看 →</button></div>
        </div>

        <div class="drawer-sec">
          <h3>设备身份与安全</h3>
          <dl class="kv">
            <dt>用户@主机</dt><dd class="mono">${esc(sel.user)}@${esc(sel.hostname)}</dd>
            <dt>节点 IP</dt><dd class="mono">${esc(sel.ip)}</dd>
            <dt>公钥指纹</dt><dd class="mono">${esc(sel.pubkey_fingerprint || '未上报')}</dd>
            <dt>证书序号</dt><dd class="mono">${esc(sel.cert_serial || '无（兼容 PSK）')}</dd>
            <dt>下级设备</dt><dd>${esc(sel.descendants_count)} 台</dd>
            <dt>交互会话</dt><dd>${sel.session_busy ? '<span class="tag warn">已被占用</span>' : '空闲'}</dd>
          </dl>
          ${(canShutdown || canRevoke) ? `<div class="row mt-xs">
            <button class="btn sm flex-1" data-act="open-shutdown:${esc(sel.id)}" ${canShutdown ? '' : 'disabled'}>优雅下线</button>
            <button class="btn danger-outline sm flex-1" data-act="open-revoke:${esc(sel.id)}" ${canRevoke ? '' : 'disabled'}>吊销身份</button>
          </div>` : `<p class="xs">优雅下线与身份吊销仅限具名 <b>admin</b>。</p>`}
        </div>
      </aside>`;
    }
  }

  return `<div class="bar">
    <div>
      <h1>网络拓扑</h1>
      <div class="row wrap mt-xs">
        <span class="sub">在线 <b>${nodes.length}</b> 台</span>
        <span class="xs">· 根链路 ${(st.snapshot && st.snapshot.roots ? st.snapshot.roots.length : 0)} 条</span>
      </div>
    </div>
    <div class="row wrap">
      ${canAdmin ? `<button class="btn primary" data-act="open-onboard">+ 添加节点</button>` : ''}
      <button class="btn" data-act="refresh">刷新</button>
    </div>
  </div>
  <div class="topo-split ${st.drawerOpen ? '' : 'no-drawer'}">
    <section class="card">
      <div class="card-head">
        <div class="row search-box">
          <input id="topo-search" class="input" value="${esc(st.search)}" placeholder="搜索主机、IP、UUID 或备注…" aria-label="搜索节点">
        </div>
        <div class="row">
          <div class="seg">
            <button data-act="topo-view:graph" aria-pressed="${st.topoView === 'graph'}">拓扑图</button>
            <button data-act="topo-view:list" aria-pressed="${st.topoView === 'list'}">紧凑树</button>
          </div>
          ${!st.drawerOpen ? `<button class="btn sm" data-act="drawer:open">展开详情</button>` : ''}
        </div>
      </div>
      ${st.topoView === 'graph' ? graphHtml : listHtml}
    </section>
    ${drawer}
  </div>`;
};
