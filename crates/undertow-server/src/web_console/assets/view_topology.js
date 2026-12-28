'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.topology = function (st, h) {
  const esc = h.esc;
  const nodes = st.nodes || [];
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const listeners = snap.listeners || [];
  const dials = snap.active_dials || [];
  const listenersCount = snap.listeners_count !== undefined ? snap.listeners_count : listeners.length;
  const dialsCount = snap.active_dials_count !== undefined ? snap.active_dials_count : dials.length;
  const canListeners = h.hasCap('listeners_admin');
  const canEnroll = h.hasCap('enroll_admin');
  const isViewerRedacted = !listeners.length && !dials.length && (listenersCount > 0 || dialsCount > 0);

  const listenersCard = `<section class="card">
    <div class="card-head">
      <div class="row wrap">
        <h2>监听与接入</h2>
        <span class="xs">${esc(listenersCount)} 个监听${dialsCount ? ` · ${esc(dialsCount)} 条主动外连` : ''}</span>
      </div>
      ${canListeners ? `<div class="row wrap">
        <button class="btn sm" data-act="open-add-listener">+ 新增监听</button>
        <button class="btn sm" data-act="open-add-dial">+ 主动连入</button>
      </div>` : ''}
    </div>
    ${snap.listeners_load_error ? `<div class="card-body"><div class="notice red">${esc(snap.listeners_load_error)}</div></div>` : ''}
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>名称</th><th>监听或目标地址</th><th>传输协议</th><th>重启策略</th>${canListeners ? '<th>操作</th>' : ''}</tr></thead>
        <tbody>
          ${listeners.map((l) => `<tr>
            <td><b>${esc(l.name)}</b></td>
            <td class="mono">${esc(l.local_addr)}</td>
            <td><span class="tag blue">${esc(l.protocol.toUpperCase())}${l.tls_enable && l.protocol !== 'wss' && l.protocol !== 'grpcs' && l.protocol !== 'quic' ? ' + TLS' : ''}</span>${l.wire_profile ? ` <span class="tag ok">隐蔽 · ${esc(String(l.wire_profile.auth_kind || 'cookie').toUpperCase())}</span>${(l.wire_profile.padding && ((l.wire_profile.padding.buckets && l.wire_profile.padding.buckets.length) || l.wire_profile.padding.max_pad > 0)) ? ' <span class="tag">Padding</span>' : ''}` : ''}${l.ws_path ? ` <span class="xs mono">${esc(l.ws_path)}</span>` : ''}</td>
            <td><span class="xs">${l.auto_restore ? '重启自动恢复' : '仅本次会话'}</span></td>
            ${canListeners ? `<td>${l.is_primary ? '<span class="xs">主配置</span>' : `<button class="btn danger-outline sm ${st.armedAct === ('del-listener:' + l.id) ? 'armed' : ''}" data-act="del-listener:${esc(l.id)}" data-label="停止" data-armed-label="再按确认停止">${st.armedAct === ('del-listener:' + l.id) ? '再按确认停止' : '停止'}</button>`}</td>` : ''}
          </tr>`).join('')}
          ${dials.map((d) => `<tr>
            <td><b>主动外连</b></td>
            <td class="mono">${esc(d.target_addr)}</td>
            <td><span class="tag blue">${esc(d.protocol.toUpperCase())}${d.tls_enable && d.protocol !== 'wss' && d.protocol !== 'grpcs' && d.protocol !== 'quic' ? ' + TLS' : ''}</span></td>
            <td><span class="xs">${d.auto_restore ? '重启自动重连' : '仅本次会话'}</span></td>
            ${canListeners ? `<td><button class="btn danger-outline sm ${st.armedAct === ('del-dial:' + d.id) ? 'armed' : ''}" data-act="del-dial:${esc(d.id)}" data-label="断开" data-armed-label="再按确认断开">${st.armedAct === ('del-dial:' + d.id) ? '再按确认断开' : '断开'}</button></td>` : ''}
          </tr>`).join('')}
          ${isViewerRedacted
            ? `<tr><td colspan="${canListeners ? 5 : 4}" class="center-cell sub">已开 ${esc(listenersCount)} 个监听、${esc(dialsCount)} 条主动外连（具体地址仅管理员可见）。</td></tr>`
            : (!listeners.length && !dials.length)
              ? `<tr><td colspan="${canListeners ? 5 : 4}" class="center-cell sub">${canListeners ? '尚未开启节点监听端口，点击右上角「+ 新增监听」即可免重启开启。' : '当前控制端处于待命模式，尚未开启节点监听。'}</td></tr>`
              : ''}
        </tbody>
      </table>
    </div>
  </section>`;

  if (!nodes.length) {
    const emptyDesc = canListeners || canEnroll
      ? (listenersCount ? '点击「+ 添加节点」生成一键配置文件，节点上线后将自动出现在拓扑中。' : '先点「+ 新增监听端口」打开入口，再点「+ 添加节点」生成节点配置文件。')
      : '当前尚无在线节点，等待管理员接入节点后将自动实时显示。';
    const offlineMemoCard = st.editingMemo ? `<section class="card"><div class="card-body stack">
      <div class="notice warn">编辑备注期间节点（<code>${esc(st.memoBaseNodeId || st.selectedId)}</code>）已离线，下方保留你的未保存草稿：</div>
      <div class="code-wrap"><div class="pre">${esc(st.memoDraft || '（空）')}</div><button class="copy-btn" data-copy="${esc(st.memoDraft || '')}">复制草稿</button></div>
      <div class="row"><button class="btn sm" data-act="memo:cancel">放弃草稿并解锁导航</button></div>
    </div></section>` : '';
    return `${offlineMemoCard}<section class="card"><div class="empty">
      <span class="tag blue">当前无在线节点 · 已开 ${esc(listenersCount)} 个监听</span>
      <h1>${canListeners || canEnroll ? '准备接入第一台节点' : '当前暂无在线节点'}</h1>
      <p class="sub">${emptyDesc}</p>
      <div class="row wrap mt-sm">
        ${canListeners && !listenersCount ? `<button class="btn primary" data-act="open-add-listener">+ 新增监听端口</button>` : ''}
        ${canEnroll ? `<button class="btn ${listenersCount ? 'primary' : ''}" data-act="open-onboard">+ 添加节点</button>` : ''}
        <button class="btn" data-act="refresh">刷新</button>
      </div>
    </div></section>${listenersCard}`;
  }

  const bodyHtml = window.UTViews.topologyBody(st, h);
  const drawerHtml = st.drawerOpen ? window.UTViews.topologyDrawer(st, h) : '';

  return `<div class="page-head">
    <div>
      <h1>网络拓扑</h1>
      <p class="sub mt-xs">在线 <b>${nodes.length}</b> 台 · 根链路 ${(snap.roots ? snap.roots.length : 0)} 条 · 监听 ${esc(listenersCount)} 个</p>
    </div>
    <div class="row wrap">
      <button class="btn" data-act="refresh">刷新</button>
      ${canEnroll ? `<button class="btn primary" data-act="open-onboard">+ 添加节点</button>` : ''}
    </div>
  </div>
  <div class="topo-split ${st.drawerOpen ? '' : 'no-drawer'}" id="ut-topo-split">
    <section class="card">
      <div class="card-head">
        <div class="row search-box">
          <input id="topo-search" class="input" value="${esc(st.search)}" placeholder="搜索主机、IP、UUID 或备注…" aria-label="搜索节点">
        </div>
        <div class="row">
          <div class="seg" data-seg="topo-view">
            <button data-act="topo-view:graph" aria-pressed="${st.topoView === 'graph'}">拓扑图</button>
            <button data-act="topo-view:list" aria-pressed="${st.topoView === 'list'}">紧凑树</button>
          </div>
          <button class="btn sm ${st.drawerOpen ? 'is-hidden' : ''}" id="ut-drawer-open-btn" data-act="drawer:open">展开详情</button>
        </div>
      </div>
      <div id="ut-topo-body">${bodyHtml}</div>
    </section>
    <div class="splitter" id="ut-splitter" tabindex="0" role="separator" aria-orientation="vertical" aria-controls="ut-drawer-slot" aria-valuemin="300" aria-valuemax="540" aria-valuenow="376" aria-valuetext="376 像素" aria-label="拖拽调整详情面板宽度" title="拖拽调整宽度（双击或按 Home 复位）"></div>
    <div class="drawer-slot" id="ut-drawer-slot">${drawerHtml}</div>
  </div>
  ${listenersCard}`;
};

window.UTViews.topologyBody = function (st, h) {
  const esc = h.esc;
  const nodes = st.nodes || [];
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const listeners = snap.listeners || [];
  const listenersCount = snap.listeners_count !== undefined ? snap.listeners_count : listeners.length;
  const rttTag = (ms) => {
    if (ms === null || ms === undefined) return '';
    const cls = ms < 60 ? 'ok' : ms < 200 ? 'warn' : 'red';
    return `<span class="tag ${cls}" title="心跳实测往返延迟">${esc(ms)} ms</span>`;
  };
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const depthCache = {};
  const depthOf = (n) => {
    if (depthCache[n.id]) return depthCache[n.id];
    let d = 1;
    let cur = n;
    const seen = new Set([n.id]);
    while (cur && cur.parent_id && byId[cur.parent_id] && !seen.has(cur.parent_id) && d < 6) {
      seen.add(cur.parent_id);
      cur = byId[cur.parent_id];
      d += 1;
    }
    depthCache[n.id] = d;
    return d;
  };
  const q = (st.search || '').trim().toLowerCase();
  const filtered = nodes.filter((n) => !q || n.id.toLowerCase().includes(q) || (n.hostname || '').toLowerCase().includes(q) || (n.memo || '').toLowerCase().includes(q) || (n.ip || '').toLowerCase().includes(q) || (n.os || '').toLowerCase().includes(q) || (n.lan_ips || []).some((ip) => ip.toLowerCase().includes(q)));
  if (!st.selectedId && nodes[0]) st.selectedId = nodes[0].id;

  const tiers = [[], [], []];
  for (const n of filtered) {
    const idx = Math.min(2, Math.max(0, depthOf(n) - 1));
    tiers[idx].push(n);
  }

  if (st.topoView === 'list') {
    return `<div class="tree">
      <button class="tree-row" data-act="select:ctrl" aria-pressed="${st.selectedId === 'ctrl'}">
        <span class="tree-indent lvl-0"><b>控制中心</b><span class="xs">${esc(listenersCount)} 个监听</span></span>
        <span class="tag blue">本机</span><span class="xs mono">${esc(h.shortFp(fleet.server_pubkey || '').slice(0, 19))}</span><span class="dot on">运行中</span>
      </button>
      ${filtered.length ? filtered.map((n) => {
        const lv = Math.min(5, depthOf(n));
        return `<button class="tree-row" data-act="select:${esc(n.id)}" aria-pressed="${st.selectedId === n.id}">
          <span class="tree-indent lvl-${lv}"><b>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</b>${n.memo ? `<span class="xs">· ${esc(n.memo)}</span>` : ''}</span>
          <span class="row gap-sm"><span class="tag ${n.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${n.auth_mode === 'v3_cert' ? 'V3 证书' : '兼容 PSK'}</span>${rttTag(n.rtt_ms)}</span>
          <span class="xs mono">${esc(n.ip)}</span>
          <span class="dot on">在线</span>
        </button>`;
      }).join('') : `<div class="center-cell sub">没有匹配「${esc(st.search)}」的节点。</div>`}
    </div>`;
  }

  if (q && !filtered.length) {
    return `<div class="center-cell sub">没有匹配「${esc(st.search)}」的在线节点。</div>`;
  }

  return `<div class="canvas-wrap"><div class="tier-board" id="ut-board">
    <svg class="wires" id="ut-wires" aria-hidden="true"></svg>
    <div class="tier-col">
      <div class="tier-hdr">控制端</div>
      <button class="node-card center" data-node="ctrl" data-act="select:ctrl" aria-pressed="${st.selectedId === 'ctrl'}">
        <span class="node-name">控制中心</span>
        <span class="xs mono">${esc(listeners.length ? listeners[0].local_addr : (fleet.listen_addr || (listenersCount ? (listenersCount + ' 个监听') : '待命模式')))}</span>
        <span class="xs">${esc(listenersCount)} 个监听 · ${(snap.roots ? snap.roots.length : 0)} 条根链路</span>
      </button>
    </div>
    ${['第 1 跳 · 入口', '第 2 跳 · 中继', '第 3+ 跳 · 终端'].map((title, idx) => `<div class="tier-col">
      <div class="tier-hdr">${title}</div>
      ${tiers[idx].map((n) => `<button class="node-card" data-node="${esc(n.id)}" data-parent="${esc(n.parent_id || 'ctrl')}" data-act="select:${esc(n.id)}" aria-pressed="${st.selectedId === n.id}">
        <div class="bar gap-sm">
          <span class="node-name">#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</span>
          <span class="dot on">在线</span>
        </div>
        <div class="row wrap gap-xs">
          <span class="tag ${n.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${n.auth_mode === 'v3_cert' ? 'V3 证书' : 'PSK'}</span>
          ${!n.e2e_ready ? '<span class="tag warn">协商中</span>' : ''}
          ${rttTag(n.rtt_ms)}
        </div>
        <span class="xs">${esc(n.memo || (n.user ? (n.user + '@' + n.ip) : n.ip))}</span>
      </button>`).join('')}
    </div>`).join('')}
  </div></div>`;
};

window.UTViews.topologyDrawer = function (st, h) {
  const esc = h.esc;
  const nodes = st.nodes || [];
  const snap = st.snapshot || {};
  const fleet = snap.fleet || {};
  const listeners = snap.listeners || [];
  const dials = snap.active_dials || [];
  const listenersCount = snap.listeners_count !== undefined ? snap.listeners_count : listeners.length;
  const dialsCount = snap.active_dials_count !== undefined ? snap.active_dials_count : dials.length;
  const isViewerRedacted = !listeners.length && !dials.length && (listenersCount > 0 || dialsCount > 0);
  const canManage = h.hasCap('tunnels_write');
  const canMemo = h.hasCap('memo_write');
  const canListeners = h.hasCap('listeners_admin');
  const canShutdown = h.hasCap('node_shutdown');
  const canRevoke = h.hasCap('node_revoke');
  const canExec = h.hasCap('web_terminal');
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const isSelectedOffline = !!(st.selectedId && st.selectedId !== 'ctrl' && !byId[st.selectedId]);
  const sel = st.selectedId === 'ctrl' ? null : (st.selectedId ? byId[st.selectedId] : nodes[0]);
  const rttTag = (ms) => {
    if (ms === null || ms === undefined) return '';
    const cls = ms < 60 ? 'ok' : ms < 200 ? 'warn' : 'red';
    return `<span class="tag ${cls}" title="心跳实测往返延迟">${esc(ms)} ms</span>`;
  };
  const activeProtoSummary = listeners.length
    ? [...new Set(listeners.map((l) => l.protocol.toUpperCase()))].join(' / ')
    : '';

  if (isSelectedOffline) {
    return `<aside class="card">
      <div class="drawer-sec">
        <div class="bar">
          <div><h2>节点已离线</h2><p class="xs mono">ID: ${esc(st.selectedId)}</p></div>
          <button class="btn ghost sm" data-act="drawer:close">收起</button>
        </div>
        <div class="notice warn">当前选中的节点已断开连接，为防误操作已隐藏节点控制按钮。请从左侧重新选择在线节点。</div>
        ${st.editingMemo ? `<div class="stack mt-xs">
          <span class="xs">未保存的备注草稿（节点离线无法提交）：</span>
          <div class="code-wrap"><div class="pre">${esc(st.memoDraft || '（空）')}</div><button class="copy-btn" data-copy="${esc(st.memoDraft || '')}">复制草稿</button></div>
          <button class="btn sm" data-act="memo:cancel">放弃草稿并解锁导航</button>
        </div>` : ''}
        ${nodes.length && !st.editingMemo ? `<button class="btn primary sm" data-act="select:${esc(nodes[0].id)}">切换到 #${esc(nodes[0].numeric_id)} ${esc(nodes[0].hostname || nodes[0].id)}</button>` : ''}
      </div>
    </aside>`;
  }

  if (!sel || st.selectedId === 'ctrl') {
    return `<aside class="card">
      <div class="drawer-sec">
        <div class="bar"><h2>控制中心</h2><button class="btn ghost sm" data-act="drawer:close">收起</button></div>
        <dl class="kv">
          <dt>已开监听器</dt><dd>${esc(listenersCount)} 个${activeProtoSummary ? (' · ' + esc(activeProtoSummary)) : (isViewerRedacted ? '（仅汇总）' : '（待命模式）')}</dd>
          ${dialsCount ? `<dt>主动连入</dt><dd>${esc(dialsCount)} 条</dd>` : ''}
          <dt>认证策略</dt><dd>${fleet.require_cert ? '强制 V3 证书' : '兼容 PSK'}</dd>
          <dt>根指纹</dt><dd class="mono">${esc(h.shortFp(fleet.server_pubkey || ''))} <button class="inline-copy" data-copy="${esc(fleet.server_pubkey || '')}">复制</button></dd>
        </dl>
        ${canListeners ? `<div class="row mt-xs">
          <button class="btn sm flex-1" data-act="open-add-listener">+ 新增监听</button>
          <button class="btn sm flex-1" data-act="open-add-dial">+ 主动连入</button>
        </div>` : ''}
      </div>
      <div class="drawer-sec">
        <p class="xs">${canManage ? '点击左侧任意在线节点以管理代理、端口映射或终端。' : '点击左侧在线节点查看链路详情。'}</p>
      </div>
    </aside>`;
  }

  const nTunnels = (st.tunnels || []).filter((t) => t.node_id === sel.id);
  const exSocks = nTunnels.find((t) => t.kind === 'socks');
  const nJobs = (st.jobs || []).filter((j) => j.node_id === sel.id);
  const nCascades = ((snap && snap.desired_cascades) || []).filter((c) => c.node_uuid === sel.id);
  const cascadeStatusLabel = (rs) => {
    const s = (rs && rs.state) || 'active';
    if (s === 'restored') return ['已自动恢复', 'ok'];
    if (s === 'restoring') return ['恢复中', 'blue'];
    if (s === 'waiting_node') return ['待回连', 'warn'];
    if (s === 'superseded') return ['已由他路接管', ''];
    if (s === 'failed') return ['恢复失败', 'red'];
    return ['常驻自愈', 'ok'];
  };
  return `<aside class="card">
    <div class="drawer-sec">
      <div class="bar">
        <div><h2>#${esc(sel.numeric_id)} ${esc(sel.hostname || sel.id)}</h2><p class="xs mono">ID: ${esc(sel.id)} <button class="inline-copy" data-copy="${esc(sel.id)}">复制</button></p></div>
        <button class="btn ghost sm" data-act="drawer:close">收起</button>
      </div>
      <div class="row wrap gap-sm">
        <span class="dot on">在线</span>
        <span class="tag ${sel.auth_mode === 'v3_cert' ? 'ok' : 'warn'}">${sel.auth_mode === 'v3_cert' ? 'V3 证书' : '兼容 PSK'}</span>
        ${sel.e2e_ready ? '<span class="tag blue">E2E 加密</span>' : '<span class="tag warn">E2E 协商中</span>'}
        ${rttTag(sel.rtt_ms)}
      </div>
      <div>
        <div class="bar">
          <span class="xs">备注</span>
          ${canMemo && !st.editingMemo ? `<button class="btn link sm" data-act="memo:edit">编辑</button>` : ''}
        </div>
        ${st.editingMemo ? `<div class="stack mt-xs">
          ${st.memoConflict ? `<div class="notice warn shake">备注已被他人更新为：<b>${esc(st.memoConflict.remoteText || '（空）')}</b>（${esc(st.memoConflict.remoteEtag)}）。你的草稿仍在下方，核对后可点击「覆盖保存」。</div>` : ''}
          <div class="row gap-sm">
            <input id="memo-input" class="input" value="${esc(st.memoDraft)}" placeholder="输入备注，Enter 保存，Esc 取消">
            <button class="btn primary sm" data-act="memo:save">${st.memoConflict ? '覆盖保存' : '保存'}</button>
            <button class="btn sm" data-act="memo:cancel">取消</button>
          </div>
        </div>` : `<div class="mt-xs">${esc(sel.memo || '暂无备注')}</div>`}
      </div>
    </div>

    ${canManage ? `<div class="drawer-sec">
      <h3>常用操作</h3>
      <div class="quick-grid">
        <button class="btn ${canExec ? 'span-2' : ''}" data-act="quick-socks:${esc(sel.id)}">${exSocks ? '管理代理' : '开启 SOCKS5 / HTTP 代理'}</button>
        <button class="btn" data-act="open-map-modal:${esc(sel.id)}">新建端口映射</button>
        <button class="btn" data-act="open-cascade:${esc(sel.id)}">级联下级节点</button>
        ${canExec ? `<button class="btn" data-act="open-term:${esc(sel.id)}:shell">Shell 终端</button>` : ''}
        ${canExec ? `<button class="btn" data-act="open-term:${esc(sel.id)}:ssh">SSH 终端</button>` : ''}
      </div>
      ${exSocks ? `<div class="notice ok mt-xs">代理运行中：<code>${esc(exSocks.source_label)}</code></div>` : ''}
    </div>` : ''}

    <div class="drawer-sec">
      <h3>关联记录</h3>
      <div class="bar"><span class="sub">代理与映射 <b>${nTunnels.length}</b> 条</span><button class="btn link sm" data-act="jump-maps:${esc(sel.id)}">${canManage ? '管理 →' : '查看 →'}</button></div>
      <div class="bar"><span class="sub">文件任务 <b>${nJobs.length}</b> 个</span><button class="btn link sm" data-act="jump-files:${esc(sel.id)}">查看 →</button></div>
    </div>

    ${nCascades.length ? `<div class="drawer-sec">
      <h3>常驻级联自愈（重启自动重放）</h3>
      <div class="stack">
        ${nCascades.map((c) => {
          const [stLabel, stCls] = cascadeStatusLabel(c.restore_status);
          const armKey = 'del-cascade:' + c.id;
          return `<div class="bar">
            <div>
              <span class="tag blue">${c.kind === 'listen' ? '监听下级' : '主动连入'}</span>
              <span class="mono xs">${esc(c.addr)}</span>
              <span class="tag ${stCls}">${esc(stLabel)}</span>
            </div>
            <div class="row gap-xs">
              <button class="btn link sm" data-act="open-cascade-guide:${esc(c.id)}">接入命令</button>
              ${canManage ? `<button class="btn danger-outline sm ${st.armedAct === armKey ? 'armed' : ''}" data-act="${esc(armKey)}" data-label="移除" data-armed-label="确认移除">${st.armedAct === armKey ? '确认移除' : '移除'}</button>` : ''}
            </div>
          </div>`;
        }).join('')}
      </div>
    </div>` : ''}

    <div class="drawer-sec">
      <h3>设备身份与链路</h3>
      <dl class="kv">
        <dt>上级链路</dt><dd>${sel.parent_id && byId[sel.parent_id] ? esc('#' + byId[sel.parent_id].numeric_id + ' ' + (byId[sel.parent_id].hostname || sel.parent_id)) : '控制中心（直连根链路）'}</dd>
        <dt>用户@主机</dt><dd class="mono">${esc(sel.user)}@${esc(sel.hostname)}</dd>
        ${(sel.os || sel.arch) ? `<dt>系统架构</dt><dd class="mono">${esc([sel.os, sel.arch].filter(Boolean).join(' · '))}</dd>` : ''}
        <dt>连接来源 IP</dt><dd class="mono">${esc(sel.ip)}</dd>
        ${(sel.lan_ips && sel.lan_ips.length) ? `<dt>网卡内网 IP</dt><dd><div class="ip-chips">${sel.lan_ips.map((ip) => `<button class="ip-chip mono" data-copy="${esc(ip)}" title="点击复制 IP">${esc(ip)}</button>`).join('')}</div></dd>` : ''}
        <dt>延迟 / 本次重连</dt><dd class="mono">${sel.rtt_ms !== null && sel.rtt_ms !== undefined ? esc(sel.rtt_ms) + ' ms' : '未测量'} · ${esc(sel.reconnect_count || 0)} 次</dd>
        <dt>公钥指纹</dt><dd class="mono">${esc(sel.pubkey_fingerprint || '未上报')}</dd>
        <dt>证书序号</dt><dd class="mono">${esc(sel.cert_serial || '无（兼容 PSK）')}</dd>
        <dt>下级设备</dt><dd>${esc(sel.descendants_count)} 台</dd>
        ${sel.session_busy ? `<dt>终端状态</dt><dd><span class="tag warn">会话占用中</span></dd>` : ''}
      </dl>
      ${(canShutdown || canRevoke) ? `<div class="row mt-xs">
        ${canShutdown ? `<button class="btn sm flex-1" data-act="open-shutdown:${esc(sel.id)}">优雅下线</button>` : ''}
        ${canRevoke ? `<button class="btn danger-outline sm flex-1" data-act="open-revoke:${esc(sel.id)}">吊销身份</button>` : ''}
      </div>` : ''}
    </div>
  </aside>`;
};
