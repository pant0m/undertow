'use strict';
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const st = {
    tab: 'topology',
    topoView: 'graph',
    search: '',
    selectedId: '',
    drawerOpen: true,
    editingMemo: false,
    memoDraft: '',
    mapFilterKind: 'all',
    mapFilterNode: 'all',
    fileTab: 'upload',
    fileFilterNode: 'all',
    auditView: 'summary',
    auditPaused: false,
    sseState: 'connecting',
    session: null,
    snapshot: null,
    nodes: [],
    tunnels: [],
    desiredTunnels: [],
    jobs: [],
    jobsMeta: null,
    allowlist: null,
    audit: null,
    modal: null,
    terminal: null,
    toast: ''
  };

  let es = null;
  let termWs = null;
  let toastTimer = null;
  let isComposingMemo = false;

  const h = {
    esc,
    hasCap(name) {
      return !!(st.session && (st.session.capabilities || []).some((c) => c.name === name && c.allowed));
    },
    shortFp(hexStr) {
      if (!hexStr) return '—';
      return hexStr.toUpperCase().match(/.{1,4}/g).slice(0, 8).join(' ');
    },
    fmtBytes(v) {
      const n = Number(v || 0);
      if (!Number.isFinite(n)) return '—';
      if (n < 1024) return n + ' B';
      if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
      if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MiB';
      return (n / 1073741824).toFixed(2) + ' GiB';
    },
    fmtTime(ms) {
      if (!ms) return '—';
      const d = new Date(Number(ms));
      return d.toTimeString().slice(0, 8);
    }
  };

  function toast(msg) {
    st.toast = msg;
    const el = $('#ut-toast');
    if (el) el.textContent = msg;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      st.toast = '';
      const t = $('#ut-toast');
      if (t) t.textContent = '';
    }, 3200);
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    const method = (opts.method || 'GET').toUpperCase();
    if (method !== 'GET' && st.session && st.session.csrf_token) {
      headers['X-Undertow-CSRF'] = st.session.csrf_token;
    }
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.json);
    }
    const resp = await fetch(url, {
      method,
      headers,
      body: opts.body,
      credentials: 'same-origin'
    });
    if (resp.status === 401) {
      window.location.href = '/login';
      throw new Error('会话已失效，请重新登录');
    }
    if (resp.status === 204) return null;
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = (data && data.error && data.error.message) || ('请求失败 (' + resp.status + ')');
      throw new Error(msg);
    }
    return data;
  }

  async function refreshAll() {
    try {
      const [sess, snap, nodesRes, tunRes, jobsRes, allowRes] = await Promise.all([
        apiFetch('/api/v1/session'),
        apiFetch('/api/v1/snapshot'),
        apiFetch('/api/v1/nodes'),
        apiFetch('/api/v1/tunnels'),
        apiFetch('/api/v1/jobs'),
        apiFetch('/api/v1/allowlist')
      ]);
      st.session = sess;
      st.snapshot = snap;
      st.nodes = nodesRes.items || [];
      st.tunnels = tunRes.items || [];
      st.desiredTunnels = tunRes.desired || [];
      st.jobs = jobsRes.items || [];
      st.jobsMeta = jobsRes;
      st.allowlist = allowRes;
      if (!st.auditPaused) {
        st.audit = await apiFetch('/api/v1/audit?limit=50');
      }
      render();
    } catch (err) {
      toast(err.message || '刷新失败');
    }
  }

  function connectSse() {
    if (es) { es.close(); es = null; }
    es = new EventSource('/api/events');
    es.addEventListener('ready', () => { st.sseState = 'live'; renderFooterOnly(); });
    es.addEventListener('view.changed', () => { st.sseState = 'live'; refreshAll(); });
    es.addEventListener('audit.appended', () => { if (!st.auditPaused) refreshAll(); });
    es.addEventListener('reset', () => { st.sseState = 'live'; refreshAll(); });
    es.addEventListener('auth.expired', () => {
      if (es) es.close();
      window.location.href = '/login';
    });
    es.onerror = () => { st.sseState = 'stale'; renderFooterOnly(); };
  }

  function renderFooterOnly() {
    const f = $('#ut-foot-status');
    if (!f) return;
    if (st.sseState === 'live') {
      f.className = 'dot on';
      f.textContent = 'SSE 实时同步中 · 快照 #' + ((st.snapshot && st.snapshot.revision) || '0');
    } else {
      f.className = 'dot warn';
      f.textContent = 'SSE 同步暂停，正在重试…';
    }
  }

  function renderHeader() {
    const tabs = [
      ['topology', '网络拓扑'],
      ['mappings', '代理与映射'],
      ['files', '文件传输'],
      ['security', '安全与集群']
    ];
    const s = st.session || {};
    const modeLabel = s.mode === 'manage_exec' ? '管理+终端' : s.mode === 'manage' ? '管理模式' : '只读监控';
    return `<header class="head">
      <button class="brand" data-act="tab:topology"><span class="brand-mark">U</span><span>Undertow</span></button>
      <nav class="nav" aria-label="主导航">
        ${tabs.map(([id, label]) => `<button data-act="tab:${id}" ${st.tab === id ? 'aria-current="page"' : ''}>${label}</button>`).join('')}
      </nav>
      <div class="head-right">
        <span class="tag ${s.is_https ? 'ok' : ''}">${s.is_https ? 'HTTPS · 可信源' : '本地环回 HTTP'}</span>
        <span class="tag ${s.mode === 'monitor' ? '' : 'blue'}">${modeLabel}</span>
        <span class="tag">${esc((s.actor || '—') + ' · ' + (s.role || ''))}</span>
        <button class="btn ghost sm" data-act="logout">退出</button>
      </div>
    </header>`;
  }

  function renderModal() {
    const m = st.modal;
    if (!m) return '';
    let title = '', body = '', foot = '';

    if (m.type === 'onboard') {
      title = m.result ? '一次性接入凭证已签发' : '添加节点（两步向导）';
      if (!m.result) {
        body = `<div class="notice">本向导签发 <code>EnrollTokenV1</code>（根签名十六进制一次性凭证，非加密）并生成默认开启 <code>reconnect = 3</code> 自动回连的 <code>node.toml</code>，零明文 <code>-s</code>。</div>
          <div class="field"><label for="ob-scene">联网场景</label>
            <select id="ob-scene" class="select">
              <option value="raw">同一内网直连 (RAW AEAD)</option>
              <option value="quic" selected>跨公网 / 弱网 (QUIC 16-Stream)</option>
              <option value="wss">经由 CDN / 域名 (WSS + TLS)</option>
            </select>
          </div>
          <div class="field"><label for="ob-addr">节点连接的服务端地址 (host:port)</label><input id="ob-addr" class="input mono" value="${esc((st.snapshot && st.snapshot.fleet && st.snapshot.fleet.listen_addr) || '')}" placeholder="例如 1.2.3.4:9000"></div>
          <div class="field"><label for="ob-ttl">有效时间（秒，默认 600）</label><input id="ob-ttl" class="input mono" value="600"></div>`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="ob-issue">签发一次性令牌</button>`;
      } else {
        const r = m.result;
        body = `<div class="notice warn">${esc(r.security_note)}</div>
          <dl class="kv"><dt>令牌序号</dt><dd class="mono">${esc(r.serial)}</dd><dt>服务端公钥</dt><dd class="mono">${esc(h.shortFp(r.server_pubkey))}</dd></dl>
          <div class="pre">${esc(r.bootstrap_hint)}</div>
          <div class="row wrap">
            <a class="btn primary" href="/api/v1/deliveries/${esc(r.token_delivery_id)}">单次下载 enroll.token</a>
            <a class="btn" href="/api/v1/deliveries/${esc(r.config_delivery_id)}">单次下载 node.toml</a>
          </div>`;
        foot = `<button class="btn primary" data-act="close-modal">完成</button>`;
      }
    } else if (m.type === 'map') {
      title = '新建端口映射 · ' + esc(m.nodeId);
      body = `<div class="seg">
          <button data-act="mm-kind:forward" aria-pressed="${m.kind === 'forward'}">正向：控制服务器 → 节点内网</button>
          <button data-act="mm-kind:backward" aria-pressed="${m.kind === 'backward'}">反向：节点侧监听 → 控制服务器</button>
        </div>
        ${m.kind === 'forward' ? `
          <div class="field"><label for="mm-src">控制服务器监听地址</label><input id="mm-src" class="input mono" value="127.0.0.1:0" placeholder="127.0.0.1:8080"></div>
          <div class="field"><label for="mm-dst">节点内网目标地址</label><input id="mm-dst" class="input mono" placeholder="172.16.0.10:80"></div>
        ` : `
          <div class="field"><label for="mm-src">节点侧监听端口</label><input id="mm-src" class="input mono" placeholder="18080"></div>
          <div class="field"><label for="mm-dst">控制服务器目标地址</label><input id="mm-dst" class="input mono" placeholder="127.0.0.1:3000"></div>
        `}
        <label class="row"><input id="mm-auto" type="checkbox" checked><span>服务端重启后自动恢复（默认开启）</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="mm-submit">立即创建</button>`;
    } else if (m.type === 'socks') {
      title = '新建 SOCKS5 代理 · ' + esc(m.nodeId);
      body = `<div class="field"><label for="sk-bind">控制服务器监听地址（:0 自动分配空闲端口）</label><input id="sk-bind" class="input mono" value="127.0.0.1:0"></div>
        <div class="field"><label for="sk-user">可选认证用户名</label><input id="sk-user" class="input" placeholder="留空表示无认证"></div>
        <label class="row"><input id="sk-gen" type="checkbox" checked><span>自动生成强随机口令（仅响应返回一次，加密持久化）</span></label>
        <label class="row"><input id="sk-auto" type="checkbox" checked><span>服务端重启后自动恢复（默认开启）</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="sk-submit">开启 SOCKS5</button>`;
    } else if (m.type === 'cascade') {
      title = '级联下级节点 · ' + esc(m.nodeId);
      body = `<div class="seg">
          <button data-act="cas-mode:listen" aria-pressed="${m.mode === 'listen'}">打开下级监听 (listen)</button>
          <button data-act="cas-mode:connect" aria-pressed="${m.mode === 'connect'}">主动连被动节点 (connect)</button>
          <button data-act="cas-mode:sshtunnel" aria-pressed="${m.mode === 'sshtunnel'}">SSH 隧道级联</button>
        </div>
        ${m.mode === 'sshtunnel' ? `
          <div class="field"><label for="cas-ssh">SSH 跳板地址</label><input id="cas-ssh" class="input mono" placeholder="10.0.0.2:22"></div>
          <div class="field"><label for="cas-port">目标被动节点端口</label><input id="cas-port" class="input mono" placeholder="9999"></div>
          <div class="field"><label for="cas-user">SSH 用户名</label><input id="cas-user" class="input"></div>
          <div class="field"><label for="cas-pass">SSH 密码（绝不落盘审计）</label><input id="cas-pass" class="input" type="password"></div>
        ` : `<div class="field"><label for="cas-addr">${m.mode === 'listen' ? '监听地址 (ip:port)' : '被动节点地址 (ip:port)'}</label><input id="cas-addr" class="input mono" placeholder="0.0.0.0:9009"></div>`}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="cas-submit">执行</button>`;
    } else if (m.type === 'revoke') {
      title = m.report ? '5 维吊销结果证据' : '确认吊销此节点身份？';
      if (!m.report) {
        const pv = m.preview || {};
        body = `<dl class="kv">
          <dt>节点 UUID</dt><dd class="mono">${esc(m.nodeId)}</dd>
          <dt>公钥指纹</dt><dd class="mono">${esc(pv.pubkey_fingerprint || '未绑定')}</dd>
          <dt>证书序号</dt><dd class="mono">${esc(pv.cert_serial || '无')}</dd>
          <dt>受影响下级</dt><dd>${esc(pv.affected_descendants || 0)} 台（下级身份不被连带吊销）</dd>
          <dt>并发前置版本</dt><dd class="mono">${esc(pv.etag || '')}</dd>
        </dl>
        <div class="notice warn">确认后将立即拦截该身份并清理连接，无论存储成功与否均返回 5 维完整证据。</div>`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger" data-act="rev-confirm">确认吊销身份</button>`;
      } else {
        const r = m.report;
        body = `<div class="notice ${r.state === 'completed' ? 'ok' : 'warn'}">${esc(r.message)}</div>
          <dl class="kv">
            <dt>1. 内存拦截 (enforcement)</dt><dd>${esc(r.enforcement)}</dd>
            <dt>2. 身份存储 (identity_store)</dt><dd>${esc(r.durability.identity_store)}</dd>
            <dt>2. 集群存储 (fleet_store)</dt><dd>${esc(r.durability.fleet_store)}</dd>
            <dt>3. 连接清理 (disconnect)</dt><dd>${esc(r.disconnect.state)}（影响下级 ${esc(r.disconnect.affected_descendants)} 台）</dd>
            <dt>4. 身份绑定 (binding)</dt><dd>id=${esc(r.binding.id)} / key=${esc(r.binding.key)} / serial=${esc(r.binding.serial)}</dd>
            <dt>5. 安全审计 (audit)</dt><dd>${esc(r.audit.state)} (${esc(r.audit.ref_id)})</dd>
          </dl>`;
        foot = `<button class="btn primary" data-act="close-modal">关闭</button>`;
      }
    } else if (m.type === 'shutdown') {
      title = '确认优雅下线节点？ · ' + esc(m.nodeId);
      body = `<div class="notice warn">仅向目标节点发送下线指令，不会吊销身份；“指令已发出”不代表确认远端宿主机进程已退出。</div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger" data-act="shutdown-confirm">发送下线指令</button>`;
    } else if (m.type === 'restore_grant') {
      title = '签发守护监听恢复授权 (restore-grant)';
      body = `<div class="field"><label for="rg-uuid">节点 UUID</label><input id="rg-uuid" class="input mono" value="${esc(st.selectedId !== 'ctrl' ? st.selectedId : '')}"></div>
        <div class="field"><label for="rg-listen">授权恢复监听地址</label><input id="rg-listen" class="input mono" placeholder="0.0.0.0:9001"></div>
        <div class="field"><label for="rg-ttl">TTL（秒）</label><input id="rg-ttl" class="input mono" value="3600"></div>
        ${m.deliveryId ? `<a class="btn primary" href="/api/v1/deliveries/${esc(m.deliveryId)}">单次下载 restore-grant.txt</a>` : ''}`;
      foot = `<button class="btn" data-act="close-modal">关闭</button><button class="btn primary" data-act="rg-submit">签发授权</button>`;
    } else if (m.type === 'snapshot') {
      title = '冷备快照核验与导入';
      body = `<div class="notice warn">快照含节点 <code>envelope_key</code> 密钥材料，先只读验签预览，确认无冲突后再提交导入。</div>
        <div class="field"><label for="sn-hex">粘贴十六进制签名快照内容</label><textarea id="sn-hex" class="textarea mono">${esc(m.hex || '')}</textarea></div>
        ${m.preview ? `<dl class="kv">
          <dt>本地 → 快照修订</dt><dd class="mono">${esc(m.preview.local_revision)} → ${esc(m.preview.snapshot_revision)}</dd>
          <dt>快照节点 / 新增 / 冲突</dt><dd>${esc(m.preview.snapshot_nodes)} / +${esc(m.preview.new_nodes)} / 冲突 ${esc(m.preview.binding_conflicts)}</dd>
          <dt>新增吊销合并</dt><dd>+${esc(m.preview.added_revocations)} 条</dd>
        </dl>` : ''}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn" data-act="sn-preview">1. 只读验签预览</button>${m.preview ? '<button class="btn primary" data-act="sn-import">2. 确认导入</button>' : ''}`;
    } else if (m.type === 'info') {
      title = m.title;
      body = `<div class="notice">${esc(m.text)}</div>${m.code ? `<div class="pre">${esc(m.code)}</div>` : ''}`;
      foot = `<button class="btn primary" data-act="close-modal">知道了</button>`;
    }

    return `<div class="backdrop" data-act="backdrop"><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost sm" data-act="close-modal">关闭</button></div>
      <div class="modal-body">${body}</div>
      <div class="modal-foot">${foot}</div>
    </div></div>`;
  }

  function drawWires() {
    const board = $('#ut-board');
    const svg = $('#ut-wires');
    if (!board || !svg) return;
    const bRect = board.getBoundingClientRect();
    const rects = {};
    $$('.node-card', board).forEach((el) => { rects[el.dataset.node] = el.getBoundingClientRect(); });
    const paths = [];
    $$('.node-card[data-parent]', board).forEach((el) => {
      const id = el.dataset.node;
      const pid = el.dataset.parent;
      if (!rects[id] || !rects[pid]) return;
      const p = rects[pid], c = rects[id];
      const x1 = p.right - bRect.left, y1 = (p.top + p.bottom) / 2 - bRect.top;
      const x2 = c.left - bRect.left, y2 = (c.top + c.bottom) / 2 - bRect.top;
      const xm = (x1 + x2) / 2;
      const hot = id === st.selectedId || pid === st.selectedId;
      paths.push(`<path class="wire ${hot ? 'hot' : ''}" d="M${x1} ${y1} C${xm} ${y1}, ${xm} ${y2}, ${x2} ${y2}"/>`);
    });
    svg.innerHTML = paths.join('');
  }

  function render() {
    const viewFn = window.UTViews[st.tab] || window.UTViews.topology;
    const app = $('#app');
    app.innerHTML = renderHeader()
      + `<main class="main">${viewFn(st, h)}</main>`
      + `<footer class="foot"><span id="ut-foot-status" class="dot ${st.sseState === 'live' ? 'on' : 'warn'}">${st.sseState === 'live' ? ('SSE 实时同步中 · 快照 #' + ((st.snapshot && st.snapshot.revision) || '0')) : '正在建立 SSE 实时同步…'}</span><span>Undertow V4 控制台</span></footer>`
      + renderModal()
      + window.UTViews.terminal(st, h)
      + `<div id="ut-toast" class="toast" role="status">${esc(st.toast)}</div>`;
    requestAnimationFrame(drawWires);

    const search = $('#topo-search');
    if (search) {
      search.addEventListener('input', (e) => {
        st.search = e.target.value;
        render();
        const s2 = $('#topo-search');
        if (s2) { s2.focus(); s2.setSelectionRange(s2.value.length, s2.value.length); }
      });
    }
    const memoIn = $('#memo-input');
    if (memoIn) {
      memoIn.focus();
      memoIn.addEventListener('compositionstart', () => { isComposingMemo = true; });
      memoIn.addEventListener('compositionend', () => { isComposingMemo = false; });
      memoIn.addEventListener('input', (e) => { st.memoDraft = e.target.value; });
      memoIn.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !isComposingMemo) { e.preventDefault(); saveMemo(); }
        else if (e.key === 'Escape') { st.editingMemo = false; render(); }
      });
    }
    const termIn = $('#term-in');
    if (termIn) {
      termIn.focus();
      termIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); sendTerminalInput(); } });
    }
  }

  async function saveMemo() {
    const nd = st.nodes.find((n) => n.id === st.selectedId);
    if (!nd) return;
    try {
      await apiFetch('/api/v1/nodes/' + encodeURIComponent(nd.id) + '/memo', {
        method: 'PUT',
        headers: { 'If-Match': nd.memo_etag, 'Idempotency-Key': 'memo-' + Date.now() },
        json: { text: st.memoDraft }
      });
      st.editingMemo = false;
      toast('备注已更新');
      await refreshAll();
    } catch (err) {
      toast(err.message);
    }
  }

  function openTerminal(nodeId) {
    const nd = st.nodes.find((n) => n.id === nodeId);
    if (termWs) { termWs.close(); termWs = null; }
    st.terminal = {
      nodeId,
      nodeLabel: nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : nodeId,
      connected: false,
      error: false,
      statusMsg: '正在建立 WebSocket 目标锁定会话…',
      output: ''
    };
    render();
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/nodes/${encodeURIComponent(nodeId)}/terminal?kind=shell`);
    termWs = ws;
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (!st.terminal) return;
        if (msg.type === 'ready') {
          st.terminal.connected = true;
          st.terminal.statusMsg = msg.note || '会话已连接';
          render();
        } else if (msg.type === 'output') {
          st.terminal.output += msg.data || '';
          const out = $('#term-out');
          if (out) { out.textContent = st.terminal.output; out.scrollTop = out.scrollHeight; }
        } else if (msg.type === 'exited') {
          st.terminal.connected = false;
          st.terminal.statusMsg = '远端 Shell 会话已结束。';
          render();
        } else if (msg.type === 'error') {
          st.terminal.connected = false;
          st.terminal.error = true;
          st.terminal.statusMsg = msg.message || '终端异常';
          render();
        }
      } catch (_) {}
    };
    ws.onclose = () => {
      if (st.terminal && st.terminal.connected) {
        st.terminal.connected = false;
        st.terminal.statusMsg = '连接已断开';
        render();
      }
    };
  }

  function sendTerminalInput() {
    const inp = $('#term-in');
    if (!inp || !termWs || termWs.readyState !== 1) return;
    const val = inp.value;
    inp.value = '';
    termWs.send(JSON.stringify({ type: 'input', data: val + '\n' }));
  }

  function closeTerminal() {
    if (termWs) {
      if (termWs.readyState === 1) {
        try { termWs.send(JSON.stringify({ type: 'close' })); } catch (_) {}
      }
      termWs.close();
      termWs = null;
    }
    st.terminal = null;
    render();
  }

  document.addEventListener('click', async (e) => {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act;
    if (act === 'noop') return;
    if (act === 'backdrop' && e.target !== el) return;
    if (act === 'backdrop' || act === 'close-modal') { st.modal = null; render(); return; }

    const parts = act.split(':');
    const k = parts[0], v = parts[1], v2 = parts[2];

    try {
      if (k === 'tab') { st.tab = v; st.editingMemo = false; render(); }
      else if (k === 'refresh') { await refreshAll(); }
      else if (k === 'logout') {
        if (st.session && st.session.mode !== 'monitor') {
          await apiFetch('/api/logout', { method: 'POST' });
        } else {
          await fetch('/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'intent=logout', credentials: 'same-origin' });
        }
        window.location.href = '/login';
      }
      else if (k === 'topo-view') { st.topoView = v; render(); }
      else if (k === 'drawer') { st.drawerOpen = (v === 'open'); render(); }
      else if (k === 'select') {
        if (st.editingMemo && st.selectedId !== v) { toast('请先保存或取消备注草稿'); return; }
        st.selectedId = v; st.drawerOpen = true; render();
      }
      else if (k === 'memo') {
        if (v === 'edit') {
          const nd = st.nodes.find((n) => n.id === st.selectedId);
          st.editingMemo = true; st.memoDraft = (nd && nd.memo) || ''; render();
        } else if (v === 'cancel') { st.editingMemo = false; render(); }
        else if (v === 'save') { await saveMemo(); }
      }
      else if (k === 'quick-socks') {
        const ex = st.tunnels.find((t) => t.node_id === v && t.kind === 'socks');
        if (ex) { st.tab = 'mappings'; st.mapFilterNode = v; st.mapFilterKind = 'socks'; render(); }
        else { st.modal = { type: 'socks', nodeId: v }; render(); }
      }
      else if (k === 'open-socks-modal') {
        const nid = st.nodes[0] ? st.nodes[0].id : '';
        st.modal = { type: 'socks', nodeId: nid }; render();
      }
      else if (k === 'sk-submit') {
        const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/socks', {
          method: 'POST',
          json: {
            bind: ($('#sk-bind') && $('#sk-bind').value) || '127.0.0.1:0',
            username: ($('#sk-user') && $('#sk-user').value) || '',
            generate_password: !!($('#sk-gen') && $('#sk-gen').checked),
            auto_restore: !!($('#sk-auto') && $('#sk-auto').checked)
          }
        });
        st.modal = res.generated_password_once ? {
          type: 'info',
          title: 'SOCKS5 已开启（一次性强口令仅显示本次）',
          text: '监听地址：' + res.listen_addr + '。为防凭据泄漏，后续不再回显明文口令。',
          code: 'username: ' + (res.username || 'ut') + '\npassword: ' + res.generated_password_once + '\ncurl --socks5-hostname ' + res.listen_addr + ' https://internal.example/'
        } : null;
        toast('SOCKS5 已开启：' + res.listen_addr);
        await refreshAll();
      }
      else if (k === 'open-map-modal') { st.modal = { type: 'map', nodeId: v, kind: 'forward' }; render(); }
      else if (k === 'mm-kind') { st.modal.kind = v; render(); }
      else if (k === 'mm-submit') {
        const src = ($('#mm-src') && $('#mm-src').value.trim()) || '';
        const dst = ($('#mm-dst') && $('#mm-dst').value.trim()) || '';
        const auto = !!($('#mm-auto') && $('#mm-auto').checked);
        if (st.modal.kind === 'forward') {
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/forwards', { method: 'POST', json: { local_bind: src, remote_addr: dst, auto_restore: auto } });
        } else {
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/backwards', { method: 'POST', json: { rport: src, lport: dst, auto_restore: auto } });
        }
        st.modal = null;
        toast('端口映射已创建');
        await refreshAll();
      }
      else if (k === 'stop-socks') { await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/socks', { method: 'DELETE' }); toast('已停止 SOCKS5'); await refreshAll(); }
      else if (k === 'stop-fwd') { await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/forwards/' + encodeURIComponent(v2), { method: 'DELETE' }); toast('已停止正向映射'); await refreshAll(); }
      else if (k === 'stop-bwd') { await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/backwards/' + encodeURIComponent(v2), { method: 'DELETE' }); toast('已停止反向映射'); await refreshAll(); }
      else if (k === 'toggle-auto') {
        await apiFetch('/api/v1/desired-tunnels/' + encodeURIComponent(v), { method: 'PATCH', json: { auto_restore: v2 === '1' } });
        toast('已更新重启恢复策略');
        await refreshAll();
      }
      else if (k === 'snippet') {
        const src = parts.slice(2).join(':');
        st.modal = { type: 'info', title: '脱敏用法说明（不含明文口令）', text: '入口：' + src, code: v === 'socks' ? ('curl --socks5-hostname ' + src.replace(/^控制服务器\s*/, '') + ' https://internal.example/') : ('# 入口: ' + src) };
        render();
      }
      else if (k === 'open-cascade') { st.modal = { type: 'cascade', nodeId: v, mode: 'listen' }; render(); }
      else if (k === 'cas-mode') { st.modal.mode = v; render(); }
      else if (k === 'cas-submit') {
        const nid = encodeURIComponent(st.modal.nodeId);
        if (st.modal.mode === 'listen') {
          await apiFetch('/api/v1/nodes/' + nid + '/listen', { method: 'POST', json: { method: 0, addr: ($('#cas-addr') && $('#cas-addr').value.trim()) || '' } });
        } else if (st.modal.mode === 'connect') {
          await apiFetch('/api/v1/nodes/' + nid + '/connect', { method: 'POST', json: { addr: ($('#cas-addr') && $('#cas-addr').value.trim()) || '' } });
        } else {
          await apiFetch('/api/v1/nodes/' + nid + '/sshtunnel', { method: 'POST', json: { ssh_addr: $('#cas-ssh').value.trim(), agent_port: $('#cas-port').value.trim(), username: $('#cas-user').value.trim(), password: $('#cas-pass').value } });
        }
        st.modal = null; toast('级联操作已执行'); await refreshAll();
      }
      else if (k === 'open-onboard') { st.modal = { type: 'onboard', result: null }; render(); }
      else if (k === 'ob-issue') {
        const res = await apiFetch('/api/v1/fleet/enroll-token', {
          method: 'POST',
          json: {
            scene: ($('#ob-scene') && $('#ob-scene').value) || 'quic',
            connect_addr: ($('#ob-addr') && $('#ob-addr').value.trim()) || '',
            ttl_secs: Number(($('#ob-ttl') && $('#ob-ttl').value) || 600)
          }
        });
        st.modal.result = res; render();
      }
      else if (k === 'open-revoke') {
        const preview = await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/revocation');
        st.modal = { type: 'revoke', nodeId: v, preview, report: null }; render();
      }
      else if (k === 'rev-confirm') {
        const rep = await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/revocation', {
          method: 'PUT',
          headers: { 'If-Match': st.modal.preview.etag, 'Idempotency-Key': 'rev-' + Date.now() },
          json: { confirmed: true, reason: 'admin_web_revoke' }
        });
        st.modal.report = rep; render(); await refreshAll();
      }
      else if (k === 'open-shutdown') { st.modal = { type: 'shutdown', nodeId: v }; render(); }
      else if (k === 'shutdown-confirm') {
        const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/shutdown', { method: 'POST', json: { confirmed: true } });
        st.modal = null; toast(res.message); await refreshAll();
      }
      else if (k === 'open-term') { openTerminal(v); }
      else if (k === 'term') {
        if (v === 'send') sendTerminalInput();
        else if (v === 'close') closeTerminal();
      }
      else if (k === 'jump-maps') { st.tab = 'mappings'; st.mapFilterNode = v; st.mapFilterKind = 'all'; render(); }
      else if (k === 'jump-files') { st.tab = 'files'; st.fileFilterNode = v; render(); }
      else if (k === 'map-kind') { st.mapFilterKind = v; render(); }
      else if (k === 'map-node') { st.mapFilterNode = v; render(); }
      else if (k === 'file-tab') { st.fileTab = v; render(); }
      else if (k === 'file-node') { st.fileFilterNode = v; render(); }
      else if (k === 'do-upload') {
        const nid = $('#ft-node').value;
        const fileIn = $('#ft-file');
        const remote = $('#ft-remote').value.trim();
        if (!fileIn.files.length || !remote) { toast('请选择文件并填写远端目标路径'); return; }
        const fd = new FormData();
        fd.append('remote_path', remote);
        fd.append('file', fileIn.files[0]);
        await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/upload', { method: 'POST', body: fd });
        toast('上传任务已提交至暂存队列');
        await refreshAll();
      }
      else if (k === 'do-download') {
        const nid = $('#ft-node').value;
        const remote = $('#ft-dl-remote').value.trim();
        if (!remote) { toast('请填写节点远端源路径'); return; }
        await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/download', { method: 'POST', json: { remote_path: remote } });
        toast('拉取任务已启动');
        await refreshAll();
      }
      else if (k === 'cancel-job') {
        await apiFetch('/api/v1/jobs/' + encodeURIComponent(v) + '/cancel', { method: 'POST' });
        toast('已发出取消请求');
        await refreshAll();
      }
      else if (k === 'allowlist-policy') {
        await apiFetch('/api/v1/allowlist/policy', { method: 'PUT', json: { enforced: v === '1' } });
        toast(v === '1' ? '已开启入口动态 IP 白名单拦截' : '已关闭入口强制加白');
        await refreshAll();
      }
      else if (k === 'allowlist-revoke') {
        await apiFetch('/api/v1/allowlist/' + encodeURIComponent(parts.slice(1).join(':')), { method: 'DELETE' });
        toast('已撤销白名单 IP');
        await refreshAll();
      }
      else if (k === 'open-restore-grant') { st.modal = { type: 'restore_grant', deliveryId: null }; render(); }
      else if (k === 'rg-submit') {
        const res = await apiFetch('/api/v1/fleet/restore-grant', { method: 'POST', json: { node_uuid: $('#rg-uuid').value.trim(), listen_addr: $('#rg-listen').value.trim(), ttl_secs: Number($('#rg-ttl').value || 3600) } });
        st.modal.deliveryId = res.grant_delivery_id; toast('恢复授权已签发'); render();
      }
      else if (k === 'open-snapshot-modal') { st.modal = { type: 'snapshot', hex: '', preview: null }; render(); }
      else if (k === 'sn-preview') {
        const hex = $('#sn-hex').value.trim();
        const res = await apiFetch('/api/v1/fleet/snapshot/preview', { method: 'POST', json: { snapshot_hex: hex } });
        st.modal.hex = hex; st.modal.preview = res.preview; render();
      }
      else if (k === 'sn-import') {
        const hex = $('#sn-hex').value.trim();
        const res = await apiFetch('/api/v1/fleet/snapshot/import', { method: 'POST', json: { snapshot_hex: hex, confirmed: true } });
        st.modal = null; toast(res.message); await refreshAll();
      }
      else if (k === 'audit-view') { st.auditView = v; render(); }
      else if (k === 'audit-pause') { st.auditPaused = !st.auditPaused; render(); }
    } catch (err) {
      toast(err.message || '操作失败');
    }
  });

  window.addEventListener('resize', () => requestAnimationFrame(drawWires));
  refreshAll().then(connectSse);
})();
