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
    memoBaseNodeId: '',
    memoBaseEtag: '',
    memoConflict: null,
    mapFilterKind: 'all',
    mapFilterNode: 'all',
    showAllowGuide: false,
    fileTab: 'upload',
    fileFilterNode: 'all',
    fileTargetNode: '',
    fileUploadRemote: '',
    fileUploadAuto: false,
    fileDownloadRemote: '',
    hiddenDoneJobs: {},
    auditView: 'summary',
    auditPaused: false,
    sseState: 'connecting',
    refreshFailed: false,
    lastRefreshOkMs: 0,
    pendingRender: false,
    armedAct: '',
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
  let armTimer = null;
  let sseDebounce = null;
  let isComposingMemo = false;
  let refreshSeq = 0;
  let modalReqSeq = 0;
  let lastFocusEl = null;

  function openModal(modalObj) {
    if (!st.modal && document.activeElement && document.activeElement !== document.body) {
      lastFocusEl = document.activeElement;
    }
    modalReqSeq += 1;
    st.modal = modalObj;
    render();
    requestAnimationFrame(() => {
      const m = $('.modal');
      if (!m) return;
      const focusable = m.querySelector('input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), a[href]');
      if (focusable) focusable.focus();
    });
  }

  function closeModal() {
    if (!st.modal) return;
    modalReqSeq += 1;
    st.modal = null;
    render();
    flushPendingRender();
    if (lastFocusEl && lastFocusEl.isConnected) {
      try { lastFocusEl.focus(); } catch (_) {}
    }
    lastFocusEl = null;
  }

  function fmtTtlShort(secs) {
    const s = Math.max(0, Math.floor(Number(secs || 0)));
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  }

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

  function clearToast() {
    clearTimeout(toastTimer);
    st.toast = '';
    const t = $('#ut-toast');
    if (t) t.textContent = '';
  }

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

  function disarm() {
    if (!st.armedAct) return;
    st.armedAct = '';
    clearTimeout(armTimer);
  }

  // 2-step inline arming for reversible stops (prevents accidental misclick without heavy popups)
  function checkArmed(actKey) {
    if (st.armedAct === actKey) {
      disarm();
      return true;
    }
    st.armedAct = actKey;
    clearTimeout(armTimer);
    armTimer = setTimeout(() => {
      st.armedAct = '';
      if (!isUserInteracting()) render();
    }, 4000);
    render();
    toast('再点一次确认执行（4 秒内有效，按 Esc 取消）');
    return false;
  }

  async function copyText(text, btnEl) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        if (!ok) throw new Error('copy_failed');
      }
      if (btnEl) {
        const orig = btnEl.textContent;
        btnEl.textContent = '已复制 ✓';
        setTimeout(() => { if (btnEl.isConnected) btnEl.textContent = orig; }, 1400);
      }
      toast('已复制到剪贴板');
    } catch (_) {
      toast('自动复制失败，请手动选中文本复制');
    }
  }

  // Never interrupt an active modal, terminal, memo edit, text input, or queued file selection!
  function isUserInteracting() {
    if (st.modal || st.terminal || st.editingMemo) return true;
    const ae = document.activeElement;
    if (ae && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return true;
    const fi = $('#ft-file');
    if (fi && fi.files && fi.files.length > 0) return true;
    return false;
  }

  function flushPendingRender() {
    if (st.pendingRender && !isUserInteracting()) {
      st.pendingRender = false;
      render();
    }
  }

  function smartConnectAddr(rawAddr) {
    if (!rawAddr) return '';
    const m = rawAddr.match(/^(?:0\.0\.0\.0|\[::\]):(\d+)$/);
    if (m) {
      const host = window.location.hostname;
      if (host && host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
        return host + ':' + m[1];
      }
      return '127.0.0.1:' + m[1];
    }
    return rawAddr;
  }

  async function withBusy(btnEl, fn) {
    if (!btnEl || btnEl.dataset.busy === '1') return;
    const orig = btnEl.textContent;
    btnEl.dataset.busy = '1';
    btnEl.disabled = true;
    btnEl.textContent = '处理中…';
    try {
      await fn();
    } finally {
      if (btnEl.isConnected) {
        btnEl.disabled = false;
        btnEl.textContent = orig;
        delete btnEl.dataset.busy;
      }
    }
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
      const err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.error && data.error.code;
      throw err;
    }
    return data;
  }

  async function refreshAll(forceRender = false) {
    const mySeq = ++refreshSeq;
    try {
      const [sess, snap, nodesRes, tunRes, jobsRes, allowRes] = await Promise.all([
        apiFetch('/api/v1/session'),
        apiFetch('/api/v1/snapshot'),
        apiFetch('/api/v1/nodes'),
        apiFetch('/api/v1/tunnels'),
        apiFetch('/api/v1/jobs'),
        apiFetch('/api/v1/allowlist')
      ]);
      if (mySeq !== refreshSeq) return; // P1-12: drop stale out-of-order response
      let auditRes = st.audit;
      if (!st.auditPaused) {
        auditRes = await apiFetch('/api/v1/audit?limit=50');
        if (mySeq !== refreshSeq) return;
      }
      // P0-07: If tunnel/listener list changed while an inline 2-step confirmation is armed,
      // disarm immediately so stale confirmations never land on a shifted target.
      const prevTunnelsSig = JSON.stringify((st.tunnels || []).map((t) => [t.id, t.source_label]));
      const nextTunnelsSig = JSON.stringify((tunRes.items || []).map((t) => [t.id, t.source_label]));
      const prevLsSig = JSON.stringify(((st.snapshot && st.snapshot.listeners) || []).map((l) => l.id));
      const nextLsSig = JSON.stringify((snap.listeners || []).map((l) => l.id));
      if (st.armedAct && (prevTunnelsSig !== nextTunnelsSig || prevLsSig !== nextLsSig)) {
        disarm();
      }
      st.session = sess;
      st.snapshot = snap;
      st.nodes = nodesRes.items || [];
      st.tunnels = tunRes.items || [];
      st.desiredTunnels = tunRes.desired || [];
      st.jobs = jobsRes.items || [];
      st.jobsMeta = jobsRes;
      st.allowlist = allowRes;
      st.audit = auditRes;
      st.refreshFailed = false;
      st.lastRefreshOkMs = Date.now();
      if (!forceRender && isUserInteracting()) {
        st.pendingRender = true;
        renderFooterOnly();
      } else {
        st.pendingRender = false;
        render();
      }
    } catch (err) {
      if (mySeq !== refreshSeq) return;
      st.refreshFailed = true;
      renderFooterOnly();
      toast(err.message || '刷新失败');
    }
  }

  function scheduleSseRefresh() {
    clearTimeout(sseDebounce);
    sseDebounce = setTimeout(() => { refreshAll(false); }, 250);
  }

  function connectSse() {
    if (es) { es.close(); es = null; }
    es = new EventSource('/api/events');
    es.addEventListener('ready', () => { st.sseState = 'live'; renderFooterOnly(); });
    es.addEventListener('view.changed', () => { st.sseState = 'live'; scheduleSseRefresh(); });
    es.addEventListener('audit.appended', () => { if (!st.auditPaused) scheduleSseRefresh(); });
    es.addEventListener('reset', () => { st.sseState = 'live'; scheduleSseRefresh(); });
    es.addEventListener('auth.expired', () => {
      if (es) es.close();
      window.location.href = '/login';
    });
    es.onerror = () => { st.sseState = 'stale'; renderFooterOnly(); };
  }

  function footerState() {
    const rev = (st.snapshot && st.snapshot.revision) || '0';
    const ts = st.lastRefreshOkMs ? (' · 更新于 ' + h.fmtTime(st.lastRefreshOkMs)) : '';
    if (st.refreshFailed) {
      return { cls: 'dot red', text: '最近刷新失败，状态可能已过期' + ts };
    }
    if (st.sseState === 'live') {
      return {
        cls: 'dot on',
        text: st.pendingRender
          ? ('已收到新状态 (#' + rev + ') · 完成当前操作后自动更新')
          : ('实时同步中 · 状态 #' + rev + ts)
      };
    }
    return { cls: 'dot warn', text: '正在建立实时同步…' + ts };
  }

  function renderFooterOnly() {
    const f = $('#ut-foot-status');
    if (!f) return;
    const info = footerState();
    f.className = info.cls;
    f.textContent = info.text;
  }

  // P1-12: Tick live TTL countdown badges every second in place without re-rendering or interrupting drafts.
  setInterval(() => {
    const now = Date.now();
    let expiredAny = false;
    $$('[data-ttl-exp]').forEach((el) => {
      const exp = Number(el.dataset.ttlExp || 0);
      if (!exp) return;
      const rem = Math.max(0, Math.floor((exp - now) / 1000));
      el.textContent = rem > 0 ? ('限时 · 剩 ' + fmtTtlShort(rem)) : '限时 · 回收中…';
      if (rem === 0) expiredAny = true;
    });
    if (expiredAny && !isUserInteracting()) scheduleSseRefresh();
  }, 1000);

  function renderHeader() {
    const tabs = [
      ['topology', '网络拓扑'],
      ['mappings', '代理与映射'],
      ['files', '文件传输'],
      ['security', '安全与集群']
    ];
    const s = st.session || {};
    const isViewer = s.is_shared || s.role === 'viewer' || s.mode === 'monitor';
    const roleModeLabel = isViewer
      ? '只读视角'
      : s.role === 'operator'
        ? '操作权限'
        : s.mode === 'manage_exec'
          ? '管理+终端'
          : '管理模式';
    return `<header class="head">
      <button class="brand" data-act="tab:topology"><span class="brand-mark">U</span><span>Undertow</span></button>
      <nav class="nav" aria-label="主导航">
        ${tabs.map(([id, label]) => `<button data-act="tab:${id}" ${st.tab === id ? 'aria-current="page"' : ''}>${label}</button>`).join('')}
      </nav>
      <div class="head-right">
        <span class="tag hide-sm ${s.is_https ? 'ok' : ''}">${s.is_https ? 'HTTPS · 安全连接' : '本地环回 HTTP'}</span>
        <span class="tag hide-sm ${isViewer ? '' : 'blue'}">${roleModeLabel}</span>
        <span class="tag">${esc((s.actor || '—') + ' · ' + (s.role || ''))}</span>
        <button class="btn ghost sm" data-act="logout">退出</button>
      </div>
    </header>`;
  }

  function renderNodePicker(idAttr, selectedNodeId, markSocksBusy = false) {
    if (st.nodes.length <= 1) return '';
    const socksNodes = markSocksBusy
      ? new Set((st.tunnels || []).filter((t) => t.kind === 'socks').map((t) => t.node_id))
      : new Set();
    return `<div class="field"><label for="${idAttr}">所属节点</label>
      <select id="${idAttr}" class="select">
        ${st.nodes.map((n) => {
          const busy = socksNodes.has(n.id);
          return `<option value="${esc(n.id)}" ${n.id === selectedNodeId ? 'selected' : ''} ${busy ? 'disabled' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}${n.memo ? ' · ' + esc(n.memo) : ''}${busy ? '（已有代理）' : ''}</option>`;
        }).join('')}
      </select>
    </div>`;
  }

  function nodeHumanLabel(nodeId) {
    const nd = (st.nodes || []).find((n) => n.id === nodeId);
    if (!nd) return nodeId || '—';
    return `#${nd.numeric_id} ${nd.hostname || nd.id}${nd.memo ? ' · ' + nd.memo : ''}`;
  }

  function renderModal() {
    const m = st.modal;
    if (!m) return '';
    let title = '', body = '', foot = '';

    if (m.type === 'onboard') {
      title = m.result ? '节点接入包已就绪' : '添加节点';
      const listeners = (st.snapshot && st.snapshot.listeners) || [];
      if (!m.result) {
        const picked = listeners.find((l) => l.id === m.listenerId);
        const manualMode = !listeners.length || m.listenerId === '__manual__';
        const defaultAddr = m.addrDraft !== undefined
          ? m.addrDraft
          : smartConnectAddr((picked && picked.local_addr) || (listeners[0] && listeners[0].local_addr) || '');
        const isLoopAddr = /^(?:127\.|localhost:|\[::1\]:)/i.test(defaultAddr.trim());
        const ttlVal = String(m.ttl || '600');
        body = `<div class="notice">系统自动签发一次性接入令牌并生成默认开启断线重连的 <code>node.toml</code>，节点启动后自动上线。</div>
          ${listeners.length ? `<div class="field"><label for="ob-listener">接入端口（自动匹配对应协议）</label>
            <select id="ob-listener" class="select">
              ${listeners.map((l) => `<option value="${esc(l.id)}" ${m.listenerId === l.id ? 'selected' : ''}>${esc(l.name)} · ${esc(l.local_addr)} (${esc(l.protocol.toUpperCase())})</option>`).join('')}
              <option value="__manual__" ${m.listenerId === '__manual__' ? 'selected' : ''}>手动指定协议与地址…</option>
            </select>
          </div>` : ''}
          ${manualMode ? `<div class="field"><label for="ob-scene">传输协议</label>
            <select id="ob-scene" class="select">
              <option value="raw" ${m.scene === 'raw' ? 'selected' : ''}>raw（内网高速直连）</option>
              <option value="wss" ${m.scene === 'wss' ? 'selected' : ''}>wss（过反代 / CDN / 防火墙）</option>
              <option value="quic" ${m.scene === 'quic' ? 'selected' : ''}>quic（弱网 / 跨公网低延迟）</option>
            </select>
          </div>` : ''}
          <div class="field"><label for="ob-addr">节点连接地址 (公网或内网 host:port)</label><input id="ob-addr" class="input mono" value="${esc(defaultAddr)}" placeholder="例如 1.2.3.4:9000"></div>
          ${isLoopAddr ? `<div class="notice warn">当前地址为本机回环（<code>127.0.0.1</code>），仅限本机测试；若节点部署在远程机器，请改为控制端的公网或内网可达 IP。</div>` : ''}
          <div class="field"><label for="ob-ttl">一次性令牌有效期</label>
            <select id="ob-ttl" class="select">
              <option value="600" ${ttlVal === '600' ? 'selected' : ''}>10 分钟（推荐）</option>
              <option value="3600" ${ttlVal === '3600' ? 'selected' : ''}>1 小时</option>
              <option value="86400" ${ttlVal === '86400' ? 'selected' : ''}>24 小时</option>
            </select>
          </div>`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="ob-issue">生成配置与令牌</button>`;
      } else {
        const r = m.result;
        body = `<div class="notice warn">${esc(r.security_note)}</div>
          <dl class="kv"><dt>令牌序号</dt><dd class="mono">${esc(r.serial)}</dd><dt>控制端根指纹</dt><dd class="mono">${esc(h.shortFp(r.server_pubkey))}</dd></dl>
          <p class="xs">将两个文件放进同一目录后执行（<code>undertow-node</code> 会自动读取当前目录 <code>node.toml</code>）：</p>
          <div class="code-wrap"><div class="pre">${esc(r.bootstrap_hint)}</div><button class="copy-btn" data-copy="${esc(r.bootstrap_hint)}">复制</button></div>
          <div class="row wrap">
            <a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.token_delivery_id)}">下载 enroll.token（仅限一次）</a>
            <a class="btn" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.config_delivery_id)}">下载 node.toml（仅限一次）</a>
          </div>`;
        foot = `<button class="btn primary" data-act="close-modal">完成</button>`;
      }
    } else if (m.type === 'add_listener') {
      const proto = m.proto || 'wss';
      const showWs = proto === 'ws' || proto === 'wss';
      const showDomain = proto === 'raw_tls' || proto === 'wss' || proto === 'quic';
      const defPort = proto === 'raw' ? '9000' : proto === 'quic' ? '8443' : '9443';
      const defBind = m.bindDraft !== undefined ? m.bindDraft : ('127.0.0.1:' + defPort);
      const scope = /^0\.0\.0\.0:/.test(defBind) ? 'all' : /^127\.0\.0\.1:/.test(defBind) ? 'loop' : 'custom';
      title = '新增控制端监听端口';
      body = `<div class="notice">免重启立即生效，自动沿用当前 V3 证书安全策略。默认仅监听本机回环；需要外部节点连入时请显式切到「所有网卡」或填指定网卡 IP。</div>
        <div class="field"><label for="ls-proto">传输协议</label>
          <select id="ls-proto" class="select">
            <option value="raw" ${proto === 'raw' ? 'selected' : ''}>raw — 纯 TCP（V3 证书 + AEAD 加密，速度最快）</option>
            <option value="raw_tls" ${proto === 'raw_tls' ? 'selected' : ''}>raw + TLS 1.3 — 外层标准 TLS</option>
            <option value="ws" ${proto === 'ws' ? 'selected' : ''}>ws — WebSocket (RFC 6455)</option>
            <option value="wss" ${proto === 'wss' ? 'selected' : ''}>wss — WebSocket + TLS 1.3（适合反代 / CDN）</option>
            <option value="quic" ${proto === 'quic' ? 'selected' : ''}>quic — UDP + TLS 1.3（抗弱网低延迟）</option>
          </select>
        </div>
        <div class="field">
          <label for="ls-bind">监听地址 (ip:port)</label>
          <div class="seg">
            <button data-act="ls-scope:loop" aria-pressed="${scope === 'loop'}">仅本机 127.0.0.1</button>
            <button data-act="ls-scope:all" aria-pressed="${scope === 'all'}">所有网卡 0.0.0.0</button>
          </div>
          <input id="ls-bind" class="input mono mt-xs" value="${esc(defBind)}" placeholder="127.0.0.1:9443">
        </div>
        <label class="row"><input id="ls-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动恢复此监听</span></label>
        <details class="details-box" ${(m.nameDraft || m.wsPathDraft || m.domainDraft) ? 'open' : ''}>
          <summary>高级选项（名称 / 路径 / SNI，可选）</summary>
          <div class="details-body">
            <div class="field"><label for="ls-name">显示名称（留空自动命名）</label><input id="ls-name" class="input" value="${esc(m.nameDraft || '')}" placeholder="例如 公网 WSS 入口"></div>
            ${showWs ? `<div class="field"><label for="ls-wspath">WebSocket 路径（可选）</label><input id="ls-wspath" class="input mono" value="${esc(m.wsPathDraft || '')}" placeholder="/ws"></div>` : ''}
            ${showDomain ? `<div class="field"><label for="ls-domain">TLS SNI 域名（可选）</label><input id="ls-domain" class="input mono" value="${esc(m.domainDraft || '')}" placeholder="edge.example.com"></div>` : ''}
          </div>
        </details>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="ls-submit">开启监听</button>`;
    } else if (m.type === 'add_dial') {
      const proto = m.proto || 'raw';
      title = '主动连入被动根节点';
      body = `<div class="notice">适用于控制端可主动访问、但节点无法反向回连的场景（如已启动 <code>undertow-node -l</code> 的被动节点）。</div>
        <div class="field"><label for="dl-target">被动节点地址 (ip:port)</label><input id="dl-target" class="input mono" value="${esc(m.targetDraft || '')}" placeholder="10.0.0.8:9999"></div>
        <div class="field"><label for="dl-proto">传输协议</label>
          <select id="dl-proto" class="select">
            <option value="raw" ${proto === 'raw' ? 'selected' : ''}>raw (TCP)</option>
            <option value="raw_tls" ${proto === 'raw_tls' ? 'selected' : ''}>raw + TLS</option>
            <option value="ws" ${proto === 'ws' ? 'selected' : ''}>ws</option>
            <option value="wss" ${proto === 'wss' ? 'selected' : ''}>wss (TLS)</option>
            <option value="quic" ${proto === 'quic' ? 'selected' : ''}>quic (UDP)</option>
          </select>
        </div>
        <label class="row"><input id="dl-auto" type="checkbox" checked><span>控制端重启后自动重连</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="dl-submit">开始连接</button>`;
    } else if (m.type === 'acl') {
      const a = m.acl || {};
      const en = m.aclEnabled !== undefined ? m.aclEnabled : !!a.enabled;
      title = '代理目标出口 ACL（SSRF 防护）';
      body = `${a.load_error ? `<div class="notice red">${esc(a.load_error)}。重新保存有效策略后将恢复正常状态。</div>` : ''}
        <div class="notice">作用于所有新建的 SOCKS5 / HTTP 代理连接与正向映射（不中断既有连接）。对 IP 字面量实时生效；域名按名称规则匹配，若需防止 DNS 解析至受限 IP，请同时在出口节点开启 <code>--sandbox</code>。禁止规则优先于允许规则。${a.persistent === false ? ' 当前为仅内存模式（未配置持久化路径），重启后不会保留。' : ''}</div>
        <label class="row"><input id="acl-en" type="checkbox" ${en ? 'checked' : ''}><span><b>启用目标出口拦截</b></span></label>
        <div id="acl-sub-rules" class="stack ${en ? '' : 'disabled-group'}">
          <label class="row"><input id="acl-meta" type="checkbox" ${a.block_cloud_metadata ? 'checked' : ''}><span>禁止访问云厂商元数据（169.254.169.254 / 100.100.100.200）</span></label>
          <label class="row"><input id="acl-loop" type="checkbox" ${a.block_loopback ? 'checked' : ''}><span>禁止访问本机回环地址（127.0.0.0/8 / ::1 / localhost）</span></label>
          <label class="row"><input id="acl-lan" type="checkbox" ${a.block_private_lan ? 'checked' : ''}><span>禁止访问私网段（10.0.0.0/8 / 172.16.0.0/12 / 192.168.0.0/16）</span></label>
          <div class="field"><label for="acl-allow">仅允许访问的目标（每行一条 CIDR/IP/域名，留空表示不限）</label><textarea id="acl-allow" class="textarea mono">${esc((a.allow_rules || []).join('\n'))}</textarea></div>
          <div class="field"><label for="acl-deny">明确禁止的目标（每行一条，优先于允许规则）</label><textarea id="acl-deny" class="textarea mono">${esc((a.deny_rules || []).join('\n'))}</textarea></div>
        </div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="acl-submit">${en ? '保存并启用' : '保存（保持关闭）'}</button>`;
    } else if (m.type === 'issue_cert') {
      const ttlVal = String(m.ttl || '2592000');
      title = '离线签发节点 V3 证书包';
      body = `<div class="notice">在离线内网节点运行 <code>undertow-node --init-identity node.id</code> 获取 64 位公钥，粘贴到下方即可签发证书包。</div>
        <div class="field"><label for="ic-pub">节点公钥（64 位十六进制）</label><input id="ic-pub" class="input mono" value="${esc(m.pubDraft || '')}" placeholder="粘贴 64 位 hex 公钥"></div>
        <div class="field"><label for="ic-ttl">证书有效期</label>
          <select id="ic-ttl" class="select">
            <option value="2592000" ${ttlVal === '2592000' ? 'selected' : ''}>30 天（推荐）</option>
            <option value="7776000" ${ttlVal === '7776000' ? 'selected' : ''}>90 天</option>
            <option value="31536000" ${ttlVal === '31536000' ? 'selected' : ''}>365 天</option>
            <option value="" ${ttlVal === '' ? 'selected' : ''}>长期有效（不过期）</option>
          </select>
        </div>
        ${m.result ? `<div class="notice ok">已签发节点 UUID <code>${esc(m.result.uuid)}</code> · 证书序号 <code>${esc(m.result.serial)}</code></div>
          <a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(m.result.bundle_delivery_id)}">下载 node-${esc(m.result.uuid)}.bundle（仅限一次）</a>` : ''}`;
      foot = `<button class="btn" data-act="close-modal">关闭</button><button class="btn primary" data-act="ic-submit">签发证书包</button>`;
    } else if (m.type === 'export_snapshot') {
      const r = m.result || {};
      title = '导出机密冷备快照';
      body = `<div class="notice warn">${esc(r.confidential_warning || '')}</div>
        <dl class="kv"><dt>快照修订号</dt><dd class="mono">#${esc(r.revision || '0')}</dd><dt>包含节点证书</dt><dd>${esc(r.node_count || 0)} 台</dd></dl>
        <a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.snapshot_delivery_id || '')}">下载冷备快照（仅限一次）</a>`;
      foot = `<button class="btn" data-act="close-modal">关闭</button>`;
    } else if (m.type === 'map') {
      const ttlVal = Number(m.ttl || 0);
      const autoPort = m.autoPort !== false;
      title = '新建端口映射';
      body = `${renderNodePicker('mm-node', m.nodeId)}
        <div class="seg">
          <button data-act="mm-kind:forward" aria-pressed="${m.kind === 'forward'}">正向：控制端 → 节点内网</button>
          <button data-act="mm-kind:backward" aria-pressed="${m.kind === 'backward'}">反向：节点侧 → 控制端</button>
        </div>
        <p class="xs">${m.kind === 'forward' ? '适用场景：从本机/控制端访问目标节点可达的内网服务（如内网 Web、数据库、RDP）。' : '适用场景：让目标节点所在内网的机器通过节点端口回连到控制端这边的服务。'}</p>
        ${m.kind === 'forward' ? `
          <div class="field">
            <label>控制端入口端口</label>
            <div class="seg">
              <button data-act="mm-portmode:auto" aria-pressed="${autoPort}">自动分配空闲端口（推荐）</button>
              <button data-act="mm-portmode:custom" aria-pressed="${!autoPort}">指定监听地址</button>
            </div>
            ${!autoPort ? `<input id="mm-src" class="input mono mt-xs" value="${esc(m.fwdSrc || '127.0.0.1:8080')}" placeholder="例如 127.0.0.1:8080">` : ''}
          </div>
          <div class="field"><label for="mm-dst">节点内网目标地址</label><input id="mm-dst" class="input mono" value="${esc(m.fwdDst || '')}" placeholder="例如 172.16.0.10:80"></div>
        ` : `
          <div class="field"><label for="mm-src">节点侧监听端口</label><input id="mm-src" class="input mono" value="${esc(m.bwdSrc || '')}" placeholder="例如 18080"></div>
          <div class="field"><label for="mm-dst">控制端目标地址</label><input id="mm-dst" class="input mono" value="${esc(m.bwdDst || '')}" placeholder="例如 127.0.0.1:3000"></div>
        `}
        <div class="field"><label for="mm-ttl">有效期</label>
          <select id="mm-ttl" class="select">
            <option value="0" ${ttlVal === 0 ? 'selected' : ''}>永久（手动停止前保持有效）</option>
            <option value="1800" ${ttlVal === 1800 ? 'selected' : ''}>临时 30 分钟（到期自动关闭）</option>
            <option value="7200" ${ttlVal === 7200 ? 'selected' : ''}>临时 2 小时（到期自动关闭）</option>
            <option value="86400" ${ttlVal === 86400 ? 'selected' : ''}>临时 24 小时（到期自动关闭）</option>
          </select>
        </div>
        ${ttlVal > 0 ? `<p class="xs">临时映射到期后自动停止并断开连接，不会跨重启恢复。</p>` : `<label class="row"><input id="mm-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动恢复</span></label>`}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="mm-submit">立即创建</button>`;
    } else if (m.type === 'socks') {
      const ttlVal = Number(m.ttl || 0);
      const genPw = m.genPw !== false;
      const autoPort = m.autoPort !== false;
      title = '新建 SOCKS5 / HTTP 代理';
      body = `<div class="notice">单端口自动兼容 SOCKS5 (TCP/UDP) 与 HTTP CONNECT，客户端无需区分端口。</div>
        ${renderNodePicker('sk-node', m.nodeId, true)}
        <div class="field">
          <label>控制端入口端口</label>
          <div class="seg">
            <button data-act="sk-portmode:auto" aria-pressed="${autoPort}">自动分配空闲端口（推荐）</button>
            <button data-act="sk-portmode:custom" aria-pressed="${!autoPort}">指定监听地址</button>
          </div>
          ${!autoPort ? `<input id="sk-bind" class="input mono mt-xs" value="${esc(m.bindDraft || '127.0.0.1:10808')}" placeholder="例如 127.0.0.1:10808">` : ''}
        </div>
        <div class="field"><label for="sk-user">认证用户名（${genPw ? '留空自动设为 ut' : '留空表示无认证'}）</label><input id="sk-user" class="input" value="${esc(m.userDraft || '')}" placeholder="${genPw ? '留空自动使用 ut' : '留空表示无密码认证'}"></div>
        <label class="row"><input id="sk-gen" type="checkbox" ${genPw ? 'checked' : ''}><span>自动生成高强度随机密码（仅展示一次，加密保存）</span></label>
        ${!genPw ? `<div class="field"><label for="sk-pass">自定义认证密码（留空表示无认证）</label><input id="sk-pass" class="input" type="password" value="${esc(m.passDraft || '')}" placeholder="输入自定义密码或留空"></div>` : ''}
        <div class="field"><label for="sk-ttl">有效期</label>
          <select id="sk-ttl" class="select">
            <option value="0" ${ttlVal === 0 ? 'selected' : ''}>永久（手动停止前保持有效）</option>
            <option value="1800" ${ttlVal === 1800 ? 'selected' : ''}>临时 30 分钟（到期自动关闭）</option>
            <option value="7200" ${ttlVal === 7200 ? 'selected' : ''}>临时 2 小时（到期自动关闭）</option>
            <option value="86400" ${ttlVal === 86400 ? 'selected' : ''}>临时 24 小时（到期自动关闭）</option>
          </select>
        </div>
        ${ttlVal > 0 ? `<p class="xs">临时代理到期后自动停止并清理连接，不会跨重启恢复。</p>` : `<label class="row"><input id="sk-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动恢复</span></label>`}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="sk-submit">开启代理</button>`;
    } else if (m.type === 'cascade') {
      const ndLabel = nodeHumanLabel(m.nodeId);
      const shortNd = (st.nodes || []).find((n) => n.id === m.nodeId);
      const shortTag = shortNd ? ('#' + shortNd.numeric_id) : m.nodeId;
      title = '级联下级节点 · ' + ndLabel;
      const modeHint = m.mode === 'listen'
        ? '适用场景：内网下级节点能主动连到当前节点 → 在当前节点上开一个端口等待连入。'
        : m.mode === 'connect'
          ? '适用场景：当前节点能访问下级被动节点（已运行 -l）→ 让当前节点主动连过去。'
          : '适用场景：只能通过 SSH 跳板访问目标机器 → 经 SSH 隧道安全拉入下级节点。';
      const submitVerb = m.mode === 'listen'
        ? `在 ${shortTag} 上开启监听`
        : m.mode === 'connect'
          ? `令 ${shortTag} 主动连接`
          : '通过 SSH 级联';
      body = `<div class="seg">
          <button data-act="cas-mode:listen" aria-pressed="${m.mode === 'listen'}">等待下级连入</button>
          <button data-act="cas-mode:connect" aria-pressed="${m.mode === 'connect'}">主动连被动节点</button>
          <button data-act="cas-mode:sshtunnel" aria-pressed="${m.mode === 'sshtunnel'}">SSH 隧道级联</button>
        </div>
        <p class="xs">${modeHint}</p>
        ${m.mode === 'sshtunnel' ? `
          <div class="field"><label for="cas-ssh">SSH 跳板地址</label><input id="cas-ssh" class="input mono" value="${esc(m.sshAddr || '')}" placeholder="10.0.0.2:22"></div>
          <div class="field"><label for="cas-port">目标被动节点端口</label><input id="cas-port" class="input mono" value="${esc(m.sshPort || '')}" placeholder="9999"></div>
          <div class="field"><label for="cas-user">SSH 用户名</label><input id="cas-user" class="input" value="${esc(m.sshUser || '')}"></div>
          <div class="field"><label for="cas-pass">SSH 密码（仅本次使用，绝不入日志）</label><input id="cas-pass" class="input" type="password"></div>
        ` : m.mode === 'listen' ? `
          <div class="field"><label for="cas-addr">监听地址 (ip:port)</label><input id="cas-addr" class="input mono" value="${esc(m.listenAddr || '')}" placeholder="0.0.0.0:9009"></div>
          <details class="details-box" ${m.listenMethod === 1 ? 'open' : ''}>
            <summary>高级选项：端口复用模式</summary>
            <div class="details-body">
              <div class="field"><label for="cas-method">监听方式</label>
                <select id="cas-method" class="select">
                  <option value="0" ${(m.listenMethod || 0) === 0 ? 'selected' : ''}>常规监听（独立端口，推荐）</option>
                  <option value="1" ${m.listenMethod === 1 ? 'selected' : ''}>端口复用模式（SO_REUSEPORT 复用现有业务端口）</option>
                </select>
              </div>
            </div>
          </details>
        ` : `<div class="field"><label for="cas-addr">被动节点地址 (ip:port)</label><input id="cas-addr" class="input mono" value="${esc(m.connectAddr || '')}" placeholder="10.0.0.9:9009"></div>`}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary" data-act="cas-submit">${esc(submitVerb)}</button>`;
    } else if (m.type === 'revoke') {
      const ndLabel = nodeHumanLabel(m.nodeId);
      title = m.report ? '节点吊销结果报告' : '危险操作：永久吊销节点身份';
      if (!m.report) {
        const pv = m.preview || {};
        body = `<dl class="kv">
          <dt>目标节点</dt><dd><b>${esc(ndLabel)}</b></dd>
          <dt>节点 UUID</dt><dd class="mono">${esc(m.nodeId)}</dd>
          <dt>公钥指纹</dt><dd class="mono">${esc(pv.pubkey_fingerprint || '未绑定')}</dd>
          <dt>证书序号</dt><dd class="mono">${esc(pv.cert_serial || '无')}</dd>
          <dt>受影响下级</dt><dd>${esc(pv.affected_descendants || 0)} 台（下级身份保留，仅链路断开）</dd>
        </dl>
        <label class="check-confirm"><input id="rev-ack" type="checkbox" ${m.acked ? 'checked' : ''}><span>我确认永久吊销 <b>${esc(ndLabel)}</b> 的证书：将立即断开其连接并拒绝后续重连，此操作不可撤销。</span></label>`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger" id="rev-confirm-btn" data-act="rev-confirm" ${m.acked ? '' : 'disabled'}>永久吊销身份</button>`;
      } else {
        const r = m.report;
        body = `<div class="notice ${r.state === 'completed' ? 'ok' : 'warn'}">${esc(r.message)}</div>
          <dl class="kv">
            <dt>1. 内存实时拦截</dt><dd>${esc(r.enforcement)}</dd>
            <dt>2. 身份存储落盘</dt><dd>${esc(r.durability.identity_store)}</dd>
            <dt>2. 集群存储落盘</dt><dd>${esc(r.durability.fleet_store)}</dd>
            <dt>3. 连接清理</dt><dd>${esc(r.disconnect.state)}（影响下级 ${esc(r.disconnect.affected_descendants)} 台）</dd>
            <dt>4. 吊销维度</dt><dd>id=${esc(r.binding.id)} / key=${esc(r.binding.key)} / serial=${esc(r.binding.serial)}</dd>
            <dt>5. 安全审计</dt><dd>${esc(r.audit.state)}</dd>
          </dl>`;
        foot = `<button class="btn primary" data-act="close-modal">关闭</button>`;
      }
    } else if (m.type === 'shutdown') {
      title = '优雅下线节点 · ' + nodeHumanLabel(m.nodeId);
      body = `<div class="notice warn">仅通知目标节点退出进程，不会吊销其证书；后续需要时仍可重新拉起接入。</div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger" data-act="shutdown-confirm">确认发送下线指令</button>`;
    } else if (m.type === 'restore_grant') {
      const ttlVal = String(m.ttl || '3600');
      title = '签发节点监听恢复授权';
      body = `<div class="field"><label for="rg-uuid">节点 UUID</label><input id="rg-uuid" class="input mono" value="${esc(st.selectedId && st.selectedId !== 'ctrl' ? st.selectedId : '')}"></div>
        <div class="field"><label for="rg-listen">授权恢复监听地址</label><input id="rg-listen" class="input mono" placeholder="0.0.0.0:9001"></div>
        <div class="field"><label for="rg-ttl">授权有效期</label>
          <select id="rg-ttl" class="select">
            <option value="3600" ${ttlVal === '3600' ? 'selected' : ''}>1 小时（推荐）</option>
            <option value="21600" ${ttlVal === '21600' ? 'selected' : ''}>6 小时</option>
            <option value="86400" ${ttlVal === '86400' ? 'selected' : ''}>24 小时</option>
            <option value="604800" ${ttlVal === '604800' ? 'selected' : ''}>7 天</option>
          </select>
        </div>
        ${m.deliveryId ? `<a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(m.deliveryId)}">下载 restore-grant.txt（仅限一次）</a>` : ''}`;
      foot = `<button class="btn" data-act="close-modal">关闭</button><button class="btn primary" data-act="rg-submit">签发授权</button>`;
    } else if (m.type === 'snapshot') {
      const hasConflicts = !!(m.preview && Number(m.preview.binding_conflicts || 0) > 0);
      title = '导入冷备快照';
      body = `<div class="notice warn">导入前将先使用本机信任根只读验签，预览差异并与当前内容摘要绑定后再正式合并（单次上限 12 MiB）。</div>
        <div class="field"><label for="sn-file">方式一：直接选择导出的冷备快照文件（推荐，选完自动验签预览）</label><input id="sn-file" class="input" type="file" accept=".hex,.txt"></div>
        <div class="field"><label for="sn-hex">方式二：或手动粘贴快照十六进制内容</label><textarea id="sn-hex" class="textarea mono">${esc(m.hex || '')}</textarea></div>
        ${m.preview ? `<dl class="kv">
          <dt>修订号变更</dt><dd class="mono">#${esc(m.preview.local_revision)} → #${esc(m.preview.snapshot_revision)}</dd>
          <dt>快照节点 / 新增 / 冲突</dt><dd>${esc(m.preview.snapshot_nodes)} / +${esc(m.preview.new_nodes)} / 冲突 ${esc(m.preview.binding_conflicts)}</dd>
          <dt>吊销记录合并</dt><dd>+${esc(m.preview.added_revocations)} 条</dd>
          <dt>已核验内容摘要</dt><dd class="mono">${esc((m.previewSha256 || '').slice(0, 16))}…</dd>
        </dl>${hasConflicts ? `<div class="notice red">检测到 ${esc(m.preview.binding_conflicts)} 处节点身份绑定冲突，已禁用导入按钮。请先排查冲突节点。</div>` : ''}` : ''}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn" data-act="sn-preview">1. 验签预览</button>${m.preview ? `<button class="btn primary" data-act="sn-import" ${hasConflicts ? 'disabled' : ''}>2. 确认导入</button>` : ''}`;
    } else if (m.type === 'info') {
      title = m.title;
      body = `<div class="notice">${esc(m.text)}</div>
        ${m.secretBlock ? `<div class="notice warn">一次性认证凭据（关闭窗口后不再显示明文）：</div><div class="code-wrap"><div class="pre">${esc(m.secretBlock)}</div><button class="copy-btn" data-copy="${esc(m.secretBlock)}">复制凭据</button></div>` : ''}
        ${m.code ? `<div class="code-wrap"><div class="pre">${esc(m.code)}</div><button class="copy-btn" data-copy="${esc(m.code)}">复制命令</button></div>` : ''}`;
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
    const foot = footerState();
    app.innerHTML = renderHeader()
      + `<main class="main">${viewFn(st, h)}</main>`
      + `<footer class="foot"><span id="ut-foot-status" class="${foot.cls}">${esc(foot.text)}</span><span>Undertow 控制台</span></footer>`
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
        if (e.isComposing || e.keyCode === 229 || isComposingMemo) return;
        if (e.key === 'Enter') { e.preventDefault(); saveMemo(); }
        else if (e.key === 'Escape') { st.editingMemo = false; st.memoConflict = null; render(); flushPendingRender(); }
      });
    }
    const termIn = $('#term-in');
    if (termIn) {
      termIn.focus();
      termIn.addEventListener('keydown', (e) => {
        if (e.isComposing || e.keyCode === 229) return;
        if (e.key === 'Enter') { e.preventDefault(); sendTerminalInput(); }
        else if (e.key === 'ArrowUp' && st.terminal && st.terminal.history.length) {
          e.preventDefault();
          st.terminal.histIdx = Math.max(0, st.terminal.histIdx - 1);
          termIn.value = st.terminal.history[st.terminal.histIdx] || '';
        } else if (e.key === 'ArrowDown' && st.terminal && st.terminal.history.length) {
          e.preventDefault();
          st.terminal.histIdx = Math.min(st.terminal.history.length, st.terminal.histIdx + 1);
          termIn.value = st.terminal.history[st.terminal.histIdx] || '';
        }
      });
    }
    const dz = $('#ft-dropzone');
    if (dz) {
      dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('over'); });
      dz.addEventListener('dragleave', () => { dz.classList.remove('over'); });
      dz.addEventListener('drop', (e) => {
        e.preventDefault();
        dz.classList.remove('over');
        const fi = $('#ft-file');
        if (fi && e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
          const dt = new DataTransfer();
          dt.items.add(e.dataTransfer.files[0]);
          fi.files = dt.files;
          fi.dispatchEvent(new Event('change', { bubbles: true }));
          toast('已选定文件：' + e.dataTransfer.files[0].name);
        }
      });
    }
  }

  // Track user edits cleanly without interrupting typing (P0-09, P0-10, P1-18, P1-19).
  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!el || !el.id) return;
    if (el.id === 'ft-remote') {
      delete el.dataset.autofilled;
      st.fileUploadAuto = false;
      st.fileUploadRemote = el.value;
    } else if (el.id === 'ft-dl-remote') {
      st.fileDownloadRemote = el.value;
    } else if (el.id === 'ssh-addr' && st.terminal) {
      st.terminal.sshAddr = el.value;
    } else if (el.id === 'ssh-user' && st.terminal) {
      st.terminal.sshUser = el.value;
    } else if (el.id === 'ls-bind' && st.modal && st.modal.type === 'add_listener') {
      st.modal.bindDraft = el.value;
      st.modal.bindUserEdited = true;
    } else if (el.id === 'ob-addr' && st.modal && st.modal.type === 'onboard') {
      st.modal.addrDraft = el.value;
    } else if (el.id === 'ic-pub' && st.modal && st.modal.type === 'issue_cert') {
      st.modal.pubDraft = el.value;
    } else if (el.id === 'sn-hex' && st.modal && st.modal.type === 'snapshot') {
      st.modal.hex = el.value;
      if (st.modal.preview) {
        st.modal.preview = null;
        st.modal.previewSha256 = '';
        st.modal.previewLocalRev = '';
        render();
        const sn = $('#sn-hex');
        if (sn) { sn.focus(); sn.setSelectionRange(sn.value.length, sn.value.length); }
      }
    }
  });

  // Dynamic reactive form controls (change events) — keeps forms smart without extra clicks!
  document.addEventListener('change', (e) => {
    const el = e.target;
    if (!el || !el.id) return;
    if (el.id === 'ft-node') {
      st.fileTargetNode = el.value;
      return;
    }
    // P1-18: File upload auto-fills remote path ONLY if blank or still system-autofilled!
    if (el.id === 'ft-file' && el.files && el.files[0]) {
      const rem = $('#ft-remote');
      if (rem && (!rem.value.trim() || st.fileUploadAuto)) {
        rem.value = '/tmp/' + el.files[0].name;
        rem.dataset.autofilled = '1';
        st.fileUploadAuto = true;
        st.fileUploadRemote = rem.value;
      }
      return;
    }
    if (!st.modal) return;
    if (el.id === 'acl-en' && st.modal.type === 'acl') {
      st.modal.aclEnabled = el.checked;
      const grp = $('#acl-sub-rules');
      if (grp) grp.classList.toggle('disabled-group', !el.checked);
      const subBtn = $('[data-act="acl-submit"]');
      if (subBtn) subBtn.textContent = el.checked ? '保存并启用' : '保存（保持关闭）';
      return;
    }
    if (el.id === 'sn-file' && st.modal.type === 'snapshot' && el.files && el.files[0]) {
      const f = el.files[0];
      if (f.size > 12 * 1024 * 1024) {
        toast('所选快照文件超过 12 MiB 上限，请改用 CLI `fleet-snapshot` 恢复');
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const hex = String(reader.result || '').trim();
        if (!st.modal || st.modal.type !== 'snapshot') return;
        st.modal.hex = hex;
        st.modal.preview = null;
        st.modal.previewSha256 = '';
        st.modal.previewLocalRev = '';
        render();
        const pvBtn = $('[data-act="sn-preview"]');
        if (pvBtn) pvBtn.click();
      };
      reader.readAsText(f);
      return;
    }
    if (el.id === 'ob-listener' && st.modal.type === 'onboard') {
      st.modal.listenerId = el.value;
      const listeners = (st.snapshot && st.snapshot.listeners) || [];
      const picked = listeners.find((l) => l.id === el.value);
      st.modal.addrDraft = picked ? smartConnectAddr(picked.local_addr) : (($('#ob-addr') && $('#ob-addr').value) || '');
      st.modal.ttl = ($('#ob-ttl') && $('#ob-ttl').value) || '600';
      render();
    } else if (el.id === 'ls-proto' && st.modal.type === 'add_listener') {
      st.modal.proto = el.value;
      st.modal.nameDraft = ($('#ls-name') && $('#ls-name').value) || '';
      st.modal.wsPathDraft = ($('#ls-wspath') && $('#ls-wspath').value) || '';
      st.modal.domainDraft = ($('#ls-domain') && $('#ls-domain').value) || '';
      st.modal.auto = !!($('#ls-auto') && $('#ls-auto').checked);
      // P0-10: NEVER overwrite user-edited bind address or widen loopback to 0.0.0.0!
      if (!st.modal.bindUserEdited) {
        const defPort = el.value === 'raw' ? '9000' : el.value === 'quic' ? '8443' : '9443';
        st.modal.bindDraft = '127.0.0.1:' + defPort;
      } else {
        st.modal.bindDraft = ($('#ls-bind') && $('#ls-bind').value) || st.modal.bindDraft;
      }
      render();
    } else if ((el.id === 'sk-gen' || el.id === 'sk-ttl' || el.id === 'sk-node') && st.modal.type === 'socks') {
      st.modal.nodeId = ($('#sk-node') && $('#sk-node').value) || st.modal.nodeId;
      st.modal.bindDraft = ($('#sk-bind') && $('#sk-bind').value) || '127.0.0.1:0';
      st.modal.userDraft = ($('#sk-user') && $('#sk-user').value) || '';
      st.modal.passDraft = ($('#sk-pass') && $('#sk-pass').value) || '';
      st.modal.genPw = !!($('#sk-gen') && $('#sk-gen').checked);
      st.modal.ttl = Number(($('#sk-ttl') && $('#sk-ttl').value) || 0);
      st.modal.auto = $('#sk-auto') ? $('#sk-auto').checked : st.modal.auto;
      render();
    } else if ((el.id === 'mm-ttl' || el.id === 'mm-node') && st.modal.type === 'map') {
      st.modal.nodeId = ($('#mm-node') && $('#mm-node').value) || st.modal.nodeId;
      if (st.modal.kind === 'forward') {
        st.modal.fwdSrc = ($('#mm-src') && $('#mm-src').value) || '';
        st.modal.fwdDst = ($('#mm-dst') && $('#mm-dst').value) || '';
      } else {
        st.modal.bwdSrc = ($('#mm-src') && $('#mm-src').value) || '';
        st.modal.bwdDst = ($('#mm-dst') && $('#mm-dst').value) || '';
      }
      st.modal.ttl = Number(($('#mm-ttl') && $('#mm-ttl').value) || 0);
      st.modal.auto = $('#mm-auto') ? $('#mm-auto').checked : st.modal.auto;
      render();
    } else if (el.id === 'rev-ack' && st.modal.type === 'revoke') {
      st.modal.acked = el.checked;
      const btn = $('#rev-confirm-btn');
      if (btn) btn.disabled = !el.checked;
    }
  });

  // Global keyboard handler: IME-safe Escape dismissal + Tab focus trap inside modal (P1-19, P2-02).
  document.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Tab' && st.modal) {
      const m = $('.modal');
      if (m) {
        const items = [...m.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href]')];
        if (items.length) {
          const first = items[0], last = items[items.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
      }
      return;
    }
    if (e.key !== 'Escape') return;
    if (st.modal) {
      closeModal();
    } else if (st.terminal) {
      if (st.terminal.connected) {
        toast('终端会话活跃中，为防误断请点右上角「关闭并断开」');
      } else {
        closeTerminal();
      }
    } else if (st.armedAct) {
      disarm();
      render();
    }
  });

  async function saveMemo() {
    const nodeId = st.memoBaseNodeId || st.selectedId;
    const baseEtag = st.memoBaseEtag;
    if (!nodeId || !baseEtag) return;
    try {
      await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/memo', {
        method: 'PUT',
        headers: { 'If-Match': baseEtag, 'Idempotency-Key': 'memo-' + Date.now() },
        json: { text: st.memoDraft }
      });
      st.editingMemo = false;
      st.memoConflict = null;
      toast('备注已保存');
      await refreshAll(true);
    } catch (err) {
      if (err.status === 412) {
        // P0-11: Preserve draft, fetch latest server memo for comparison, advance baseline ONLY for explicit overwrite.
        try {
          const latest = await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/memo');
          st.memoConflict = { remoteText: latest.text || '', remoteEtag: latest.etag || '' };
          if (latest.etag) st.memoBaseEtag = latest.etag;
          render();
        } catch (_) {}
      }
      toast(err.message);
    }
  }

  function connectTerminalWs(nodeId, mode, sshCreds) {
    if (termWs) { termWs.close(); termWs = null; }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/nodes/${encodeURIComponent(nodeId)}/terminal?kind=${mode}`);
    termWs = ws;
    ws.onmessage = (ev) => {
      if (ws !== termWs || !st.terminal) return; // P1-19: ignore stale closed WS messages
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'await_ssh_auth') {
          if (sshCreds) {
            ws.send(JSON.stringify({ type: 'ssh_start', addr: sshCreds.addr, username: sshCreds.username, password: sshCreds.password }));
            sshCreds = null;
          } else if (!st.terminal.awaitingSsh) {
            st.terminal.awaitingSsh = true;
            render();
          }
        } else if (msg.type === 'ready') {
          st.terminal.awaitingSsh = false;
          st.terminal.connected = true;
          st.terminal.statusMsg = msg.note || '终端已就绪';
          render();
        } else if (msg.type === 'output') {
          st.terminal.output += msg.data || '';
          const out = $('#term-out');
          if (out) { out.textContent = st.terminal.output; out.scrollTop = out.scrollHeight; }
        } else if (msg.type === 'exited') {
          st.terminal.connected = false;
          st.terminal.statusMsg = '远端会话已结束。';
          render();
        } else if (msg.type === 'error') {
          st.terminal.awaitingSsh = false;
          st.terminal.connected = false;
          st.terminal.error = true;
          st.terminal.statusMsg = msg.message || '终端异常';
          render();
        }
      } catch (_) {}
    };
    ws.onclose = () => {
      if (ws !== termWs) return;
      if (st.terminal && st.terminal.connected) {
        st.terminal.connected = false;
        st.terminal.statusMsg = '连接已断开';
        render();
      }
    };
  }

  function openTerminal(nodeId, kind) {
    const mode = kind === 'ssh' ? 'ssh' : 'shell';
    const nd = st.nodes.find((n) => n.id === nodeId);
    if (termWs) { termWs.close(); termWs = null; }
    st.terminal = {
      nodeId,
      kind: mode,
      awaitingSsh: mode === 'ssh',
      sshAddr: '',
      sshUser: '',
      history: [],
      histIdx: 0,
      nodeLabel: nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : nodeId,
      connected: false,
      error: false,
      statusMsg: mode === 'ssh' ? '请填写目标 SSH 登录信息' : '正在连接远端 Shell…',
      output: ''
    };
    render();
    // For SSH, wait until user clicks "连接 SSH" so we NEVER suffer a 30s idle WebSocket timeout!
    if (mode === 'shell') {
      connectTerminalWs(nodeId, 'shell', null);
    }
  }

  function submitSshConnect() {
    if (!st.terminal) return;
    const addr = ($('#ssh-addr') && $('#ssh-addr').value.trim()) || '';
    const username = ($('#ssh-user') && $('#ssh-user').value.trim()) || '';
    const password = ($('#ssh-pass') && $('#ssh-pass').value) || '';
    if (!addr || !username) { toast('请填写目标 SSH 地址和用户名'); return; }
    st.terminal.sshAddr = addr;
    st.terminal.sshUser = username;
    st.terminal.awaitingSsh = false;
    st.terminal.error = false;
    st.terminal.statusMsg = '正在经节点建立 SSH 连接…';
    render();
    connectTerminalWs(st.terminal.nodeId, 'ssh', { addr, username, password });
  }

  function sendTerminalInput() {
    const inp = $('#term-in');
    if (!inp || !termWs || termWs.readyState !== 1) return;
    const val = inp.value;
    if (st.terminal && val.trim()) {
      const h = st.terminal.history;
      if (!h.length || h[h.length - 1] !== val) h.push(val);
      if (h.length > 50) h.shift();
      st.terminal.histIdx = h.length;
    }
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
    flushPendingRender();
  }

  document.addEventListener('click', async (e) => {
    const dlEl = e.target.closest('[data-one-time-dl]');
    if (dlEl) {
      setTimeout(() => {
        if (dlEl.isConnected) {
          dlEl.classList.add('consumed');
          dlEl.textContent = '已开始下载（本次链接已失效）';
        }
      }, 60);
      return;
    }

    const copyEl = e.target.closest('[data-copy]');
    if (copyEl) {
      await copyText(copyEl.dataset.copy, copyEl);
      return;
    }

    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act;
    if (act === 'noop') return;
    if (act === 'backdrop' && e.target !== el) return;
    if (act === 'backdrop' || act === 'close-modal') {
      closeModal();
      return;
    }

    const parts = act.split(':');
    const k = parts[0], v = parts[1], v2 = parts[2];

    try {
      if (k === 'tab') { disarm(); clearToast(); st.tab = v; st.editingMemo = false; st.memoConflict = null; render(); flushPendingRender(); }
      else if (k === 'refresh') { await withBusy(el, () => refreshAll(true)); if (!st.refreshFailed) toast('状态已刷新'); }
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
        if (st.editingMemo && st.selectedId !== v) { toast('请先保存或取消当前备注编辑'); return; }
        st.selectedId = v; st.drawerOpen = true; render();
      }
      else if (k === 'memo') {
        if (v === 'edit') {
          const nd = st.nodes.find((n) => n.id === st.selectedId);
          st.editingMemo = true;
          st.memoDraft = (nd && nd.memo) || '';
          st.memoBaseNodeId = (nd && nd.id) || '';
          st.memoBaseEtag = (nd && nd.memo_etag) || '';
          st.memoConflict = null;
          render();
        } else if (v === 'cancel') { st.editingMemo = false; st.memoConflict = null; render(); flushPendingRender(); }
        else if (v === 'save') { await withBusy(el, saveMemo); }
      }
      else if (k === 'quick-socks') {
        const ex = st.tunnels.find((t) => t.node_id === v && t.kind === 'socks');
        if (ex) { st.tab = 'mappings'; st.mapFilterNode = v; st.mapFilterKind = 'socks'; render(); }
        else { openModal({ type: 'socks', nodeId: v, autoPort: true, genPw: true, ttl: 0, auto: true }); }
      }
      else if (k === 'open-socks-modal') {
        const firstFree = st.nodes.find((n) => !st.tunnels.some((t) => t.node_id === n.id && t.kind === 'socks'));
        if (!firstFree) { toast('所有在线节点均已开启代理，可直接管理现有代理'); return; }
        const selFree = st.selectedId && st.nodes.some((n) => n.id === st.selectedId) && !st.tunnels.some((t) => t.node_id === st.selectedId && t.kind === 'socks');
        openModal({ type: 'socks', nodeId: selFree ? st.selectedId : firstFree.id, autoPort: true, genPw: true, ttl: 0, auto: true });
      }
      else if (k === 'sk-portmode') {
        st.modal.autoPort = (v === 'auto');
        if (!st.modal.autoPort && !st.modal.bindDraft) st.modal.bindDraft = '127.0.0.1:10808';
        render();
      }
      else if (k === 'sk-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const nodeId = ($('#sk-node') && $('#sk-node').value) || st.modal.nodeId;
          const ttl = Number(($('#sk-ttl') && $('#sk-ttl').value) || 0);
          const genPw = !!($('#sk-gen') && $('#sk-gen').checked);
          const bindAddr = st.modal.autoPort !== false ? '127.0.0.1:0' : (($('#sk-bind') && $('#sk-bind').value.trim()) || '127.0.0.1:0');
          const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/socks', {
            method: 'POST',
            json: {
              bind: bindAddr,
              username: ($('#sk-user') && $('#sk-user').value) || '',
              password: genPw ? '' : (($('#sk-pass') && $('#sk-pass').value) || ''),
              generate_password: genPw,
              auto_restore: ttl > 0 ? false : !!($('#sk-auto') && $('#sk-auto').checked),
              ttl_secs: ttl > 0 ? ttl : null
            }
          });
          toast('SOCKS5 / HTTP 代理已开启：' + res.listen_addr);
          if (seq === modalReqSeq) {
            if (res.generated_password_once) {
              // P1-07: Separate secret credential from command template (placeholders only in curl).
              openModal({
                type: 'info',
                title: '代理已开启（密码仅展示本次）',
                text: '入口地址：' + res.listen_addr + '（同端口同时支持 SOCKS5 与 HTTP 代理）。请立即单独保存下方密码，命令示例已脱敏以免写入终端历史。',
                secretBlock: 'username: ' + (res.username || 'ut') + '\npassword: ' + res.generated_password_once,
                code: '# SOCKS5（请将 <PASSWORD> 替换为上方密码）：\ncurl --socks5-hostname ' + (res.username || 'ut') + ':<PASSWORD>@' + res.listen_addr + ' https://internal.example/\n\n# HTTP CONNECT（同端口自动识别）：\ncurl -x http://' + (res.username || 'ut') + ':<PASSWORD>@' + res.listen_addr + ' https://internal.example/'
              });
            } else {
              closeModal();
            }
          }
          await refreshAll(true);
        });
      }
      else if (k === 'open-map-modal') { openModal({ type: 'map', nodeId: v, kind: 'forward', autoPort: true, fwdSrc: '127.0.0.1:8080', fwdDst: '', bwdSrc: '', bwdDst: '', ttl: 0, auto: true }); }
      else if (k === 'mm-portmode') {
        st.modal.autoPort = (v === 'auto');
        render();
      }
      else if (k === 'mm-kind') {
        if (st.modal.kind === 'forward') {
          if ($('#mm-src')) st.modal.fwdSrc = $('#mm-src').value;
          st.modal.fwdDst = ($('#mm-dst') && $('#mm-dst').value) || '';
        } else {
          st.modal.bwdSrc = ($('#mm-src') && $('#mm-src').value) || '';
          st.modal.bwdDst = ($('#mm-dst') && $('#mm-dst').value) || '';
        }
        st.modal.kind = v;
        render();
      }
      else if (k === 'mm-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const nodeId = ($('#mm-node') && $('#mm-node').value) || st.modal.nodeId;
          const src = (st.modal.kind === 'forward' && st.modal.autoPort !== false)
            ? '127.0.0.1:0'
            : (($('#mm-src') && $('#mm-src').value.trim()) || '');
          const dst = ($('#mm-dst') && $('#mm-dst').value.trim()) || '';
          const ttl = Number(($('#mm-ttl') && $('#mm-ttl').value) || 0);
          const auto = ttl > 0 ? false : !!($('#mm-auto') && $('#mm-auto').checked);
          if (st.modal.kind === 'forward') {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/forwards', { method: 'POST', json: { local_bind: src, remote_addr: dst, auto_restore: auto, ttl_secs: ttl > 0 ? ttl : null } });
          } else {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/backwards', { method: 'POST', json: { rport: src, lport: dst, auto_restore: auto, ttl_secs: ttl > 0 ? ttl : null } });
          }
          if (seq === modalReqSeq) closeModal();
          toast('端口映射已创建');
          await refreshAll(true);
        });
      }
      else if (k === 'stop-socks') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/socks', { method: 'DELETE' });
          toast('已停止 SOCKS5 / HTTP 代理');
          await refreshAll(true);
        });
      }
      else if (k === 'stop-fwd') {
        const targetAddr = el.dataset.target || '';
        const armKey = act + '|' + targetAddr;
        if (!checkArmed(armKey)) return;
        await withBusy(el, async () => {
          const qs = targetAddr ? ('?addr=' + encodeURIComponent(targetAddr)) : '';
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/forwards/' + encodeURIComponent(v2) + qs, { method: 'DELETE' });
          toast('已停止正向映射');
          await refreshAll(true);
        });
      }
      else if (k === 'stop-bwd') {
        const targetPort = el.dataset.target || '';
        const armKey = act + '|' + targetPort;
        if (!checkArmed(armKey)) return;
        await withBusy(el, async () => {
          const qs = targetPort ? ('?rport=' + encodeURIComponent(targetPort)) : '';
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/backwards/' + encodeURIComponent(v2) + qs, { method: 'DELETE' });
          toast('已停止反向映射');
          await refreshAll(true);
        });
      }
      else if (k === 'toggle-auto') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/desired-tunnels/' + encodeURIComponent(v), { method: 'PATCH', json: { auto_restore: v2 === '1' } });
          toast(v2 === '1' ? '已设为常驻（重启自动恢复）' : '已改为仅本次会话');
          await refreshAll(true);
        });
      }
      else if (k === 'snippet') {
        const src = parts.slice(2).join(':');
        const cleanAddr = src.replace(/^控制服务器\s*|^控制端\s*/, '');
        openModal({
          type: 'info',
          title: '连接用法（不含明文口令）',
          text: '入口：' + src,
          code: v === 'socks'
            ? ('# SOCKS5 用法：\ncurl --socks5-hostname ' + cleanAddr + ' https://internal.example/\n\n# HTTP CONNECT 用法（同端口自动识别）：\ncurl -x http://' + cleanAddr + ' https://internal.example/')
            : ('# 直接访问入口地址：\n' + cleanAddr)
        });
      }
      else if (k === 'open-cascade') { openModal({ type: 'cascade', nodeId: v, mode: 'listen', listenMethod: 0, listenAddr: '', connectAddr: '', sshAddr: '', sshPort: '', sshUser: '' }); }
      else if (k === 'cas-mode') {
        if (st.modal.mode === 'listen') {
          st.modal.listenMethod = Number(($('#cas-method') && $('#cas-method').value) || 0);
          st.modal.listenAddr = ($('#cas-addr') && $('#cas-addr').value) || '';
        } else if (st.modal.mode === 'connect') {
          st.modal.connectAddr = ($('#cas-addr') && $('#cas-addr').value) || '';
        } else {
          st.modal.sshAddr = ($('#cas-ssh') && $('#cas-ssh').value) || '';
          st.modal.sshPort = ($('#cas-port') && $('#cas-port').value) || '';
          st.modal.sshUser = ($('#cas-user') && $('#cas-user').value) || '';
        }
        st.modal.mode = v;
        render();
      }
      else if (k === 'cas-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const nid = encodeURIComponent(st.modal.nodeId);
          if (st.modal.mode === 'listen') {
            const method = Number(($('#cas-method') && $('#cas-method').value) || 0);
            await apiFetch('/api/v1/nodes/' + nid + '/listen', { method: 'POST', json: { method, addr: ($('#cas-addr') && $('#cas-addr').value.trim()) || '' } });
          } else if (st.modal.mode === 'connect') {
            await apiFetch('/api/v1/nodes/' + nid + '/connect', { method: 'POST', json: { addr: ($('#cas-addr') && $('#cas-addr').value.trim()) || '' } });
          } else {
            await apiFetch('/api/v1/nodes/' + nid + '/sshtunnel', { method: 'POST', json: { ssh_addr: $('#cas-ssh').value.trim(), agent_port: $('#cas-port').value.trim(), username: $('#cas-user').value.trim(), password: $('#cas-pass').value } });
          }
          if (seq === modalReqSeq) closeModal();
          toast('级联指令已执行');
          await refreshAll(true);
        });
      }
      else if (k === 'open-add-listener') { openModal({ type: 'add_listener', proto: 'wss', bindDraft: '127.0.0.1:9443', bindUserEdited: false, auto: true }); }
      else if (k === 'ls-scope') {
        const cur = ($('#ls-bind') && $('#ls-bind').value.trim()) || st.modal.bindDraft || '127.0.0.1:9443';
        const portMatch = cur.match(/:(\d+)$/);
        const p = portMatch ? portMatch[1] : (st.modal.proto === 'raw' ? '9000' : st.modal.proto === 'quic' ? '8443' : '9443');
        st.modal.bindDraft = (v === 'all' ? '0.0.0.0:' : '127.0.0.1:') + p;
        st.modal.bindUserEdited = true;
        render();
      }
      else if (k === 'ls-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const rawP = ($('#ls-proto') && $('#ls-proto').value) || 'raw';
          const protocol = rawP === 'raw_tls' ? 'raw' : rawP;
          const tls_enable = rawP === 'raw_tls' || rawP === 'wss' || rawP === 'quic';
          const res = await apiFetch('/api/v1/listeners', {
            method: 'POST',
            json: {
              name: ($('#ls-name') && $('#ls-name').value.trim()) || '',
              bind_addr: ($('#ls-bind') && $('#ls-bind').value.trim()) || '',
              protocol,
              tls_enable,
              ws_path: ($('#ls-wspath') && $('#ls-wspath').value.trim()) || null,
              domain: ($('#ls-domain') && $('#ls-domain').value.trim()) || '',
              auto_restore: !!($('#ls-auto') && $('#ls-auto').checked)
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('监听已开启：' + res.local_addr + ' (' + res.protocol.toUpperCase() + ')');
          await refreshAll(true);
        });
      }
      else if (k === 'del-listener') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/listeners/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已停止该监听端口'); await refreshAll(true);
        });
      }
      else if (k === 'open-add-dial') { openModal({ type: 'add_dial', proto: 'raw' }); }
      else if (k === 'dl-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const rawP = ($('#dl-proto') && $('#dl-proto').value) || 'raw';
          const protocol = rawP === 'raw_tls' ? 'raw' : rawP;
          const tls_enable = rawP === 'raw_tls' || rawP === 'wss' || rawP === 'quic';
          await apiFetch('/api/v1/dials', {
            method: 'POST',
            json: {
              target_addr: ($('#dl-target') && $('#dl-target').value.trim()) || '',
              protocol,
              tls_enable,
              auto_restore: !!($('#dl-auto') && $('#dl-auto').checked)
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('已发起主动外连');
          await refreshAll(true);
        });
      }
      else if (k === 'del-dial') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/dials/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已断开该主动外连'); await refreshAll(true);
        });
      }
      else if (k === 'open-acl-modal') {
        const acl = (st.snapshot && st.snapshot.proxy_acl) || {};
        // When invoked via "配置并启用" (currently disabled), pre-check master enable switch so
        // clicking "保存并启用" actually enables the policy instead of silently leaving it off!
        openModal({ type: 'acl', acl, aclEnabled: true, aclVersion: acl.version || null });
      }
      else if (k === 'acl-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const splitLines = (s) => (s || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
          await apiFetch('/api/v1/proxy-acl', {
            method: 'PUT',
            json: {
              expected_version: st.modal.aclVersion || null,
              enabled: !!($('#acl-en') && $('#acl-en').checked),
              block_cloud_metadata: !!($('#acl-meta') && $('#acl-meta').checked),
              block_loopback: !!($('#acl-loop') && $('#acl-loop').checked),
              block_private_lan: !!($('#acl-lan') && $('#acl-lan').checked),
              allow_rules: splitLines($('#acl-allow') && $('#acl-allow').value),
              deny_rules: splitLines($('#acl-deny') && $('#acl-deny').value)
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('目标出口 ACL 已生效');
          await refreshAll(true);
        });
      }
      else if (k === 'open-issue-cert') { openModal({ type: 'issue_cert', result: null }); }
      else if (k === 'ic-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const ttlRaw = ($('#ic-ttl') && $('#ic-ttl').value.trim()) || '';
          const res = await apiFetch('/api/v1/fleet/issue-cert', {
            method: 'POST',
            json: {
              node_pubkey: ($('#ic-pub') && $('#ic-pub').value.trim()) || '',
              ttl_secs: ttlRaw ? Number(ttlRaw) : null,
              scopes: ['relay']
            }
          });
          if (seq === modalReqSeq && st.modal) { st.modal.result = res; render(); }
          toast('证书包已签发');
        });
      }
      else if (k === 'export-snapshot') {
        await withBusy(el, async () => {
          const seq = ++modalReqSeq;
          const res = await apiFetch('/api/v1/fleet/snapshot/export', { method: 'POST' });
          if (seq === modalReqSeq) openModal({ type: 'export_snapshot', result: res });
        });
      }
      else if (k === 'open-onboard') {
        const listeners = (st.snapshot && st.snapshot.listeners) || [];
        openModal({ type: 'onboard', result: null, listenerId: listeners[0] ? listeners[0].id : '__manual__', scene: 'raw' });
      }
      else if (k === 'ob-issue') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const lidRaw = ($('#ob-listener') && $('#ob-listener').value) || '';
          const lid = lidRaw && lidRaw !== '__manual__' ? lidRaw : null;
          const res = await apiFetch('/api/v1/fleet/enroll-token', {
            method: 'POST',
            json: {
              listener_id: lid,
              scene: ($('#ob-scene') && $('#ob-scene').value) || 'raw',
              connect_addr: ($('#ob-addr') && $('#ob-addr').value.trim()) || '',
              ttl_secs: Number(($('#ob-ttl') && $('#ob-ttl').value) || 600)
            }
          });
          if (seq === modalReqSeq && st.modal) { st.modal.result = res; render(); }
        });
      }
      else if (k === 'open-revoke') {
        await withBusy(el, async () => {
          const seq = ++modalReqSeq;
          const preview = await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/revocation');
          if (seq === modalReqSeq) openModal({ type: 'revoke', nodeId: v, preview, report: null, acked: false });
        });
      }
      else if (k === 'rev-confirm') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const rep = await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/revocation', {
            method: 'PUT',
            headers: { 'If-Match': st.modal.preview.etag, 'Idempotency-Key': 'rev-' + Date.now() },
            json: { confirmed: true, reason: 'admin_web_revoke' }
          });
          if (seq === modalReqSeq && st.modal) { st.modal.report = rep; render(); }
          await refreshAll(false);
        });
      }
      else if (k === 'open-shutdown') { openModal({ type: 'shutdown', nodeId: v }); }
      else if (k === 'shutdown-confirm') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(st.modal.nodeId) + '/shutdown', { method: 'POST', json: { confirmed: true } });
          if (seq === modalReqSeq) closeModal();
          toast(res.message);
          await refreshAll(true);
        });
      }
      else if (k === 'open-term') { openTerminal(v, v2 || 'shell'); }
      else if (k === 'term') {
        if (v === 'send') sendTerminalInput();
        else if (v === 'ssh-connect') submitSshConnect();
        else if (v === 'clear' && st.terminal) { st.terminal.output = ''; const o = $('#term-out'); if (o) o.textContent = ''; }
        else if (v === 'close') closeTerminal();
      }
      else if (k === 'clear-done-jobs') {
        (st.jobs || []).forEach((j) => {
          const tot = Number(j.total_bytes || 0);
          const done = Number(j.done_bytes || 0);
          if ((tot > 0 && done >= tot) || j.ready_for_browser_download || /完成|已取消|失败/.test(String(j.stage || ''))) {
            st.hiddenDoneJobs[j.id] = true;
          }
        });
        render();
      }
      else if (k === 'jump-maps') { st.tab = 'mappings'; st.mapFilterNode = v; st.mapFilterKind = 'all'; render(); }
      else if (k === 'jump-files') { st.tab = 'files'; st.fileFilterNode = v; render(); }
      else if (k === 'map-kind') { st.mapFilterKind = v; render(); }
      else if (k === 'map-kind-toggle') { st.mapFilterKind = st.mapFilterKind === v ? 'all' : v; render(); }
      else if (k === 'map-node') { st.mapFilterNode = v; render(); }
      else if (k === 'toggle-allow-guide') { st.showAllowGuide = !st.showAllowGuide; render(); }
      else if (k === 'file-tab') { st.fileTab = v; render(); }
      else if (k === 'file-node') { st.fileFilterNode = v; render(); }
      else if (k === 'do-upload') {
        await withBusy(el, async () => {
          const nid = $('#ft-node').value;
          const fileIn = $('#ft-file');
          const remote = $('#ft-remote').value.trim();
          if (!nid) { toast('请先选择在线目标节点'); return; }
          if (!fileIn.files.length || !remote) { toast('请先选择文件并填写目标路径'); return; }
          const fd = new FormData();
          fd.append('remote_path', remote);
          fd.append('file', fileIn.files[0]);
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/upload', { method: 'POST', body: fd });
          fileIn.value = '';
          st.fileUploadRemote = '';
          st.fileUploadAuto = false;
          toast('已加入上传队列');
          await refreshAll(true);
        });
      }
      else if (k === 'do-download') {
        await withBusy(el, async () => {
          const nid = $('#ft-node').value;
          const remote = $('#ft-dl-remote').value.trim();
          if (!nid) { toast('请先选择在线目标节点'); return; }
          if (!remote) { toast('请填写节点上的文件完整路径'); return; }
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/download', { method: 'POST', json: { remote_path: remote } });
          st.fileDownloadRemote = '';
          toast('开始从节点拉取文件');
          await refreshAll(true);
        });
      }
      else if (k === 'cancel-job') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/jobs/' + encodeURIComponent(v) + '/cancel', { method: 'POST' });
          toast('已发送取消指令');
          await refreshAll(true);
        });
      }
      else if (k === 'allowlist-policy') {
        if (v === '0' && !checkArmed(act)) return; // P1-06: require 2-step confirmation to disable protection
        await withBusy(el, async () => {
          await apiFetch('/api/v1/allowlist/policy', { method: 'PUT', json: { enforced: v === '1' } });
          toast(v === '1' ? '已开启入口动态 IP 加白拦截' : '已关闭入口强制加白');
          await refreshAll(true);
        });
      }
      else if (k === 'allowlist-revoke') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/allowlist/' + encodeURIComponent(parts.slice(1).join(':')), { method: 'DELETE' });
          toast('已撤销该白名单 IP');
          await refreshAll(true);
        });
      }
      else if (k === 'open-restore-grant') { openModal({ type: 'restore_grant', deliveryId: null }); }
      else if (k === 'rg-submit') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/fleet/restore-grant', { method: 'POST', json: { node_uuid: $('#rg-uuid').value.trim(), listen_addr: $('#rg-listen').value.trim(), ttl_secs: Number($('#rg-ttl').value || 3600) } });
          if (seq === modalReqSeq && st.modal) { st.modal.deliveryId = res.grant_delivery_id; render(); }
          toast('恢复授权已签发');
        });
      }
      else if (k === 'open-snapshot-modal') { openModal({ type: 'snapshot', hex: '', preview: null, previewSha256: '', previewLocalRev: '' }); }
      else if (k === 'sn-preview') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const hex = $('#sn-hex').value.trim();
          const res = await apiFetch('/api/v1/fleet/snapshot/preview', { method: 'POST', json: { snapshot_hex: hex } });
          if (seq === modalReqSeq && st.modal) {
            st.modal.hex = hex;
            st.modal.preview = res.preview;
            st.modal.previewSha256 = res.snapshot_sha256 || '';
            st.modal.previewLocalRev = (res.preview && res.preview.local_revision) || '';
            render();
          }
        });
      }
      else if (k === 'sn-import') {
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const hex = $('#sn-hex').value.trim();
          const res = await apiFetch('/api/v1/fleet/snapshot/import', {
            method: 'POST',
            json: {
              snapshot_hex: hex,
              confirmed: true,
              expected_sha256: st.modal.previewSha256 || '',
              expected_local_revision: st.modal.previewLocalRev || ''
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast(res.message);
          await refreshAll(true);
        });
      }
      else if (k === 'audit-view') { st.auditView = v; render(); }
      else if (k === 'audit-pause') { st.auditPaused = !st.auditPaused; render(); }
    } catch (err) {
      toast(err.message || '操作失败');
    }
  });

  window.addEventListener('resize', () => requestAnimationFrame(drawWires));
  refreshAll(true).then(connectSse);
})();
