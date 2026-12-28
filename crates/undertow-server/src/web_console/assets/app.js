'use strict';
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const TAB_ORDER = ['topology', 'mappings', 'files', 'security'];
  const DEFAULT_DRAWER_W = 376;
  const MAX_TERM_CHARS = 120000;
  const ARM_TTL_MS = 4000;
  const ARM_TOAST_TEXT = '再点一次确认执行（4 秒内有效，按 Esc 取消）';

  const MOTION = {
    out: 'cubic-bezier(0.22, 1, 0.36, 1)',
    inout: 'cubic-bezier(0.4, 0, 0.2, 1)',
    exit: 'cubic-bezier(0.32, 0, 0.67, 0)',
    spring: 'cubic-bezier(0.34, 1.28, 0.64, 1)',
    tMicro: 150,
    tUi: 210,
    tPanel: 240,
    reduced() {
      return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    },
    dur(ms) {
      return this.reduced() ? 0 : ms;
    }
  };

  const activeAnims = new WeakMap();
  const liveAnimSet = new Set();
  function animRun(el, keyframes, ms, easing) {
    if (!el || !el.animate || MOTION.reduced() || ms <= 0) return null;
    const prev = activeAnims.get(el);
    if (prev) {
      try { prev.cancel(); } catch (_) {}
      liveAnimSet.delete(prev);
    }
    try {
      const a = el.animate(keyframes, { duration: ms, easing: easing || MOTION.out });
      activeAnims.set(el, a);
      liveAnimSet.add(a);
      const cleanup = () => {
        if (activeAnims.get(el) === a) activeAnims.delete(el);
        liveAnimSet.delete(a);
      };
      a.addEventListener('finish', cleanup, { once: true });
      a.addEventListener('cancel', cleanup, { once: true });
      return a;
    } catch (_) {
      return null;
    }
  }

  function finishAllAnims() {
    for (const a of [...liveAnimSet]) {
      try { a.finish(); } catch (_) {}
      liveAnimSet.delete(a);
    }
    if (navInkAnim) {
      try { navInkAnim.finish(); } catch (_) {}
      navInkAnim = null;
    }
  }

  function shakeEl(el) {
    if (!el) return;
    if (typeof el.focus === 'function') {
      try { el.focus(); } catch (_) {}
    }
    animRun(el, [
      { transform: 'translateX(0)' },
      { transform: 'translateX(-4px)', offset: 0.22 },
      { transform: 'translateX(4px)', offset: 0.48 },
      { transform: 'translateX(-2px)', offset: 0.74 },
      { transform: 'translateX(0)' }
    ], MOTION.tUi, MOTION.inout);
  }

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
    showMetricsCmd: false,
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
    themePref: 'auto',
    booted: false,
    session: null,
    snapshot: null,
    nodes: [],
    tunnels: [],
    desiredTunnels: [],
    jobs: [],
    jobsMeta: null,
    nodeBins: [],
    pushBinPlat: '',
    pushBinPath: '',
    pushBinBusy: false,
    pushBinOpen: false,
    allowlist: null,
    telemetry: null,
    webhooks: null,
    operators: null,
    proxyAccounts: null,
    audit: null,
    modal: null,
    terminal: null,
    toast: ''
  };

  let es = null;
  let suppressAuthRedirect = false;
  let termWs = null;
  let toastTimer = null;
  let toastHideTimer = null;
  let armTimer = null;
  let armExpiresAt = 0;
  let armSnapshotSig = '';
  let sseTimer = null;
  let sseMaxWaitTimer = null;
  let refreshInFlight = false;
  let refreshQueued = false;
  let isDraggingSplitter = false;
  let activeDragPointerId = null;
  let dragMaxW = 540;
  let dragRaf = 0;
  let dragLatestW = DEFAULT_DRAWER_W;
  let dragCleanupFallback = null;
  let memoEditSeq = 0;
  let memoDraftVer = 0;
  let memoSaving = false;
  let fileUploadFormVer = 0;
  let fileDownloadFormVer = 0;
  let refreshSeq = 0;
  let modalReqSeq = 0;
  let modalCloseGen = 0;
  let termCloseGen = 0;
  let drawerAnimGen = 0;
  let lastFocusRef = null;
  let lastTermFocusRef = null;
  let shellMounted = false;
  let lastHeadRightKey = '';
  let lastRevision = '';
  let navInkAnim = null;
  let navInkPos = null;
  let navInkRaf = 0;
  let navInkWantAnim = false;
  let boardResizeObs = null;
  let wiresRaf = 0;
  let termOutRaf = 0;
  let resizeRaf = 0;
  let lastRenderedSearch = '';
  const segPrevPos = {};
  const prevJobPct = {};
  const copyTimers = new WeakMap();
  const dropTimers = new WeakMap();

  function osPrefersDark() {
    return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  }

  function effectiveTheme() {
    if (st.themePref === 'dark' || st.themePref === 'light') return st.themePref;
    return osPrefersDark() ? 'dark' : 'light';
  }

  function applyTheme(pref) {
    st.themePref = (pref === 'dark' || pref === 'light') ? pref : 'auto';
    if (st.themePref === 'auto') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.dataset.theme = st.themePref;
    }
    try {
      if (st.themePref === 'auto') localStorage.removeItem('ut_theme');
      else localStorage.setItem('ut_theme', st.themePref);
    } catch (_) {}
  }

  function applyDrawerWidth(px, persist) {
    const clamped = Math.round(Math.max(300, Math.min(540, Number(px) || DEFAULT_DRAWER_W)));
    document.documentElement.style.setProperty('--drawer-w', clamped + 'px');
    const sp = $('#ut-splitter');
    if (sp) {
      sp.setAttribute('aria-valuenow', String(clamped));
      sp.setAttribute('aria-valuetext', clamped + ' 像素');
    }
    if (persist) {
      try { localStorage.setItem('ut_drawer_w', String(clamped)); } catch (_) {}
    }
    return clamped;
  }

  function themeIconSvg(pref) {
    if (pref === 'auto') {
      return '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16Z" fill="currentColor" stroke="none"/></svg>';
    }
    return pref === 'dark'
      ? '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.2 14.4A8.5 8.5 0 1 1 9.6 3.8a6.8 6.8 0 0 0 10.6 10.6Z"/></svg>'
      : '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.3M12 19.2v2.3M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2.5 12h2.3M19.2 12h2.3M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6"/></svg>';
  }

  function themeButtonLabel() {
    if (st.themePref === 'auto') return '外观：跟随系统（点击切换）';
    return st.themePref === 'dark' ? '外观：深色模式（点击切换）' : '外观：浅色模式（点击切换）';
  }

  function syncThemeButtonInPlace() {
    const btn = $('#ut-theme-btn');
    if (!btn) return;
    const lbl = themeButtonLabel();
    btn.title = lbl;
    btn.setAttribute('aria-label', lbl);
    btn.innerHTML = themeIconSvg(st.themePref);
  }

  function toggleTheme(btnEl) {
    const osDark = osPrefersDark();
    let next = 'auto';
    if (st.themePref === 'auto') {
      next = osDark ? 'light' : 'dark';
    } else if (st.themePref === (osDark ? 'light' : 'dark')) {
      next = osDark ? 'dark' : 'light';
    } else {
      next = 'auto';
    }
    applyTheme(next);
    syncThemeButtonInPlace();
    const target = $('#ut-theme-btn') || btnEl;
    if (target) {
      const svg = target.querySelector('svg');
      animRun(svg || target, [
        { transform: 'rotate(-24deg) scale(0.86)' },
        { transform: 'rotate(0deg) scale(1)' }
      ], MOTION.tUi, MOTION.out);
    }
    toast(next === 'auto' ? '外观已恢复跟随系统' : next === 'dark' ? '已切换为深色外观' : '已切换为浅色外观');
  }

  function initThemeAndDrawer() {
    try {
      const savedTheme = localStorage.getItem('ut_theme');
      if (savedTheme === 'dark' || savedTheme === 'light') applyTheme(savedTheme);
      const savedW = Number(localStorage.getItem('ut_drawer_w'));
      if (Number.isFinite(savedW) && savedW >= 300 && savedW <= 540) {
        applyDrawerWidth(savedW, false);
      }
    } catch (_) {}
    if (window.matchMedia) {
      const mqDark = window.matchMedia('(prefers-color-scheme: dark)');
      if (mqDark.addEventListener) {
        mqDark.addEventListener('change', () => {
          if (st.themePref === 'auto' && shellMounted) syncThemeButtonInPlace();
        });
      }
      const mqReduce = window.matchMedia('(prefers-reduced-motion: reduce)');
      if (mqReduce.addEventListener) {
        mqReduce.addEventListener('change', () => {
          if (mqReduce.matches) finishAllAnims();
        });
      }
    }
  }

  function fmtTtlShort(secs) {
    const s = Math.max(0, Math.floor(Number(secs || 0)));
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  }

  function renderAnsi(raw) {
    let text = String(raw || '');
    const clrIdx = Math.max(text.lastIndexOf('\x1b[2J'), text.lastIndexOf('\x1b[3J'));
    if (clrIdx >= 0) text = text.slice(clrIdx + 4);
    text = text.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '').replace(/\r\n/g, '\n');
    text = text.split('\n').map((ln) => {
      const idx = ln.lastIndexOf('\r');
      return idx >= 0 ? ln.slice(idx + 1) : ln;
    }).join('\n');
    const re = /\x1b\[([0-9;?]*)([A-Za-z])/g;
    let out = '';
    let last = 0;
    let bold = false, dim = false, fg = '', bg = '';
    const openSpan = () => {
      const cls = [];
      if (bold) cls.push('ansi-b');
      if (dim) cls.push('ansi-dim');
      if (fg) cls.push('ansi-fg-' + fg);
      if (bg) cls.push('ansi-bg-' + bg);
      return cls.length ? ('<span class="' + cls.join(' ') + '">') : '';
    };
    let spanOpen = false;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) out += esc(text.slice(last, m.index));
      last = re.lastIndex;
      if (m[2] !== 'm') continue;
      if (spanOpen) { out += '</span>'; spanOpen = false; }
      const codes = (m[1] || '0').split(';').map((x) => parseInt(x || '0', 10));
      for (let i = 0; i < codes.length; i++) {
        const c = codes[i];
        if (c === 0) { bold = false; dim = false; fg = ''; bg = ''; }
        else if (c === 1) bold = true;
        else if (c === 2) dim = true;
        else if (c === 22) { bold = false; dim = false; }
        else if (c === 38 || c === 48) {
          if (codes[i + 1] === 5) i += 2;
          else if (codes[i + 1] === 2) i += 4;
        }
        else if ((c >= 30 && c <= 37) || (c >= 90 && c <= 97)) fg = String(c);
        else if (c === 39) fg = '';
        else if (c >= 40 && c <= 47) bg = String(c);
        else if (c === 49) bg = '';
      }
      const tag = openSpan();
      if (tag) { out += tag; spanOpen = true; }
    }
    if (last < text.length) out += esc(text.slice(last));
    if (spanOpen) out += '</span>';
    return out;
  }

  let termResizeObs = null;
  let termResizeTimer = null;

  const h = {
    esc,
    renderAnsi,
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
    },
    // Unified file-job status classifier (#13): matches exact server commit/cancel/fail states without false positives.
    jobState(j) {
      const stage = String((j && j.stage) || '');
      const commit = String((j && j.commit_state) || '');
      const tot = Number((j && j.total_bytes) || 0);
      const done = Number((j && j.done_bytes) || 0);
      const isFailed = stage.startsWith('上传失败')
        || stage.startsWith('拉取失败')
        || stage.startsWith('已取消')
        || stage.startsWith('取消请求已发出（已中止任务）');
      const isDone = !isFailed && (
        !!(j && j.ready_for_browser_download)
        || commit === '节点已接收完成'
        || commit === '已提交至私有暂存区'
        || stage === '上传已完成'
        || stage === '控制端已备妥'
        || stage === '已提交，取消未生效'
        || stage === '已提交至暂存区，取消未生效'
      );
      const isTerminal = isDone || isFailed;
      let pct = null;
      if (isDone) pct = 100;
      else if (tot > 0) pct = Math.min(99, Math.max(0, Math.floor((done / tot) * 100)));
      return {
        isDone,
        isFailed,
        isTerminal,
        pct,
        canCancel: !isTerminal && !(j && j.cancel_requested),
        canClear: isTerminal
      };
    }
  };

  function isNodeOnline(nodeId) {
    return !!(nodeId && (st.nodes || []).some((n) => n.id === nodeId));
  }

  function clearToast(animate = true) {
    clearTimeout(toastTimer);
    clearTimeout(toastHideTimer);
    st.toast = '';
    const el = $('#ut-toast');
    if (!el) return;
    if (!el.classList.contains('is-open')) {
      el.classList.remove('is-closing');
      el.textContent = '';
      return;
    }
    if (!animate || MOTION.reduced()) {
      el.classList.remove('is-open', 'is-closing');
      el.textContent = '';
      return;
    }
    el.classList.remove('is-open');
    el.classList.add('is-closing');
    toastHideTimer = setTimeout(() => {
      el.classList.remove('is-closing');
      if (!st.toast) el.textContent = '';
    }, MOTION.tMicro);
  }

  function toast(msg) {
    if (!msg) return;
    st.toast = msg;
    const el = $('#ut-toast');
    if (el) {
      clearTimeout(toastHideTimer);
      const wasOpen = el.classList.contains('is-open');
      el.textContent = msg;
      el.classList.remove('is-closing');
      if (wasOpen) {
        animRun(el, [
          { transform: 'scale(0.97)' },
          { transform: 'scale(1.02)', offset: 0.55 },
          { transform: 'scale(1)' }
        ], MOTION.tMicro, MOTION.spring);
      } else {
        requestAnimationFrame(() => {
          if (st.toast === msg) el.classList.add('is-open');
        });
      }
    }
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { clearToast(true); }, 3200);
  }

  // Full identity snapshot for 2-step arming (#11): covers tunnels, listeners, dials, allowlist, accounts, webhooks, operators, HA, capabilities.
  function armedSnapshotSig(snap, tunnels, allow, sess, accts, whs, ops) {
    const s = snap || {};
    const a = allow || {};
    const ac = accts || {};
    const wh = whs || {};
    const op = ops || {};
    const caps = ((sess && sess.capabilities) || []).filter((c) => c.allowed).map((c) => c.name).sort();
    return JSON.stringify({
      t: (tunnels || []).map((t) => [t.id, t.node_id, t.kind, t.source_label, t.target_label]),
      l: (s.listeners || []).map((l) => [l.id, l.local_addr, l.protocol]),
      d: (s.active_dials || []).map((d) => [d.id, d.target_addr, d.protocol]),
      p: (s.proxy_pools || []).map((p) => [p.id, p.listen_addr, p.strategy]),
      tn: (s.tun_interfaces || []).map((t) => [t.name, t.cidr, (t.routes || []).map((r) => [r.id, r.cidr, r.kind, r.node_uuid || r.pool_id || ''])]),
      al: [!!a.enforced, (a.items || []).map((i) => [i.ip, i.owner])],
      ac: [!!ac.require_auth, (ac.items || []).map((x) => [x.id, x.username, x.enabled])],
      wh: (wh.items || []).map((w) => [w.id, w.channel, w.enabled]),
      op: (op.items || []).map((o) => [o.name, o.role, !!o.has_api_key]),
      ha: (s.ha_status && s.ha_status.role) || 'standalone',
      c: caps
    });
  }

  function syncArmedButtons() {
    $$('[data-armed-label]').forEach((btn) => {
      const act = btn.dataset.act || '';
      const target = btn.dataset.target || '';
      const key = (act.startsWith('stop-fwd:') || act.startsWith('stop-bwd:')) ? (act + '|' + target) : act;
      const armed = !!st.armedAct && st.armedAct === key;
      const wasArmed = btn.classList.contains('armed');
      btn.classList.toggle('armed', armed);
      btn.textContent = armed ? (btn.dataset.armedLabel || '再按确认') : (btn.dataset.label || btn.textContent);
      if (armed && !wasArmed) {
        animRun(btn, [
          { transform: 'scale(0.95)' },
          { transform: 'scale(1.03)', offset: 0.6 },
          { transform: 'scale(1)' }
        ], MOTION.tMicro, MOTION.spring);
      }
    });
  }

  function disarm(clearArmToast = true) {
    if (!st.armedAct) return;
    st.armedAct = '';
    armExpiresAt = 0;
    armSnapshotSig = '';
    clearTimeout(armTimer);
    syncArmedButtons();
    if (clearArmToast && st.toast === ARM_TOAST_TEXT) clearToast(true);
  }

  // 2-step inline arming (#01, #11): explicit expiry check + full identity binding + zero DOM rebuild.
  function checkArmed(actKey) {
    const now = Date.now();
    if (st.armedAct === actKey && now <= armExpiresAt) {
      disarm(true);
      return true;
    }
    st.armedAct = actKey;
    armExpiresAt = now + ARM_TTL_MS;
    armSnapshotSig = armedSnapshotSig(st.snapshot, st.tunnels, st.allowlist, st.session, st.proxyAccounts, st.webhooks, st.operators);
    clearTimeout(armTimer);
    armTimer = setTimeout(() => { disarm(true); }, ARM_TTL_MS);
    syncArmedButtons();
    toast(ARM_TOAST_TEXT);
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
        if (!btnEl.dataset.origLabel) btnEl.dataset.origLabel = btnEl.textContent;
        btnEl.textContent = '已复制 ✓';
        btnEl.classList.add('copied');
        animRun(btnEl, [
          { transform: 'scale(0.95)' },
          { transform: 'scale(1.03)', offset: 0.6 },
          { transform: 'scale(1)' }
        ], MOTION.tMicro, MOTION.spring);
        clearTimeout(copyTimers.get(btnEl));
        copyTimers.set(btnEl, setTimeout(() => {
          if (btnEl.isConnected) {
            btnEl.textContent = btnEl.dataset.origLabel || '复制';
            btnEl.classList.remove('copied');
          }
        }, 1400));
      }
      toast('已复制到剪贴板');
    } catch (_) {
      toast('自动复制失败，请手动选中文本复制');
    }
  }

  function isUserInteracting() {
    if (st.modal || st.terminal || st.editingMemo || isDraggingSplitter) return true;
    const ae = document.activeElement;
    if (ae && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return true;
    const fi = $('#ft-file');
    if (fi && fi.files && fi.files.length > 0) return true;
    return false;
  }

  function flushPendingRender() {
    if (st.pendingRender && !isUserInteracting()) {
      st.pendingRender = false;
      render({ source: 'sse' });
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

  // Non-jitter busy helper (#03, #06): supports per-modal busy state and custom finally state recomputation.
  async function withBusy(btnEl, fn, onFinally) {
    if (!btnEl || btnEl.dataset.busy === '1') return;
    btnEl.dataset.busy = '1';
    btnEl.disabled = true;
    btnEl.classList.add('is-busy');
    btnEl.setAttribute('aria-busy', 'true');
    try {
      await fn();
    } finally {
      if (btnEl.isConnected) {
        btnEl.classList.remove('is-busy');
        btnEl.removeAttribute('aria-busy');
        delete btnEl.dataset.busy;
        btnEl.disabled = false;
      }
      if (typeof onFinally === 'function') onFinally(btnEl);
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
      if (!suppressAuthRedirect) window.location.href = '/login';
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
    refreshInFlight = true;
    try {
      const [sess, snap, nodesRes, tunRes, jobsRes, allowRes, telRes, whRes, acctRes, binsRes, opsRes] = await Promise.all([
        apiFetch('/api/v1/session'),
        apiFetch('/api/v1/snapshot'),
        apiFetch('/api/v1/nodes'),
        apiFetch('/api/v1/tunnels'),
        apiFetch('/api/v1/jobs'),
        apiFetch('/api/v1/allowlist'),
        apiFetch('/api/v1/telemetry/series').catch(() => st.telemetry),
        apiFetch('/api/v1/webhooks').catch(() => st.webhooks),
        apiFetch('/api/v1/proxy-accounts').catch(() => st.proxyAccounts),
        apiFetch('/api/v1/node-bins').catch(() => ({ items: st.nodeBins })),
        apiFetch('/api/v1/operators').catch(() => st.operators)
      ]);
      if (mySeq !== refreshSeq) return;
      let auditRes = st.audit;
      if (!st.auditPaused) {
        auditRes = await apiFetch('/api/v1/audit?limit=50');
        if (mySeq !== refreshSeq) return;
      }
      const nextNodes = nodesRes.items || [];
      const nextTunnels = tunRes.items || [];
      // P0-07 + #11: disarm whenever ANY armed identity target or capability changed!
      const nextSig = armedSnapshotSig(snap, nextTunnels, allowRes, sess, acctRes, whRes, opsRes);
      if (st.armedAct && nextSig !== armSnapshotSig) {
        disarm(true);
      }
      st.booted = true;
      st.session = sess;
      st.snapshot = snap;
      st.nodes = nextNodes;
      st.tunnels = nextTunnels;
      st.desiredTunnels = tunRes.desired || [];
      st.jobs = jobsRes.items || [];
      st.jobsMeta = jobsRes;
      st.allowlist = allowRes;
      st.telemetry = telRes;
      st.webhooks = whRes;
      st.operators = opsRes;
      st.proxyAccounts = acctRes;
      st.nodeBins = (binsRes && binsRes.items) || [];
      st.audit = auditRes;
      st.refreshFailed = false;
      st.lastRefreshOkMs = Date.now();

      // Prune stale hiddenDoneJobs keys (#13) so hidden map stays bounded to live job slots.
      const liveJobIds = new Set((st.jobs || []).map((j) => String(j.id)));
      for (const hid of Object.keys(st.hiddenDoneJobs)) {
        if (!liveJobIds.has(hid)) delete st.hiddenDoneJobs[hid];
      }

      // Update file queue and target-node picker in place even if a file is selected in #ft-file (#06)!
      const interacting = isUserInteracting();
      if (!forceRender && interacting) {
        st.pendingRender = true;
        renderHead(false);
        renderFooterOnly();
        if (st.tab === 'files' && !st.modal && !st.terminal) {
          renderFileQueueOnly();
          if (document.activeElement !== $('#ft-node')) syncFileTargetSelectInPlace();
        }
      } else if (forceRender && (st.modal || st.terminal || (st.editingMemo && isNodeOnline(st.memoBaseNodeId)))) {
        // #04 + #06: Never wipe active modal, terminal, or live online memo editor during a forced refresh!
        st.pendingRender = true;
        renderHead(false);
        renderFooterOnly();
      } else {
        st.pendingRender = false;
        render({ source: 'refresh' });
      }
    } catch (err) {
      if (mySeq !== refreshSeq) return;
      st.refreshFailed = true;
      ensureShell();
      if (!st.booted) {
        const main = $('#ut-main');
        if (main) {
          main.innerHTML = `<section class="card"><div class="empty">
            <h1>控制台初始化失败</h1>
            <p class="sub">${esc(err.message || '无法连接控制端接口')}</p>
            <button class="btn primary" data-act="refresh">重试加载</button>
          </div></section>`;
        }
      }
      renderFooterOnly();
      toast(err.message || '刷新失败');
    } finally {
      if (mySeq === refreshSeq) {
        refreshInFlight = false;
        if (refreshQueued) {
          refreshQueued = false;
          scheduleSseRefresh();
        }
      }
    }
  }

  // Non-starving coalesced SSE refresh (#10): single in-flight (checked inside fire too!) + 250ms debounce + 600ms ceiling.
  function scheduleSseRefresh() {
    if (refreshInFlight) {
      refreshQueued = true;
      return;
    }
    const fire = () => {
      clearTimeout(sseTimer);
      clearTimeout(sseMaxWaitTimer);
      sseTimer = null;
      sseMaxWaitTimer = null;
      if (refreshInFlight) {
        refreshQueued = true;
        return;
      }
      refreshAll(false);
    };
    clearTimeout(sseTimer);
    sseTimer = setTimeout(fire, 250);
    if (!sseMaxWaitTimer) {
      sseMaxWaitTimer = setTimeout(fire, 600);
    }
  }

  function connectSse() {
    if (es) { es.close(); es = null; }
    es = new EventSource('/api/events');
    es.addEventListener('ready', () => { st.sseState = 'live'; renderFooterOnly(); });
    es.addEventListener('view.changed', () => { st.sseState = 'live'; scheduleSseRefresh(); });
    es.addEventListener('audit.appended', () => { if (!st.auditPaused) scheduleSseRefresh(); });
    es.addEventListener('reset', () => { st.sseState = 'live'; scheduleSseRefresh(); });
    es.addEventListener('auth.expired', () => {
      if (es) { es.close(); es = null; }
      if (!suppressAuthRedirect) window.location.href = '/login';
    });
    es.onerror = () => { st.sseState = 'stale'; renderFooterOnly(); };
  }

  function footerState() {
    const rev = String((st.snapshot && st.snapshot.revision) || '0');
    const ts = st.lastRefreshOkMs ? (' · 更新于 ' + h.fmtTime(st.lastRefreshOkMs)) : '';
    if (st.refreshFailed) {
      return { cls: 'dot red', text: '最近刷新失败，状态可能已过期' + ts, rev };
    }
    if (st.sseState === 'live') {
      return {
        cls: 'dot on',
        text: st.pendingRender
          ? ('已收到新状态 (#' + rev + ') · 完成当前操作后自动更新')
          : ('实时同步中 · 状态 #' + rev + ts),
        rev
      };
    }
    return { cls: 'dot warn', text: '正在建立实时同步…' + ts, rev };
  }

  function renderFooterOnly() {
    const f = $('#ut-foot-status');
    if (!f) return;
    const info = footerState();
    const revChanged = !!(lastRevision && info.rev !== '0' && info.rev !== lastRevision);
    if (info.rev !== '0') lastRevision = info.rev;
    f.className = info.cls;
    f.textContent = info.text;
    if (revChanged) {
      animRun(f, [{ opacity: 0.5 }, { opacity: 1 }], MOTION.tPanel, MOTION.out);
    }
  }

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

  function ensureShell() {
    if (shellMounted) return;
    const app = $('#app');
    if (!app) return;
    app.innerHTML = `<header class="head" id="ut-head">
      <button class="brand" data-act="tab:topology"><span class="brand-mark">U</span><span>Undertow</span></button>
      <nav class="nav" id="ut-nav" aria-label="主导航">
        <button data-act="tab:topology" data-tab="topology">网络拓扑</button>
        <button data-act="tab:mappings" data-tab="mappings">代理与映射</button>
        <button data-act="tab:files" data-tab="files">文件传输</button>
        <button data-act="tab:security" data-tab="security">安全与集群</button>
        <span class="nav-ink" id="ut-nav-ink" aria-hidden="true"></span>
      </nav>
      <div class="head-right" id="ut-head-right"></div>
    </header>
    <main class="main" id="ut-main"></main>
    <footer class="foot" id="ut-foot">
      <span id="ut-foot-status" class="dot warn">正在建立实时同步…</span>
      <span>Undertow 控制台</span>
    </footer>
    <div id="ut-modal-layer" class="layer"></div>
    <div id="ut-term-layer" class="layer"></div>
    <div id="ut-toast" class="toast" role="status" aria-live="polite"></div>`;
    shellMounted = true;
  }

  // WAI-ARIA modal background isolation (#09): mark shell background inert while dialog/terminal is open.
  function syncOverlayInert() {
    const active = !!(st.modal || st.terminal);
    ['#ut-head', '#ut-main', '#ut-foot'].forEach((sel) => {
      const node = $(sel);
      if (!node) return;
      if (active) node.setAttribute('inert', '');
      else node.removeAttribute('inert');
    });
  }

  function syncNavInk(animate) {
    const nav = $('#ut-nav');
    const ink = $('#ut-nav-ink');
    if (!nav || !ink) return;
    const active = nav.querySelector('button[aria-current="page"]');
    if (!active) return;
    const targetLeft = active.offsetLeft + 10;
    const targetWidth = Math.max(12, active.offsetWidth - 20);
    if (targetWidth <= 0) return;

    // #16: Never interrupt an in-flight nav-ink animation on a passive SSE refresh to the same tab!
    if (!animate && navInkAnim && navInkAnim.playState === 'running' && navInkPos
      && Math.abs(navInkPos.left - targetLeft) < 0.5 && Math.abs(navInkPos.width - targetWidth) < 0.5) {
      return;
    }

    let fromLeft = targetLeft;
    let fromWidth = targetWidth;
    if (navInkAnim && navInkAnim.playState === 'running') {
      const navRect = nav.getBoundingClientRect();
      const inkRect = ink.getBoundingClientRect();
      fromLeft = inkRect.left - navRect.left + nav.scrollLeft;
      fromWidth = Math.max(12, inkRect.width);
      try { navInkAnim.cancel(); } catch (_) {}
      navInkAnim = null;
    } else if (navInkPos) {
      fromLeft = navInkPos.left;
      fromWidth = navInkPos.width;
    }

    const toTf = 'translateX(' + targetLeft + 'px) scaleX(' + targetWidth + ')';
    ink.style.transform = toTf;
    nav.classList.add('has-ink');

    const moved = Math.abs(fromLeft - targetLeft) > 0.5 || Math.abs(fromWidth - targetWidth) > 0.5;
    if (animate && navInkPos && moved && !MOTION.reduced() && ink.animate) {
      const fromTf = 'translateX(' + fromLeft + 'px) scaleX(' + fromWidth + ')';
      try {
        const a = ink.animate([{ transform: fromTf }, { transform: toTf }], {
          duration: MOTION.tUi,
          easing: MOTION.out
        });
        navInkAnim = a;
        const done = () => { if (navInkAnim === a) navInkAnim = null; };
        a.addEventListener('finish', done, { once: true });
        a.addEventListener('cancel', done, { once: true });
      } catch (_) {}
    }
    navInkPos = { left: targetLeft, width: targetWidth };
  }

  function scheduleNavInk(animate) {
    // #16: Preserve any active-switch animation intent across same-frame coalesced calls!
    if (animate) navInkWantAnim = true;
    if (navInkRaf) return;
    navInkRaf = requestAnimationFrame(() => {
      navInkRaf = 0;
      const doAnim = navInkWantAnim;
      navInkWantAnim = false;
      syncNavInk(doAnim);
    });
  }

  // Batched prepare -> measure -> write (#16, #18) with hidden thumb when no active option (custom ls-scope).
  function syncSegThumbs(root, animateKey) {
    if (!root) return;
    const segs = $$('.seg', root);
    const items = [];
    for (const seg of segs) {
      let thumb = seg.querySelector('.seg-thumb');
      if (!thumb) {
        thumb = document.createElement('span');
        thumb.className = 'seg-thumb';
        thumb.setAttribute('aria-hidden', 'true');
        seg.insertBefore(thumb, seg.firstChild);
      }
      items.push({ seg, thumb, active: seg.querySelector('button[aria-pressed="true"]') });
    }
    const measured = items.map((it) => ({
      ...it,
      left: it.active ? it.active.offsetLeft : 0,
      width: it.active ? it.active.offsetWidth : 0,
      key: it.seg.dataset.seg || ''
    }));
    for (const m of measured) {
      if (!m.active || m.width <= 0) {
        m.seg.classList.remove('has-thumb');
        continue;
      }
      const prev = m.key ? segPrevPos[m.key] : null;
      const toTf = 'translateX(' + m.left + 'px) scaleX(' + m.width + ')';
      m.thumb.style.transform = toTf;
      m.seg.classList.add('has-thumb');
      if (m.key && animateKey === m.key && prev && !MOTION.reduced()) {
        const moved = Math.abs(prev.left - m.left) > 0.5 || Math.abs(prev.width - m.width) > 0.5;
        if (moved) {
          animRun(m.thumb, [
            { transform: 'translateX(' + prev.left + 'px) scaleX(' + prev.width + ')' },
            { transform: toTf }
          ], MOTION.tUi, MOTION.out);
        }
      }
      if (m.key) segPrevPos[m.key] = { left: m.left, width: m.width };
    }
  }

  function captureSegRect(key) {
    if (!key) return;
    const seg = document.querySelector('.seg[data-seg="' + key + '"]');
    if (!seg) return;
    const thumb = seg.querySelector('.seg-thumb');
    if (thumb && seg.classList.contains('has-thumb')) {
      const segRect = seg.getBoundingClientRect();
      const thRect = thumb.getBoundingClientRect();
      if (thRect.width > 0) {
        segPrevPos[key] = { left: thRect.left - segRect.left, width: thRect.width };
        return;
      }
    }
    const active = seg.querySelector('button[aria-pressed="true"]');
    if (active && active.offsetWidth > 0) {
      segPrevPos[key] = { left: active.offsetLeft, width: active.offsetWidth };
    }
  }

  function renderHead(animateInk) {
    ensureShell();
    const nav = $('#ut-nav');
    if (nav) {
      $$('button[data-tab]', nav).forEach((b) => {
        if (b.dataset.tab === st.tab) b.setAttribute('aria-current', 'page');
        else b.removeAttribute('aria-current');
      });
    }
    const right = $('#ut-head-right');
    if (right) {
      const s = st.session || {};
      const isViewer = s.is_shared || s.role === 'viewer' || s.mode === 'monitor';
      const roleModeLabel = isViewer
        ? '只读视角'
        : s.role === 'operator'
          ? '操作权限'
          : s.mode === 'manage_exec'
            ? '管理+终端'
            : '管理模式';
      const key = `${!!s.is_https}|${roleModeLabel}|${s.actor || ''}|${s.role || ''}`;
      if (key !== lastHeadRightKey) {
        const actorTxt = s.actor || '—';
        const userChip = isViewer ? `${actorTxt} · 只读` : actorTxt;
        const tip = `${roleModeLabel} · ${s.is_https ? 'HTTPS 安全连接' : '本地环回 HTTP'}`;
        right.innerHTML = `<span class="head-user" title="${esc(tip)}">${esc(userChip)}</span>
          <button class="theme-btn" id="ut-theme-btn" data-act="toggle-theme" title="${esc(themeButtonLabel())}" aria-label="${esc(themeButtonLabel())}">${themeIconSvg(st.themePref)}</button>
          <button class="btn ghost sm" data-act="logout">退出</button>`;
        lastHeadRightKey = key;
      }
    }
    scheduleNavInk(!!animateInk);
  }

  // Offline-safe & busy-safe node picker (#02): NEVER silently hides or auto-substitutes an unavailable target node!
  function renderNodePicker(idAttr, selectedNodeId, markSocksBusy = false) {
    const online = isNodeOnline(selectedNodeId);
    const socksNodes = markSocksBusy
      ? new Set((st.tunnels || []).filter((t) => t.kind === 'socks').map((t) => t.node_id))
      : new Set();
    const selBusy = markSocksBusy && online && socksNodes.has(selectedNodeId);
    const unavailable = !online || selBusy;
    if (!unavailable && st.nodes.length <= 1) return '';
    return `${!online ? `<div class="notice red">原目标节点（<code>${esc(selectedNodeId || '—')}</code>）已离线，请先重新选择在线节点后再提交。</div>` : selBusy ? `<div class="notice warn">原目标节点（<code>${esc(selectedNodeId)}</code>）已开启代理，请重新选择其他空闲节点。</div>` : ''}
      <div class="field"><label for="${idAttr}">所属节点</label>
        <select id="${idAttr}" class="select">
          ${unavailable ? `<option value="" selected disabled>目标节点（${esc(selectedNodeId || '—')}）${!online ? '已离线' : '已有代理'}，请重新选择…</option>` : ''}
          ${st.nodes.map((n) => {
            const busy = socksNodes.has(n.id);
            return `<option value="${esc(n.id)}" ${n.id === selectedNodeId && !busy ? 'selected' : ''} ${busy ? 'disabled' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}${n.memo ? ' · ' + esc(n.memo) : ''}${busy ? '（已有代理）' : ''}</option>`;
          }).join('')}
        </select>
      </div>`;
  }

  function nodeHumanLabel(nodeId) {
    const nd = (st.nodes || []).find((n) => n.id === nodeId);
    if (!nd) return (nodeId || '—') + '（已离线）';
    return `#${nd.numeric_id} ${nd.hostname || nd.id}${nd.memo ? ' · ' + nd.memo : ''}`;
  }

  function stripPeerPort(ipStr) {
    const raw = String(ipStr || '').trim();
    if (!raw) return '';
    if (raw.startsWith('[')) {
      const end = raw.indexOf(']');
      return end > 0 ? raw.slice(0, end + 1) : raw;
    }
    const idx = raw.lastIndexOf(':');
    return idx > 0 && raw.indexOf(':') === idx ? raw.slice(0, idx) : raw;
  }

  function extractPort(addrStr, fallbackPort) {
    const raw = String(addrStr || '').trim();
    const m = raw.match(/:(\d+)$/);
    if (m) return m[1];
    if (/^\d+$/.test(raw)) return raw;
    return fallbackPort;
  }

  function fmtHostPort(host, port) {
    const h = String(host || '').trim();
    if (!h) return '';
    return (h.includes(':') && !h.startsWith('[')) ? (`[${h}]:${port}`) : `${h}:${port}`;
  }

  function computeCascadeCliCmd(m, shortTag, isPassiveChild) {
    const fleet = (st.snapshot && st.snapshot.fleet) || {};
    const requireCert = !!fleet.require_cert;
    const serverPub = fleet.server_pubkey || '<控制端根公钥>';
    const nd = (st.nodes || []).find((n) => n.id === m.nodeId);
    const parentHost = stripPeerPort(nd && nd.ip);
    const lanIps = (nd && Array.isArray(nd.lan_ips)) ? nd.lan_ips : [];
    const listenPort = extractPort(isPassiveChild ? m.connectAddr : m.listenAddr, '9009');
    const bestHost = lanIps.length ? lanIps[0] : parentHost;
    const defTarget = isPassiveChild
      ? ('0.0.0.0:' + listenPort)
      : (bestHost ? fmtHostPort(bestHost, listenPort) : ('<' + shortTag + '可达IP>:' + listenPort));
    const targetVal = m.childTarget !== undefined ? m.childTarget : defTarget;
    const bundleFile = (m.childCert && m.childCert.bundle_filename) || 'node-<uuid>.bundle';
    const tlsFlag = m.childTls ? ' --tls-enable' : '';
    const flagAddr = isPassiveChild ? ('-l ' + (targetVal || ('0.0.0.0:' + listenPort))) : ('-c ' + (targetVal || defTarget));
    const cliCmd = requireCert
      ? `undertow-node ${flagAddr} --id-file node.id --node-bundle ${bundleFile} --server-pubkey ${serverPub}${tlsFlag} --daemon`
      : `undertow-node ${flagAddr} --secret-file secret.txt --server-pubkey ${serverPub}${tlsFlag} --daemon`;
    return { requireCert, listenPort, defTarget, targetVal, cliCmd, lanIps, parentHost };
  }

  function syncCascadeCliPreview() {
    if (!st.modal || st.modal.type !== 'cascade') return;
    const shortNd = (st.nodes || []).find((n) => n.id === st.modal.nodeId);
    const shortTag = shortNd ? ('#' + shortNd.numeric_id) : st.modal.nodeId;
    const isPassive = st.modal.mode === 'connect';
    const info = computeCascadeCliCmd(st.modal, shortTag, isPassive);
    const pre = $('#cas-cli-pre');
    if (pre) pre.textContent = info.cliCmd;
    const cp = $('#cas-cli-copy');
    if (cp) cp.dataset.copy = info.cliCmd;
    if (isPassive && st.modal.childTarget === undefined) {
      const tgt = $('#cas-child-target');
      if (tgt) tgt.value = info.defTarget;
    }
  }

  function buildCascadeChildHelper(m, shortTag, isPassiveChild) {
    const canFleet = h.hasCap('fleet_admin');
    const { requireCert, listenPort, defTarget, targetVal, cliCmd, lanIps, parentHost } = computeCascadeCliCmd(m, shortTag, isPassiveChild);
    const osKey = m.childOs === 'ps' ? 'ps' : 'posix';
    const activePaste = osKey === 'ps' ? (m.childPastePs || '') : (m.childPasteSh || '');
    const initCmd = 'undertow-node --init-identity node.id';
    const targetLabel = isPassiveChild ? '下级被动监听地址' : `下级连接的 ${shortTag} 地址`;
    const targetHint = isPassiveChild
      ? '下级节点监听此端口，等待上级主动连入。'
      : (lanIps.length ? `已自动优先填入 ${shortTag} 内网 IP，点击下方地址可一键切换。` : `若下级在纯内网，请改为 ${shortTag} 的内网可达 IP:${listenPort}。`);
    const ipCandidates = [];
    if (!isPassiveChild) {
      const seenCand = new Set();
      for (const ip of lanIps) {
        const hp = fmtHostPort(ip, listenPort);
        if (hp && !seenCand.has(hp)) { seenCand.add(hp); ipCandidates.push({ label: '内网 ' + hp, addr: hp }); }
      }
      if (parentHost) {
        const php = fmtHostPort(parentHost, listenPort);
        if (php && !seenCand.has(php)) { seenCand.add(php); ipCandidates.push({ label: '来源 ' + php, addr: php }); }
      }
    }
    const issuePrimary = !!(m.done && !m.childCert);
    const pastePrimary = !!(m.done && m.childCert && !activePaste);

    const certFlow = requireCert ? `
      <div class="field">
        <label>① 在目标终端生成身份并获取 64 位公钥</label>
        <div class="code-wrap"><div class="pre">${esc(initCmd)}</div><button class="copy-btn" data-copy="${esc(initCmd)}">复制</button></div>
      </div>
      ${canFleet ? `<div class="field">
        <label for="cas-child-pub">② 粘贴目标终端输出的 64 位公钥，原地签发 V3 证书与配置</label>
        <div class="row gap-sm">
          <input id="cas-child-pub" class="input mono flex-1" value="${esc(m.childPub || '')}" placeholder="粘贴 64 位 hex 公钥">
          <button class="btn ${issuePrimary ? 'primary' : ''} sm${m.certBusy ? ' is-busy' : ''}" data-act="cas-issue-cert" ${m.certBusy ? 'disabled' : ''}>${m.childCert ? '重新签发' : '签发证书'}</button>
        </div>
      </div>` : `<div class="notice warn">当前集群要求 V3 证书，请联系管理员在「安全与集群 → 签发证书」为该公钥签发证书包。</div>`}
      ${m.childCert ? `<div class="stack">
        <div class="notice ok">已签发下级节点 UUID <code>${esc(m.childCert.uuid)}</code> · 证书 <code>#${esc(m.childCert.serial)}</code></div>
        <div class="ob-controls">
          <span class="xs">③ 目标终端写入配置并后台启动（隔离内网免下载）</span>
          <div class="seg" data-seg="cas-os">
            <button data-act="cas-os:posix" aria-pressed="${osKey === 'posix'}">Linux / macOS</button>
            <button data-act="cas-os:ps" aria-pressed="${osKey === 'ps'}">Windows PowerShell</button>
          </div>
        </div>
        ${activePaste
          ? `<div class="code-wrap"><div class="pre pre-cmd">${esc(activePaste)}</div><button class="copy-btn" data-act="cas-copy-paste">复制命令</button></div>
             <p class="xs">单次凭证已载入本弹窗并做好 0600 / 仅当前用户权限保护，关闭弹窗即清除。</p>`
          : `<div class="row wrap gap-sm">
              <button class="btn ${pastePrimary ? 'primary' : ''} sm${m.pasteBusy ? ' is-busy' : ''}" data-act="cas-copy-paste" ${m.pasteBusy ? 'disabled' : ''}>生成并复制终端写入启动命令</button>
              ${!m.childDelivered ? `<a class="btn sm" data-one-time-dl="1" href="/api/v1/deliveries/${esc(m.childCert.bundle_delivery_id)}">下载 ${esc(m.childCert.bundle_filename)}</a>` : ''}
              ${!m.childDelivered && m.childCert.config_delivery_id ? `<a class="btn sm" data-one-time-dl="1" href="/api/v1/deliveries/${esc(m.childCert.config_delivery_id)}">下载 node.toml</a>` : ''}
            </div>
            <p class="xs">点击「生成并复制」会单次读取证书与配置并拼出安全粘贴脚本（无需目标机能连控制端）；若要手动传文件可直接下载。</p>`}
      </div>` : ''}
      <details class="details-box">
        <summary>已有证书包？直接查看 CLI 启动命令</summary>
        <div class="details-body">
          <div class="code-wrap"><div class="pre" id="cas-cli-pre">${esc(cliCmd)}</div><button class="copy-btn" id="cas-cli-copy" data-copy="${esc(cliCmd)}">复制</button></div>
        </div>
      </details>
    ` : `
      <div class="field">
        <label>目标终端启动命令</label>
        <div class="code-wrap"><div class="pre" id="cas-cli-pre">${esc(cliCmd)}</div><button class="copy-btn" id="cas-cli-copy" data-copy="${esc(cliCmd)}">复制</button></div>
      </div>
    `;

    const bins = st.nodeBins || [];
    const canPushBin = bins.length > 0 && h.hasCap('files_transfer') && isNodeOnline(m.nodeId);
    const pickedPlat = m.pushPlat || (bins[0] && bins[0].platform) || '';
    const pushBinHtml = canPushBin ? `<details class="details-box" id="cas-push-bin" ${m.pushBinOpen ? 'open' : ''}>
      <summary>目标内网机暂无 undertow-node？一键推送到 ${esc(shortTag)}</summary>
      <div class="details-body">
        <p class="xs">直接经加密隧道从控制端推送到 ${esc(shortTag)}，随后可在 ${esc(shortTag)} 的 Shell 终端经内网分发给下级。</p>
        <div class="field"><label for="cas-push-plat">要推送的目标架构</label>
          <select id="cas-push-plat" class="select">
            ${bins.map((b) => `<option value="${esc(b.platform)}" ${pickedPlat === b.platform ? 'selected' : ''}>${esc(b.platform)} (${esc(h.fmtBytes(b.size_bytes))})</option>`).join('')}
          </select>
        </div>
        <div class="field"><label for="cas-push-path">${esc(shortTag)} 保存路径（留空自动命名）</label><input id="cas-push-path" class="input mono" value="${esc(m.pushPath || '')}" placeholder="例如 /tmp/undertow-node-${esc(pickedPlat)}"></div>
        <div class="row wrap gap-sm">
          <button class="btn sm${m.pushBusy ? ' is-busy' : ''}" data-act="cas-push-bin" ${m.pushBusy ? 'disabled' : ''}>推送到 ${esc(shortTag)}</button>
          ${m.lastPushJob ? `<span class="xs">已启动推送：<code>${esc(m.lastPushJob)}</code>（可在「文件传输」查看进度）</span>` : ''}
        </div>
      </div>
    </details>` : `<p class="xs">目标内网机暂无 <code>undertow-node</code> 程序？可先通过「文件传输」上传到 ${esc(shortTag)}，再在 ${esc(shortTag)} 的 Shell 终端经内网分发。</p>`;

    return `<div class="stack">
      <div class="field">
        <label for="cas-child-target">${esc(targetLabel)}</label>
        <input id="cas-child-target" class="input mono" value="${esc(targetVal)}" placeholder="${esc(defTarget)}">
        ${ipCandidates.length ? `<div class="ip-chips">${ipCandidates.map((c) => `<button class="ip-chip mono${targetVal === c.addr ? ' active' : ''}" data-act="cas-pick-ip" data-ip="${esc(c.addr)}">${esc(c.label)}</button>`).join('')}</div>` : ''}
        <span class="xs">${esc(targetHint)}</span>
      </div>
      <label class="row"><input id="cas-child-tls" type="checkbox" ${m.childTls ? 'checked' : ''}><span>启用传输层 TLS（${shortTag} 若为旧版 WSS 节点且握手失败时勾选）</span></label>
      ${certFlow}
      ${pushBinHtml}
    </div>`;
  }

  function buildModalParts() {
    const m = st.modal;
    if (!m) return null;
    const busyAttr = m.busy ? 'disabled' : '';
    const busyCls = m.busy ? ' is-busy' : '';
    let title = '', body = '', foot = '';

    if (m.type === 'onboard') {
      title = m.result ? '节点接入包已就绪' : '添加节点';
      const listeners = (st.snapshot && st.snapshot.listeners) || [];
      if (!m.result) {
        const isCdn = m.mode === 'cdn';
        const ttlVal = String(m.ttl !== undefined ? m.ttl : '600');
        if (isCdn) {
          const validCdnProtos = ['ws', 'wss', 'grpc', 'grpcs'];
          const wsListeners = listeners.filter((l) => l.protocol === 'ws' || l.protocol === 'wss');
          const grpcListeners = listeners.filter((l) => l.protocol === 'grpc' || l.protocol === 'grpcs');
          const defaultCdnProto = (!wsListeners.length && grpcListeners.length) ? 'grpcs' : 'ws';
          const cdnProto = validCdnProtos.includes(m.cdnProto) ? m.cdnProto : defaultCdnProto;
          const isGrpcCdn = cdnProto === 'grpc' || cdnProto === 'grpcs';
          const isTlsCdn = cdnProto === 'wss' || cdnProto === 'grpcs';
          const matchingListeners = isGrpcCdn ? grpcListeners : wsListeners;
          const covertListeners = wsListeners.filter((l) => !!l.wire_profile);
          const defMatch = isGrpcCdn ? (grpcListeners[0] || null) : (covertListeners[0] || wsListeners[0] || null);
          const defProf = !isGrpcCdn && defMatch && defMatch.wire_profile ? defMatch.wire_profile : null;
          const useCovert = !isGrpcCdn && (m.useCovert !== undefined ? !!m.useCovert : !!defProf);
          const covertAuth = m.covertAuth || (defProf && defProf.auth_kind) || 'cookie';
          const covertAuthName = m.covertAuthName !== undefined
            ? m.covertAuthName
            : (covertAuth === 'subprotocol'
              ? ((defProf && defProf.subprotocol_value) || 'graphql-ws')
              : ((defProf && defProf.auth_name) || 'ut_sid'));
          const covertPad = m.covertPad !== undefined
            ? !!m.covertPad
            : !!(defProf && defProf.padding && ((defProf.padding.buckets && defProf.padding.buckets.length) || defProf.padding.max_pad > 0));
          const cdnAddr = m.cdnAddrDraft !== undefined ? m.cdnAddrDraft : '';
          const cdnDomain = m.domainDraft !== undefined ? m.domainDraft : ((defProf && defProf.host) || (defMatch && defMatch.domain) || '');
          const defaultPathForMode = isGrpcCdn
            ? '/undertow.v1.Tunnel/Stream'
            : (useCovert ? '/api/v2/events' : '/api/v1/stream');
          const cdnWsPath = m.wsPathDraft !== undefined
            ? m.wsPathDraft
            : ((defProf && defProf.path) || (defMatch && defMatch.ws_path) || defaultPathForMode);
          const addrPh = isTlsCdn
            ? '例如 122.228.223.14:443 或 edge.example.com:443'
            : '例如 122.228.223.14:80 或 xxx.w.kunlunpi.com:80';
          const protoDesc = cdnProto === 'ws'
            ? '内层自带 V3 证书 + Hop AEAD + E2E 全程加密，无需 CDN 证书，源站可保持 443 HTTPS 回源。'
            : cdnProto === 'wss'
              ? '外层叠加标准 TLS 1.3，连首个握手请求头一并隐藏，需在 CDN 侧配置该域名 HTTPS 证书。'
              : cdnProto === 'grpc'
                ? '标准 HTTP/2 h2c 双向流（application/grpc），适配 Nginx grpc_pass / Caddy / 内网 HTTP/2 反代。'
                : '标准 HTTP/2 + TLS 1.3 (ALPN h2) gRPC 双向流，适配 Cloudflare gRPC / Envoy / ALB 等企业 CDN。';
          body = `<div class="seg" data-seg="ob-mode">
              <button data-act="ob-mode:direct" aria-pressed="false">直连控制端</button>
              <button data-act="ob-mode:cdn" aria-pressed="true">经 CDN / 反代接入</button>
            </div>
            ${!matchingListeners.length ? `<div class="notice warn">控制端当前尚未开启 ${isGrpcCdn ? '<code>grpc</code> / <code>grpcs</code>' : '<code>ws</code> / <code>wss</code>'} 监听，建议先在「网络拓扑 → + 新增监听端口」开启对应源站入口。</div>` : ''}
            <div class="field">
              <label>CDN 入口协议</label>
              <div class="seg" data-seg="ob-cdn-proto">
                <button data-act="ob-cdn-proto:ws" aria-pressed="${cdnProto === 'ws'}">WS · 80</button>
                <button data-act="ob-cdn-proto:wss" aria-pressed="${cdnProto === 'wss'}">WSS · 443</button>
                <button data-act="ob-cdn-proto:grpc" aria-pressed="${cdnProto === 'grpc'}">gRPC · 80</button>
                <button data-act="ob-cdn-proto:grpcs" aria-pressed="${cdnProto === 'grpcs'}">gRPCS · 443</button>
              </div>
              <p class="xs">${protoDesc}</p>
            </div>
            <div class="field"><label for="ob-addr">CDN 边缘节点地址 (边缘 IP:端口 或 CNAME:端口)</label><input id="ob-addr" class="input mono" value="${esc(cdnAddr)}" placeholder="${addrPh}"></div>
            <div class="field"><label for="ob-domain">CDN 绑定域名 (Host / SNI)</label><input id="ob-domain" class="input mono" value="${esc(cdnDomain)}" placeholder="例如 edge.example.com"><span class="xs">节点直接连向上方边缘 IP，握手时自动携带此域名作为 ${isGrpcCdn ? ':authority（及 TLS SNI）' : 'Host 头（及 SNI）'}，无需改动公网 DNS。</span></div>
            ${!isGrpcCdn ? `<label class="row"><input id="ob-covert" type="checkbox" ${useCovert ? 'checked' : ''}><span>启用隐蔽伪装（Covert WireProfile：伪装站回退 + 标准门票头 + Padding）</span></label>` : ''}
            ${useCovert ? `
              <div class="notice">隐蔽伪装监听仅放行已登记节点证书（防主动探测）。新节点请先运行 <code>undertow-node --init-identity node.id</code> 并把 64 位公钥贴在下方，一次生成证书包 + 内嵌隐蔽配置的 <code>node.toml</code>；已登记节点可留空公钥。</div>
              <div class="field"><label for="ob-pubkey">节点公钥（64 位十六进制，首次接入隐蔽监听填写）</label><input id="ob-pubkey" class="input mono" value="${esc(m.pubkeyDraft || '')}" placeholder="留空则仅签发在线令牌与 node.toml"></div>
              <div class="field"><label for="ob-covert-auth">门票鉴权方式（需与服务端隐蔽监听一致）</label>
                <select id="ob-covert-auth" class="select">
                  <option value="cookie" ${covertAuth === 'cookie' ? 'selected' : ''}>Cookie（最通用，兼容所有 CDN）</option>
                  <option value="bearer" ${covertAuth === 'bearer' ? 'selected' : ''}>Authorization: Bearer</option>
                  <option value="subprotocol" ${covertAuth === 'subprotocol' ? 'selected' : ''}>Sec-WebSocket-Protocol</option>
                </select>
              </div>
              ${covertAuth !== 'bearer' ? `<div class="field"><label for="ob-covert-authname">${covertAuth === 'subprotocol' ? '子协议名称' : 'Cookie 键名'}</label><input id="ob-covert-authname" class="input mono" value="${esc(covertAuthName)}" placeholder="${covertAuth === 'subprotocol' ? 'graphql-ws' : 'ut_sid'}"></div>` : ''}
              <label class="row"><input id="ob-covert-pad" type="checkbox" ${covertPad ? 'checked' : ''}><span>开启流量分桶填充（Padding：[256, 1024, 4096]）</span></label>
            ` : ''}
            <div class="field"><label for="ob-ttl">${useCovert && (m.pubkeyDraft || '').trim() ? '离线证书有效期' : '一次性令牌有效期'}</label>
              <select id="ob-ttl" class="select">
                <option value="600" ${ttlVal === '600' ? 'selected' : ''}>10 分钟（推荐）</option>
                <option value="3600" ${ttlVal === '3600' ? 'selected' : ''}>1 小时</option>
                <option value="86400" ${ttlVal === '86400' ? 'selected' : ''}>24 小时</option>
                ${useCovert ? `<option value="2592000" ${ttlVal === '2592000' ? 'selected' : ''}>30 天（离线证书推荐）</option>` : ''}
              </select>
            </div>
            <details class="details-box" ${(m.wsPathDraft && m.wsPathDraft !== defaultPathForMode) || (m.backupsDraft && m.backupsDraft.trim()) || (m.binUrlDraft && m.binUrlDraft.trim()) ? 'open' : ''}>
              <summary>高可用、路径与自动下载选项（选填）</summary>
              <div class="details-body">
                <div class="field"><label for="ob-wspath">${isGrpcCdn ? 'gRPC 服务路径' : 'WebSocket 路径'}</label><input id="ob-wspath" class="input mono" value="${esc(cdnWsPath)}" placeholder="${defaultPathForMode}"></div>
                <div class="field"><label for="ob-backups">备用上级地址（选填，主入口失联后自动轮询切换）</label><textarea id="ob-backups" class="textarea mono" rows="2" placeholder="每行或逗号分隔，如 backup1.example.com:443, 1.2.3.4:443">${esc(m.backupsDraft || '')}</textarea><span class="xs">主入口或中间节点离线时，节点自动切向备用入口，身后子网保持连接并原地复活。</span></div>
                <div class="field"><label for="ob-binurl">节点程序下载地址（选填，目标机缺少 undertow-node 时自动按系统架构下载）</label><input id="ob-binurl" class="input mono" value="${esc(m.binUrlDraft || '')}" placeholder="例如 https://github.com/.../releases/latest/download 或直链"><span class="xs">填发布目录地址将按 Linux/macOS/Windows 与 CPU 架构自动匹配，填直链则直接下载。</span></div>
              </div>
            </details>`;
        } else {
          const picked = listeners.find((l) => l.id === m.listenerId);
          const manualMode = !listeners.length || m.listenerId === '__manual__';
          const defaultAddr = m.addrDraft !== undefined
            ? m.addrDraft
            : smartConnectAddr((picked && picked.local_addr) || (listeners[0] && listeners[0].local_addr) || '');
          const isLoopAddr = /^(?:127\.|localhost:|\[::1\]:)/i.test(defaultAddr.trim());
          body = `<div class="seg" data-seg="ob-mode">
              <button data-act="ob-mode:direct" aria-pressed="true">直连控制端</button>
              <button data-act="ob-mode:cdn" aria-pressed="false">经 CDN / 反代接入</button>
            </div>
            <div class="notice">系统自动签发一次性接入令牌并生成默认开启断线重连的 <code>node.toml</code>，节点启动后自动上线。</div>
            ${listeners.length ? `<div class="field"><label for="ob-listener">接入端口（自动匹配对应协议）</label>
              <select id="ob-listener" class="select">
                ${listeners.map((l) => `<option value="${esc(l.id)}" ${m.listenerId === l.id ? 'selected' : ''}>${esc(l.name)} · ${esc(l.local_addr)} (${esc(l.protocol.toUpperCase())})</option>`).join('')}
                <option value="__manual__" ${m.listenerId === '__manual__' ? 'selected' : ''}>手动指定协议与地址…</option>
              </select>
            </div>` : ''}
            ${manualMode ? `<div class="field"><label for="ob-scene">传输协议</label>
              <select id="ob-scene" class="select">
                <option value="raw" ${m.scene === 'raw' ? 'selected' : ''}>raw（内网高速直连）</option>
                <option value="ws" ${m.scene === 'ws' ? 'selected' : ''}>ws（WebSocket · 80 / 反代内网）</option>
                <option value="wss" ${m.scene === 'wss' ? 'selected' : ''}>wss（WebSocket + TLS 1.3）</option>
                <option value="grpc" ${m.scene === 'grpc' ? 'selected' : ''}>grpc（HTTP/2 gRPC · h2c）</option>
                <option value="grpcs" ${m.scene === 'grpcs' ? 'selected' : ''}>grpcs（gRPC + TLS 1.3 · ALPN h2）</option>
                <option value="quic" ${m.scene === 'quic' ? 'selected' : ''}>quic（弱网 / 跨公网低延迟）</option>
                <option value="icmp" ${m.scene === 'icmp' ? 'selected' : ''}>icmp（ICMP Ping 隧道 · 仅通 Ping 隔离内网）</option>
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
            </div>
            <details class="details-box" ${(m.backupsDraft && m.backupsDraft.trim()) || (m.binUrlDraft && m.binUrlDraft.trim()) ? 'open' : ''}>
              <summary>高可用与自动下载选项（备用上级 · 节点程序下载地址，选填）</summary>
              <div class="details-body">
                <div class="field"><label for="ob-backups">备用上级地址（选填，逗号或换行分隔）</label><textarea id="ob-backups" class="textarea mono" rows="2" placeholder="例如 backup-relay-a:9000, backup-relay-b:9000">${esc(m.backupsDraft || '')}</textarea><span class="xs">适合多级链路中继/出口节点：主上级失联时自动切换备用中继，身后子网无需人工干预自动复活。</span></div>
                <div class="field"><label for="ob-binurl">节点程序下载地址（选填，目标机缺少 undertow-node 时自动按系统架构下载）</label><input id="ob-binurl" class="input mono" value="${esc(m.binUrlDraft || '')}" placeholder="例如 https://github.com/.../releases/latest/download 或直链"><span class="xs">若目标机已放好 undertow-node，留空即可直接启动。</span></div>
              </div>
            </details>`;
        }
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="ob-issue" ${busyAttr}>生成配置与令牌</button>`;
      } else {
        const r = m.result;
        const isBundle = !!r.bundle_delivery_id;
        const bs = m.bootstrap || null;
        const osKey = ['linux', 'macos', 'windows'].includes(m.bsOs) ? m.bsOs : 'linux';
        const runKey = m.bsRun === 'service' ? 'service' : 'daemon';
        const cmdField = `${osKey}_${runKey}`;
        const activeCmd = bs && bs[cmdField] ? bs[cmdField] : '';
        const uninstCmd = bs && bs[`uninstall_${osKey}`] ? bs[`uninstall_${osKey}`] : '';
        const isServerHosted = !!(bs && bs.download_source === 'server');
        const hostedPlats = (bs && Array.isArray(bs.hosted_platforms)) ? bs.hosted_platforms : [];
        const osHosted = osKey === 'windows'
          ? hostedPlats.includes('windows-amd64')
          : osKey === 'macos'
            ? hostedPlats.some((p) => p.startsWith('darwin-'))
            : hostedPlats.some((p) => p.startsWith('linux-'));
        const osHint = isServerHosted
          ? (osHosted
            ? (osKey === 'windows'
              ? (runKey === 'service'
                ? '一条命令自动从本控制端下载 undertow-node.exe、校验 SHA-256、锁定目录权限并注册计划任务开机自启。'
                : '一条命令自动从本控制端下载 undertow-node.exe、校验 SHA-256、锁定目录权限并后台立即启动（免管理员）。')
              : osKey === 'macos'
                ? (runKey === 'service'
                  ? '一条命令自动从本控制端下载对应架构 undertow-node、校验 SHA-256、写入 0600 配置并注册 LaunchAgent 开机自启。'
                  : '一条命令自动从本控制端下载对应架构 undertow-node、校验 SHA-256、写入 0600 配置并后台立即启动（免 sudo）。')
                : (runKey === 'service'
                  ? '一条命令自动从本控制端下载对应架构 undertow-node、校验 SHA-256、写入 0600 配置并注册 systemd 开机自启。'
                  : '一条命令自动从本控制端下载对应架构 undertow-node、校验 SHA-256、写入 0600 配置并后台立即启动（免 root）。'))
            : `控制端当前已托管 ${hostedPlats.join(' / ') || '无'}；如需空白 ${osKey} 机器自动下载，请将对应二进制放到控制端 /etc/undertow/node-bins/ 目录。`)
          : (osKey === 'windows'
            ? (runKey === 'service'
              ? '在 Windows PowerShell 粘贴运行：自动锁定目录仅当前用户/SYSTEM 可读，写入配置并注册开机/登录自启计划任务（UndertowNode）后立即启动。'
              : '在 Windows PowerShell 粘贴运行：无需管理员权限，自动锁定目录权限、写入配置并后台拉起节点。')
            : osKey === 'macos'
              ? (runKey === 'service'
                ? '在 macOS 终端粘贴运行：无需 sudo，写入 0600 配置、解除隔离标记并注册 LaunchAgent 开机自启。'
                : '在 macOS 终端粘贴运行：无需 sudo，写入 0600 配置、解除隔离标记并后台立即启动。')
              : (runKey === 'service'
                ? '在 Linux 终端粘贴运行：自动识别 root/非 root，写入 0600 配置并注册 systemd 开机自启（无 systemd 容器内自动回退后台常驻）。'
                : '在 Linux 终端粘贴运行：兼容 Ubuntu / Debian / Alpine，无需 root，写入 0600 配置并后台立即启动。'));
        body = `<div class="notice ${isServerHosted && osHosted ? '' : 'warn'}">${isServerHosted && osHosted ? `本控制端已内置节点程序托管（${esc(hostedPlats.join(' / '))}），空白机器复制下方一条命令即可自动下载、双重 SHA-256 校验并启动。` : esc(r.security_note)}</div>
          <dl class="kv">${r.uuid ? `<dt>节点 UUID</dt><dd class="mono">${esc(r.uuid)}</dd>` : ''}<dt>${isBundle ? '证书序号' : '令牌序号'}</dt><dd class="mono">${esc(r.serial)}</dd><dt>控制端根指纹</dt><dd class="mono">${esc(h.shortFp(r.server_pubkey))}</dd></dl>
          ${activeCmd ? `
            <div class="ob-controls">
              <div class="seg" data-seg="ob-os">
                <button data-act="ob-os:linux" aria-pressed="${osKey === 'linux'}">Linux</button>
                <button data-act="ob-os:macos" aria-pressed="${osKey === 'macos'}">macOS</button>
                <button data-act="ob-os:windows" aria-pressed="${osKey === 'windows'}">Windows</button>
              </div>
              <div class="seg" data-seg="ob-run">
                <button data-act="ob-run:daemon" aria-pressed="${runKey === 'daemon'}">后台立即运行</button>
                <button data-act="ob-run:service" aria-pressed="${runKey === 'service'}">开机自启服务</button>
              </div>
            </div>
            <p class="xs">${esc(osHint)}</p>
            <div class="code-wrap"><div class="pre pre-cmd">${esc(activeCmd)}</div><button class="copy-btn" data-act="ob-copy-cmd">一键复制</button></div>
            ${uninstCmd ? `
              <details class="details-box">
                <summary>停止与卸载命令（${osKey === 'windows' ? 'Windows PowerShell' : osKey === 'macos' ? 'macOS' : 'Linux'}）</summary>
                <div class="details-body">
                  <div class="code-wrap"><div class="pre pre-cmd">${esc(uninstCmd)}</div><button class="copy-btn" data-act="ob-copy-uninst">复制</button></div>
                </div>
              </details>
            ` : ''}
            <details class="details-box">
              <summary>或手动下载独立文件（node.toml / ${esc(isBundle ? (r.bundle_filename || 'node.bundle') : 'enroll.token')}）</summary>
              <div class="details-body">
                <p class="xs">手动放进同一目录后执行：</p>
                <div class="code-wrap"><div class="pre">${esc(r.bootstrap_hint)}</div><button class="copy-btn" data-copy="${esc(r.bootstrap_hint)}">复制</button></div>
                <div class="row wrap mt-xs">
                  ${isBundle
                    ? `<a class="btn" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.bundle_delivery_id)}">下载 ${esc(r.bundle_filename || 'node.bundle')}（仅限一次）</a>`
                    : `<a class="btn" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.token_delivery_id)}">下载 enroll.token（仅限一次）</a>`}
                  ${r.config_delivery_id ? `<a class="btn" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.config_delivery_id)}">下载 node.toml（仅限一次）</a>` : ''}
                </div>
              </div>
            </details>
          ` : `
            <p class="xs">将两个文件放进同一目录后执行（<code>undertow-node</code> 会自动读取当前目录 <code>node.toml</code>）：</p>
            <div class="code-wrap"><div class="pre">${esc(r.bootstrap_hint)}</div><button class="copy-btn" data-copy="${esc(r.bootstrap_hint)}">复制</button></div>
            <div class="row wrap">
              ${isBundle
                ? `<a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.bundle_delivery_id)}">下载 ${esc(r.bundle_filename || 'node.bundle')}（仅限一次）</a>`
                : `<a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.token_delivery_id)}">下载 enroll.token（仅限一次）</a>`}
              ${r.config_delivery_id ? `<a class="btn" data-one-time-dl="1" href="/api/v1/deliveries/${esc(r.config_delivery_id)}">下载 node.toml（仅限一次）</a>` : ''}
            </div>
          `}`;
        foot = `${activeCmd ? `<button class="btn primary" data-act="ob-copy-cmd">复制一键安装命令</button>` : ''}<button class="btn${activeCmd ? '' : ' primary'}" data-act="close-modal">完成</button>`;
      }
    } else if (m.type === 'add_listener') {
      const proto = m.proto || 'wss';
      const showWs = proto === 'ws' || proto === 'wss';
      const isGrpc = proto === 'grpc' || proto === 'grpcs';
      const showPath = showWs || isGrpc;
      const isDns = proto === 'dns' || proto === 'doh';
      const showDomain = proto === 'raw_tls' || showPath || proto === 'quic' || isDns;
      const covertOn = showWs && !!m.covert;
      const cAuth = m.covertAuth || 'cookie';
      const cDecoy = m.covertDecoy || 'static';
      const defPort = proto === 'raw' ? '9000' : proto === 'quic' ? '8443' : proto === 'grpc' ? '50051' : proto === 'icmp' ? '0' : proto === 'dns' ? '5353' : '9443';
      const defBind = m.bindDraft !== undefined ? m.bindDraft : ((proto === 'icmp' ? '0.0.0.0:' : '127.0.0.1:') + defPort);
      const scope = /^0\.0\.0\.0:/.test(defBind.trim()) ? 'all' : /^127\.0\.0\.1:/.test(defBind.trim()) ? 'loop' : 'custom';
      title = '新增控制端监听端口';
      body = `<div class="notice">${proto === 'icmp' ? 'ICMP Echo 隧道无端口号（填 0.0.0.0:0 即可），专用于禁 TCP/UDP 仅通 Ping 的隔离内网；服务端需 root / CAP_NET_RAW 权限，不影响正常 ping。' : '免重启立即生效，自动沿用当前 V3 证书安全策略。默认仅监听本机回环；需要外部节点连入时请显式切到「所有网卡」或填指定网卡 IP。'}</div>
        <div class="field"><label for="ls-proto">传输协议</label>
          <select id="ls-proto" class="select">
            <option value="raw" ${proto === 'raw' ? 'selected' : ''}>raw — 纯 TCP（V3 证书 + AEAD 加密，速度最快）</option>
            <option value="raw_tls" ${proto === 'raw_tls' ? 'selected' : ''}>raw + TLS 1.3 — 外层标准 TLS</option>
            <option value="ws" ${proto === 'ws' ? 'selected' : ''}>ws — WebSocket (RFC 6455)</option>
            <option value="wss" ${proto === 'wss' ? 'selected' : ''}>wss — WebSocket + TLS 1.3（适合反代 / CDN）</option>
            <option value="grpc" ${proto === 'grpc' ? 'selected' : ''}>grpc — HTTP/2 gRPC (h2c · Nginx / Caddy 反代后端)</option>
            <option value="grpcs" ${proto === 'grpcs' ? 'selected' : ''}>grpcs — gRPC + TLS 1.3 (ALPN h2 · 适合 Cloudflare / CDN)</option>
            <option value="quic" ${proto === 'quic' ? 'selected' : ''}>quic — UDP + TLS 1.3（抗弱网低延迟）</option>
            <option value="icmp" ${proto === 'icmp' ? 'selected' : ''}>icmp — ICMP Echo 隧道（穿透禁 TCP/UDP 仅通 Ping 内网 · 需 root）</option>
            <option value="dns" ${proto === 'dns' ? 'selected' : ''}>dns — UDP DNS 兜底隧道（Base32 QNAME / TXT · 极端受限内网）</option>
            <option value="doh" ${proto === 'doh' ? 'selected' : ''}>doh — DNS-over-HTTPS (RFC 8484 TLS 1.3 · 过企业代理与防火墙)</option>
          </select>
        </div>
        <div class="field">
          <label for="ls-bind">监听地址 (ip:port)</label>
          <div class="seg" data-seg="ls-scope">
            <button data-act="ls-scope:loop" aria-pressed="${scope === 'loop'}">仅本机 127.0.0.1</button>
            <button data-act="ls-scope:all" aria-pressed="${scope === 'all'}">所有网卡 0.0.0.0</button>
          </div>
          <input id="ls-bind" class="input mono mt-xs" value="${esc(defBind)}" placeholder="127.0.0.1:9443">
        </div>
        <label class="row"><input id="ls-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动恢复此监听</span></label>
        ${showWs ? `<label class="row"><input id="ls-covert" type="checkbox" ${covertOn ? 'checked' : ''}><span>启用隐蔽伪装（Covert WireProfile：伪装站回退 + 门票鉴权 + Padding）</span></label>` : ''}
        ${covertOn ? `
          <div class="field"><label for="ls-domain">伪装绑定域名 Host（必填，需与 CDN 域名一致）</label><input id="ls-domain" class="input mono" value="${esc(m.domainDraft || '')}" placeholder="例如 edge.example.com"></div>
          <div class="field"><label for="ls-wspath">隐蔽 WebSocket 路径</label><input id="ls-wspath" class="input mono" value="${esc(m.wsPathDraft || '/api/v2/events')}" placeholder="/api/v2/events"></div>
          <div class="field"><label for="ls-covert-auth">门票鉴权方式</label>
            <select id="ls-covert-auth" class="select">
              <option value="cookie" ${cAuth === 'cookie' ? 'selected' : ''}>Cookie（最通用，兼容全部 CDN）</option>
              <option value="bearer" ${cAuth === 'bearer' ? 'selected' : ''}>Authorization: Bearer</option>
              <option value="subprotocol" ${cAuth === 'subprotocol' ? 'selected' : ''}>Sec-WebSocket-Protocol</option>
            </select>
          </div>
          ${cAuth !== 'bearer' ? `<div class="field"><label for="ls-covert-authname">${cAuth === 'subprotocol' ? '子协议名' : 'Cookie 键名'}</label><input id="ls-covert-authname" class="input mono" value="${esc(m.covertAuthName !== undefined ? m.covertAuthName : (cAuth === 'subprotocol' ? 'graphql-ws' : 'ut_sid'))}"></div>` : ''}
          <div class="field"><label for="ls-covert-decoy">非法探测伪装回退方式</label>
            <select id="ls-covert-decoy" class="select">
              <option value="static" ${cDecoy === 'static' ? 'selected' : ''}>静态伪装网页（留空目录使用内置 200 OK 页面）</option>
              <option value="proxy" ${cDecoy === 'proxy' ? 'selected' : ''}>反向代理到真实上游服务 (host:port)</option>
            </select>
          </div>
          <div class="field"><label for="ls-covert-decoyval">${cDecoy === 'proxy' ? '真实上游地址 (host:port)' : '静态网页目录路径（可选，留空用内置页）'}</label><input id="ls-covert-decoyval" class="input mono" value="${esc(m.covertDecoyVal || '')}" placeholder="${cDecoy === 'proxy' ? '例如 127.0.0.1:8080' : '例如 /var/www/html（留空返回内置页）'}"></div>
          <label class="row"><input id="ls-covert-pad" type="checkbox" ${m.covertPad !== false ? 'checked' : ''}><span>开启流量分桶填充（Padding：[256, 1024, 4096] + 5ms 抖动）</span></label>
        ` : `
          <details class="details-box" ${(m.nameDraft || m.wsPathDraft || m.domainDraft) ? 'open' : ''}>
            <summary>高级选项（名称 / 路径 / SNI，可选）</summary>
            <div class="details-body">
              <div class="field"><label for="ls-name">显示名称（留空自动命名）</label><input id="ls-name" class="input" value="${esc(m.nameDraft || '')}" placeholder="例如 公网 WSS 入口"></div>
              ${showPath ? `<div class="field"><label for="ls-wspath">${isGrpc ? 'gRPC 服务路径（可选）' : 'WebSocket 路径（可选）'}</label><input id="ls-wspath" class="input mono" value="${esc(m.wsPathDraft || '')}" placeholder="${isGrpc ? '/undertow.v1.Tunnel/Stream' : '/api/v1/stream'}"></div>` : ''}
              ${showDomain ? `<div class="field"><label for="ls-domain">${isDns ? 'DNS Zone 域名（可选，默认 t.undertow.internal）' : 'TLS SNI / Host 域名（可选）'}</label><input id="ls-domain" class="input mono" value="${esc(m.domainDraft || '')}" placeholder="${isDns ? 't.example.com' : 'edge.example.com'}"></div>` : ''}
            </div>
          </details>
        `}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="ls-submit" ${busyAttr}>开启监听</button>`;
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
            <option value="grpc" ${proto === 'grpc' ? 'selected' : ''}>grpc (HTTP/2 h2c)</option>
            <option value="grpcs" ${proto === 'grpcs' ? 'selected' : ''}>grpcs (H2 + TLS)</option>
            <option value="quic" ${proto === 'quic' ? 'selected' : ''}>quic (UDP)</option>
            <option value="icmp" ${proto === 'icmp' ? 'selected' : ''}>icmp (Ping 隧道)</option>
          </select>
        </div>
        <label class="row"><input id="dl-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动重连</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="dl-submit" ${busyAttr}>开始连接</button>`;
    } else if (m.type === 'acl') {
      const a = m.acl || {};
      const en = m.aclEnabled !== undefined ? m.aclEnabled : !!a.enabled;
      const dis = en ? '' : 'disabled';
      title = '代理目标出口 ACL（SSRF 防护）';
      body = `${a.load_error ? `<div class="notice red">${esc(a.load_error)}。重新保存有效策略后将恢复正常状态。</div>` : ''}
        <div class="notice">作用于所有新建的 SOCKS5 / HTTP 代理连接与正向映射（不中断既有连接）。对 IP 字面量实时生效；域名按名称规则匹配，若需防止 DNS 解析至受限 IP，请同时在出口节点开启 <code>--sandbox</code>。禁止规则优先于允许规则。${a.persistent === false ? ' 当前为仅内存模式（未配置持久化路径），重启后不会保留。' : ''}</div>
        <label class="row"><input id="acl-en" type="checkbox" ${en ? 'checked' : ''}><span><b>启用目标出口拦截</b></span></label>
        <div id="acl-sub-rules" class="stack ${en ? '' : 'disabled-group'}" ${en ? '' : 'inert'}>
          <label class="row"><input id="acl-meta" type="checkbox" ${a.block_cloud_metadata ? 'checked' : ''} ${dis}><span>禁止访问云厂商元数据（169.254.169.254 / 100.100.100.200）</span></label>
          <label class="row"><input id="acl-loop" type="checkbox" ${a.block_loopback ? 'checked' : ''} ${dis}><span>禁止访问本机回环地址（127.0.0.0/8 / ::1 / localhost）</span></label>
          <label class="row"><input id="acl-lan" type="checkbox" ${a.block_private_lan ? 'checked' : ''} ${dis}><span>禁止访问私网段（10.0.0.0/8 / 172.16.0.0/12 / 192.168.0.0/16）</span></label>
          <div class="field"><label for="acl-allow">仅允许访问的目标（每行一条 CIDR/IP/域名，留空表示不限）</label><textarea id="acl-allow" class="textarea mono" ${dis}>${esc((a.allow_rules || []).join('\n'))}</textarea></div>
          <div class="field"><label for="acl-deny">明确禁止的目标（每行一条，优先于允许规则）</label><textarea id="acl-deny" class="textarea mono" ${dis}>${esc((a.deny_rules || []).join('\n'))}</textarea></div>
        </div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="acl-submit" ${busyAttr}>${en ? '保存并启用' : '保存（保持关闭）'}</button>`;
    } else if (m.type === 'issue_cert') {
      const ttlVal = String(m.ttl !== undefined ? m.ttl : '2592000');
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
      foot = `<button class="btn" data-act="close-modal">关闭</button><button class="btn primary${busyCls}" data-act="ic-submit" ${busyAttr}>签发证书包</button>`;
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
      const targetOk = isNodeOnline(m.nodeId);
      title = '新建端口映射';
      body = `${renderNodePicker('mm-node', m.nodeId)}
        <div class="seg" data-seg="mm-kind">
          <button data-act="mm-kind:forward" aria-pressed="${m.kind === 'forward'}">正向：控制端 → 节点内网</button>
          <button data-act="mm-kind:backward" aria-pressed="${m.kind === 'backward'}">反向：节点侧 → 控制端</button>
        </div>
        <p class="xs">${m.kind === 'forward' ? '适用场景：从本机/控制端访问目标节点可达的内网服务（如内网 Web、数据库、RDP）。' : '适用场景：让目标节点所在内网的机器通过节点端口回连到控制端这边的服务。'}</p>
        ${m.kind === 'forward' ? `
          <div class="field">
            <label>控制端入口端口</label>
            <div class="seg" data-seg="mm-portmode">
              <button data-act="mm-portmode:auto" aria-pressed="${autoPort}">自动分配空闲端口（推荐）</button>
              <button data-act="mm-portmode:custom" aria-pressed="${!autoPort}">指定监听地址</button>
            </div>
            ${!autoPort ? `<input id="mm-src" class="input mono mt-xs" value="${esc(m.fwdSrc !== undefined ? m.fwdSrc : '127.0.0.1:8080')}" placeholder="例如 127.0.0.1:8080">` : ''}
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
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="mm-submit" ${(!targetOk || m.busy) ? 'disabled' : ''}>立即创建</button>`;
    } else if (m.type === 'socks') {
      const ttlVal = Number(m.ttl || 0);
      const genPw = m.genPw !== false;
      const autoPort = m.autoPort !== false;
      const targetOk = isNodeOnline(m.nodeId) && !st.tunnels.some((t) => t.node_id === m.nodeId && t.kind === 'socks');
      title = '新建 SOCKS5 / HTTP 代理';
      body = `<div class="notice">单端口自动兼容 SOCKS5 (TCP/UDP) 与 HTTP CONNECT，客户端无需区分端口。</div>
        ${renderNodePicker('sk-node', m.nodeId, true)}
        <div class="field">
          <label>控制端入口端口</label>
          <div class="seg" data-seg="sk-portmode">
            <button data-act="sk-portmode:auto" aria-pressed="${autoPort}">自动分配空闲端口（推荐）</button>
            <button data-act="sk-portmode:custom" aria-pressed="${!autoPort}">指定监听地址</button>
          </div>
          ${!autoPort ? `<input id="sk-bind" class="input mono mt-xs" value="${esc(m.bindDraft !== undefined ? m.bindDraft : '127.0.0.1:10808')}" placeholder="例如 127.0.0.1:10808">` : ''}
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
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="sk-submit" ${(!targetOk || m.busy) ? 'disabled' : ''}>开启代理</button>`;
    } else if (m.type === 'pool') {
      const genPw = m.genPw !== false;
      const autoPort = m.autoPort !== false;
      const strat = m.strategy || 'lowest_rtt';
      const selectedSet = new Set(m.members || []);
      const canDirect = h.hasCap('proxy_acl_admin');
      const liveCount = (st.nodes || []).filter((n) => selectedSet.has(n.id)).length;
      title = '新建多节点代理池（SOCKS5 / HTTP）';
      body = `<div class="notice">单一本地入口自动调度至多个在线节点；主节点离线时按策略瞬时无缝切换，同端口兼容 SOCKS5 与 HTTP CONNECT。</div>
        <div class="field"><label for="pl-name">代理池名称</label><input id="pl-name" class="input" value="${esc(m.nameDraft || '')}" placeholder="例如：核心出口池（留空自动命名）"></div>
        <div class="field">
          <label>选择成员节点（主备模式按勾选顺序优先，已选 ${liveCount} 个）</label>
          <div class="stack gap-xs">
            ${(st.nodes || []).map((n) => `<label class="row"><input type="checkbox" class="pl-member-cb" value="${esc(n.id)}" ${selectedSet.has(n.id) ? 'checked' : ''}><span>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)} <span class="xs mono">(${esc(n.ip)}${n.rtt_ms !== null && n.rtt_ms !== undefined ? ' · ' + esc(n.rtt_ms) + 'ms' : ''})</span></span></label>`).join('')}
          </div>
        </div>
        <div class="field"><label for="pl-strat">调度策略</label>
          <select id="pl-strat" class="select">
            <option value="lowest_rtt" ${strat === 'lowest_rtt' ? 'selected' : ''}>最低延迟优先（自动选最快在线节点）</option>
            <option value="failover" ${strat === 'failover' ? 'selected' : ''}>主备故障转移（按顺序优先，掉线自动切备）</option>
            <option value="round_robin" ${strat === 'round_robin' ? 'selected' : ''}>轮询分摊（依次均匀分发连接）</option>
          </select>
        </div>
        <div class="field">
          <label>控制端入口端口</label>
          <div class="seg" data-seg="pl-portmode">
            <button data-act="pl-portmode:auto" aria-pressed="${autoPort}">自动分配空闲端口（推荐）</button>
            <button data-act="pl-portmode:custom" aria-pressed="${!autoPort}">指定监听地址</button>
          </div>
          ${!autoPort ? `<input id="pl-bind" class="input mono mt-xs" value="${esc(m.bindDraft !== undefined ? m.bindDraft : '127.0.0.1:10880')}" placeholder="例如 127.0.0.1:10880">` : ''}
        </div>
        <div class="field"><label for="pl-user">认证用户名（${genPw ? '留空自动设为 ut' : '留空表示无认证'}）</label><input id="pl-user" class="input" value="${esc(m.userDraft || '')}" placeholder="${genPw ? '留空自动使用 ut' : '留空表示无密码认证'}"></div>
        <label class="row"><input id="pl-gen" type="checkbox" ${genPw ? 'checked' : ''}><span>自动生成高强度随机密码（仅展示一次，加密保存）</span></label>
        ${!genPw ? `<div class="field"><label for="pl-pass">自定义认证密码（留空表示无认证）</label><input id="pl-pass" class="input" type="password" value="${esc(m.passDraft || '')}" placeholder="输入自定义密码或留空"></div>` : ''}
        <details class="details-box">
          <summary>高级选项：域名/CIDR 智能分流、并发与带宽限速</summary>
          <div class="details-body stack">
            <div class="field">
              <label for="pl-rules">分流规则（每行一条：<code>目标 =&gt; 动作</code>，自上而下首条命中）</label>
              <textarea id="pl-rules" class="input mono" rows="4" placeholder="*.corp.local => node:<节点UUID>&#10;10.0.0.0/8 => pool&#10;*.ads.example => reject${canDirect ? '\n192.168.1.0/24 => direct' : ''}">${esc(m.rulesDraft || '')}</textarea>
              <p class="xs">支持精确域名、<code>*.后缀</code>、IPv4/IPv6 CIDR 与 <code>*</code>；动作支持 <code>pool</code>、<code>node:&lt;UUID&gt;</code>、<code>reject</code>${canDirect ? '、<code>direct</code>（仅管理员）' : ''}。</p>
            </div>
            <div class="row wrap gap-sm">
              <div class="field"><label for="pl-maxconns">最大并发连接</label><input id="pl-maxconns" class="input mono" type="number" min="1" max="4096" value="${esc(m.maxConns || 256)}"></div>
              <div class="field"><label for="pl-bps">带宽上限（KB/s，0 为不限速）</label><input id="pl-bps" class="input mono" type="number" min="0" value="${esc(m.kbpsDraft || 0)}"></div>
            </div>
          </div>
        </details>
        <label class="row"><input id="pl-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>控制端重启后自动恢复此代理池</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="pl-submit" ${(liveCount === 0 || m.busy) ? 'disabled' : ''}>创建代理池</button>`;
    } else if (m.type === 'create_tun') {
      title = '创建 TUN 虚拟网卡（L3 透明路由）';
      body = `<div class="notice">在控制端宿主创建虚拟 TUN 接口（需控制端拥有 root / CAP_NET_ADMIN 权限，远端节点无需 root）。创建后即可绑定目标内网 CIDR 路由。</div>
        <div class="field"><label for="tn-name">虚拟网卡名称（留空自动分配，最多 15 字符）</label><input id="tn-name" class="input mono" value="${esc(m.nameDraft || '')}" placeholder="例如 ut0（macOS 请留空或填 utun8）"></div>
        <div class="field"><label for="tn-cidr">本机虚拟网卡 IPv4/前缀</label><input id="tn-cidr" class="input mono" value="${esc(m.cidrDraft || '10.254.0.1/24')}" placeholder="10.254.0.1/24"></div>
        <div class="field"><label for="tn-mtu">MTU（576–9000）</label><input id="tn-mtu" class="input mono" type="number" min="576" max="9000" value="${esc(m.mtuDraft || 1500)}"></div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="tun-submit" ${m.busy ? 'disabled' : ''}>创建网卡</button>`;
    } else if (m.type === 'tun_route') {
      const pools = (st.snapshot && st.snapshot.proxy_pools) || [];
      title = '添加 TUN 子网路由 · ' + (m.ifaceName || '');
      body = `<div class="notice">匹配此 CIDR 的 L3 TCP / UDP 流量将经控制端用户态协议栈透明转入所选节点或代理池（安全限制：禁止 /0 全局劫持）。</div>
        <div class="field"><label for="tr-cidr">目标内网 CIDR</label><input id="tr-cidr" class="input mono" value="${esc(m.cidrDraft || '')}" placeholder="例如 10.20.0.0/16 或 172.16.1.0/24"></div>
        <div class="field"><label for="tr-target">转发出口（节点或代理池）</label>
          <select id="tr-target" class="select">
            ${(st.nodes || []).map((n) => `<option value="node:${esc(n.id)}">节点 #${esc(n.numeric_id)} ${esc(n.hostname || n.id)} (${esc(n.ip)})</option>`).join('')}
            ${pools.map((p) => `<option value="pool:${esc(p.id)}">代理池 ${esc(p.name)} (${esc((p.online_members || []).length)}/${esc((p.members || []).length)} 在线)</option>`).join('')}
          </select>
        </div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="tun-route-submit" ${((!(st.nodes || []).length && !pools.length) || m.busy) ? 'disabled' : ''}>添加路由</button>`;
    } else if (m.type === 'cascade') {
      const targetOk = isNodeOnline(m.nodeId);
      const ndLabel = nodeHumanLabel(m.nodeId);
      const shortNd = (st.nodes || []).find((n) => n.id === m.nodeId);
      const shortTag = shortNd ? ('#' + shortNd.numeric_id) : m.nodeId;
      if (m.done) {
        const isPassive = m.mode === 'connect';
        title = (isPassive ? '被动下级接入命令 · ' : '下级节点接入引导 · ') + ndLabel;
        body = `<div class="notice ok">${isPassive
          ? `控制端已配置 ${esc(shortTag)} 主动连向 <code>${esc(m.connectAddr || '')}</code>。请在目标终端按下方启动被动节点。`
          : `${esc(shortTag)} 已开启下级监听 <code>${esc(m.listenAddr || '')}</code>。现在按下方步骤在目标终端启动下级节点即可自动接入拓扑。`}</div>
          ${buildCascadeChildHelper(m, shortTag, isPassive)}`;
        const fleetReq = !!((st.snapshot && st.snapshot.fleet && st.snapshot.fleet.require_cert) && h.hasCap('fleet_admin'));
        const footDonePrimary = !fleetReq || !!(m.childCert && (m.childPasteSh || m.childPastePs));
        foot = `${!m.fromGuide ? `<button class="btn" data-act="cas-back">返回修改监听</button>` : ''}<button class="btn${footDonePrimary ? ' primary' : ''}" data-act="close-modal">完成</button>`;
      } else {
        title = '级联下级节点 · ' + ndLabel;
        const modeHint = m.mode === 'listen'
          ? `内网下级能连到 ${shortTag}：先在 ${shortTag} 开端口，开启后直接生成下级 V3 证书与启动命令。`
          : m.mode === 'connect'
            ? `${shortTag} 能访问目标被动节点：先在目标机启动被动监听，再让 ${shortTag} 主动连过去。`
            : '只能通过 SSH 跳板访问目标机：经 SSH 隧道安全拉入目标被动节点。';
        const submitVerb = m.mode === 'listen'
          ? `在 ${shortTag} 上开启监听`
          : m.mode === 'connect'
            ? `令 ${shortTag} 主动连接`
            : '通过 SSH 级联';
        body = `${!targetOk ? `<div class="notice red">目标节点（<code>${esc(m.nodeId)}</code>）已离线，无法执行级联操作。</div>` : ''}
          <div class="seg" data-seg="cas-mode">
            <button data-act="cas-mode:listen" aria-pressed="${m.mode === 'listen'}">等待下级连入</button>
            <button data-act="cas-mode:connect" aria-pressed="${m.mode === 'connect'}">主动连下级</button>
            <button data-act="cas-mode:sshtunnel" aria-pressed="${m.mode === 'sshtunnel'}">SSH 隧道</button>
          </div>
          <p class="xs">${esc(modeHint)}</p>
          ${m.mode === 'sshtunnel' ? `
            <div class="field"><label for="cas-ssh">SSH 跳板地址</label><input id="cas-ssh" class="input mono" value="${esc(m.sshAddr || '')}" placeholder="10.0.0.2:22"></div>
            <div class="field"><label for="cas-port">目标被动节点端口</label><input id="cas-port" class="input mono" value="${esc(m.sshPort || '')}" placeholder="9999"></div>
            <div class="field"><label for="cas-user">SSH 用户名</label><input id="cas-user" class="input" value="${esc(m.sshUser || '')}"></div>
            <div class="field"><label for="cas-pass">SSH 密码（仅本次使用，绝不入日志）</label><input id="cas-pass" class="input" type="password"></div>
          ` : m.mode === 'listen' ? `
            <div class="field"><label for="cas-addr">监听地址 (ip:port)</label><input id="cas-addr" class="input mono" value="${esc(m.listenAddr || '')}" placeholder="0.0.0.0:9009"></div>
            ${(m.listenMethod || 0) === 0 ? `<label class="row"><input id="cas-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>节点重启回连后自动恢复此监听（多级自愈）</span></label>` : ''}
            <details class="details-box" ${(m.listenMethod || 0) !== 0 ? 'open' : ''}>
              <summary>高级选项：端口复用模式</summary>
              <div class="details-body">
                <div class="field"><label for="cas-method">监听方式</label>
                  <select id="cas-method" class="select">
                    <option value="0" ${(m.listenMethod || 0) === 0 ? 'selected' : ''}>常规监听（独立端口，推荐）</option>
                    <option value="2" ${m.listenMethod === 2 ? 'selected' : ''}>SO_REUSEPORT 端口复用（需节点带 --rehost / --report）</option>
                    <option value="1" ${m.listenMethod === 1 ? 'selected' : ''}>iptables 端口复用（需被动节点带 --report）</option>
                  </select>
                </div>
              </div>
            </details>
          ` : `<div class="field"><label for="cas-addr">被动节点地址 (ip:port)</label><input id="cas-addr" class="input mono" value="${esc(m.connectAddr || '')}" placeholder="10.0.0.9:9009"></div>
            <label class="row"><input id="cas-auto" type="checkbox" ${m.auto !== false ? 'checked' : ''}><span>节点重启回连后自动重连此下级（多级自愈）</span></label>
            <details class="details-box" id="cas-connect-guide" ${m.connectGuideOpen || m.childCert ? 'open' : ''}>
              <summary>目标被动节点还没启动？原地签发 V3 证书与 -l 启动命令</summary>
              <div class="details-body">${buildCascadeChildHelper(m, shortTag, true)}</div>
            </details>`}`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="cas-submit" ${(!targetOk || m.busy) ? 'disabled' : ''}>${esc(submitVerb)}</button>`;
      }
    } else if (m.type === 'revoke') {
      const ndLabel = nodeHumanLabel(m.nodeId);
      title = m.report ? '节点吊销结果报告' : '危险操作：永久吊销节点身份';
      if (!m.report) {
        const pv = m.preview || {};
        const canConfirm = !!(m.acked && m.preview && !m.busy);
        body = `<dl class="kv">
          <dt>目标节点</dt><dd><b>${esc(ndLabel)}</b></dd>
          <dt>节点 UUID</dt><dd class="mono">${esc(m.nodeId)}</dd>
          <dt>公钥指纹</dt><dd class="mono">${esc(pv.pubkey_fingerprint || '未绑定')}</dd>
          <dt>证书序号</dt><dd class="mono">${esc(pv.cert_serial || '无')}</dd>
          <dt>受影响下级</dt><dd>${esc(pv.affected_descendants || 0)} 台（下级身份保留，仅链路断开）</dd>
        </dl>
        <label class="check-confirm"><input id="rev-ack" type="checkbox" ${m.acked ? 'checked' : ''} ${m.busy ? 'disabled' : ''}><span>我确认永久吊销 <b>${esc(ndLabel)}</b> 的证书：将立即断开其连接并拒绝后续重连，此操作不可撤销。</span></label>`;
        foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger${busyCls}" id="rev-confirm-btn" data-act="rev-confirm" ${canConfirm ? '' : 'disabled'}>永久吊销身份</button>`;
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
      const targetOk = isNodeOnline(m.nodeId);
      title = '优雅下线节点 · ' + nodeHumanLabel(m.nodeId);
      body = `${!targetOk ? `<div class="notice red">目标节点已离线，无需再次下线。</div>` : `<div class="notice warn">仅通知目标节点退出进程，不会吊销其证书；后续需要时仍可重新拉起接入。</div>`}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn danger${busyCls}" data-act="shutdown-confirm" ${(!targetOk || m.busy) ? 'disabled' : ''}>确认发送下线指令</button>`;
    } else if (m.type === 'restore_grant') {
      const ttlVal = String(m.ttl !== undefined ? m.ttl : '3600');
      const defUuid = m.uuidDraft !== undefined ? m.uuidDraft : (st.selectedId && st.selectedId !== 'ctrl' ? st.selectedId : '');
      title = '签发节点监听恢复授权';
      body = `<div class="field"><label for="rg-uuid">节点 UUID</label><input id="rg-uuid" class="input mono" value="${esc(defUuid)}"></div>
        <div class="field"><label for="rg-listen">授权恢复监听地址</label><input id="rg-listen" class="input mono" value="${esc(m.listenDraft || '')}" placeholder="0.0.0.0:9001"></div>
        <div class="field"><label for="rg-ttl">授权有效期</label>
          <select id="rg-ttl" class="select">
            <option value="3600" ${ttlVal === '3600' ? 'selected' : ''}>1 小时（推荐）</option>
            <option value="21600" ${ttlVal === '21600' ? 'selected' : ''}>6 小时</option>
            <option value="86400" ${ttlVal === '86400' ? 'selected' : ''}>24 小时</option>
            <option value="604800" ${ttlVal === '604800' ? 'selected' : ''}>7 天</option>
          </select>
        </div>
        ${m.deliveryId ? `<a class="btn primary" data-one-time-dl="1" href="/api/v1/deliveries/${esc(m.deliveryId)}">下载 restore-grant.txt（仅限一次）</a>` : ''}`;
      foot = `<button class="btn" data-act="close-modal">关闭</button><button class="btn primary${busyCls}" data-act="rg-submit" ${busyAttr}>签发授权</button>`;
    } else if (m.type === 'snapshot') {
      const hasConflicts = !!(m.preview && Number(m.preview.binding_conflicts || 0) > 0);
      const previewValid = !!(m.preview && m.previewSeq === (m.snContentSeq || 0) && !m.snReading);
      const canImport = previewValid && !hasConflicts && !m.busy;
      title = '导入冷备快照';
      body = `<div class="notice warn">导入前将先使用本机信任根只读验签，预览差异并与当前内容摘要绑定后再正式合并（单次上限 12 MiB）。</div>
        ${m.snReadError ? `<div class="notice red" role="alert">${esc(m.snReadError)}</div>` : ''}
        ${m.snReading ? `<div class="notice" role="status">正在读取所选快照文件…</div>` : ''}
        <div class="field"><label for="sn-file">方式一：直接选择导出的冷备快照文件（推荐，选完自动验签预览）</label><input id="sn-file" class="input" type="file" accept=".hex,.txt"></div>
        <div class="field"><label for="sn-hex">方式二：或手动粘贴快照十六进制内容</label><textarea id="sn-hex" class="textarea mono">${esc(m.hex || '')}</textarea></div>
        ${previewValid ? `<dl class="kv">
          <dt>修订号变更</dt><dd class="mono">#${esc(m.preview.local_revision)} → #${esc(m.preview.snapshot_revision)}</dd>
          <dt>快照节点 / 新增 / 冲突</dt><dd>${esc(m.preview.snapshot_nodes)} / +${esc(m.preview.new_nodes)} / 冲突 ${esc(m.preview.binding_conflicts)}</dd>
          <dt>吊销记录合并</dt><dd>+${esc(m.preview.added_revocations)} 条</dd>
          <dt>已核验内容摘要</dt><dd class="mono">${esc((m.previewSha256 || '').slice(0, 16))}…</dd>
        </dl>${hasConflicts ? `<div class="notice red">检测到 ${esc(m.preview.binding_conflicts)} 处节点身份绑定冲突，已禁用导入按钮。请先排查冲突节点。</div>` : ''}` : ''}`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn${m.busy ? ' is-busy' : ''}" data-act="sn-preview" ${(m.busy || m.snReading) ? 'disabled' : ''}>1. 验签预览</button>${previewValid ? `<button class="btn primary${m.busy ? ' is-busy' : ''}" data-act="sn-import" ${canImport ? '' : 'disabled'}>2. 确认导入</button>` : ''}`;
    } else if (m.type === 'proxy_account') {
      const genPw = m.genPw !== false;
      const expOpt = m.expOpt || '0';
      title = '新建多租户代理账号';
      body = `<div class="notice">创建的租户账号可用于所有单节点 SOCKS5/HTTP 代理与多节点代理池认证。密码使用 PBKDF2-HMAC-SHA256 哈希保存，永不回显明文。</div>
        <div class="field"><label for="ac-user">用户名（仅限字母、数字与 <code>._-@</code>，1–64 字符）</label><input id="ac-user" class="input mono" value="${esc(m.userDraft || '')}" placeholder="例如：ops-alice"></div>
        <label class="row"><input id="ac-gen" type="checkbox" ${genPw ? 'checked' : ''}><span>自动生成高强度随机密码（仅展示一次）</span></label>
        ${!genPw ? `<div class="field"><label for="ac-pass">自定义密码（6–128 位字符）</label><input id="ac-pass" class="input" type="password" value="${esc(m.passDraft || '')}" placeholder="至少 6 位字符"></div>` : ''}
        <div class="row wrap gap-sm">
          <div class="field flex-1"><label for="ac-exp">账号有效期</label>
            <select id="ac-exp" class="select">
              <option value="0" ${expOpt === '0' ? 'selected' : ''}>永不过期</option>
              <option value="86400" ${expOpt === '86400' ? 'selected' : ''}>24 小时</option>
              <option value="604800" ${expOpt === '604800' ? 'selected' : ''}>7 天</option>
              <option value="2592000" ${expOpt === '2592000' ? 'selected' : ''}>30 天</option>
            </select>
          </div>
          <div class="field flex-1"><label for="ac-conns">最大并发连接</label><input id="ac-conns" class="input mono" type="number" min="1" max="4096" value="${esc(m.maxConns || 64)}"></div>
        </div>
        <div class="row wrap gap-sm">
          <div class="field flex-1"><label for="ac-kbps">带宽上限（KiB/s，0 不限）</label><input id="ac-kbps" class="input mono" type="number" min="0" value="${esc(m.kbpsDraft || 0)}"></div>
          <div class="field flex-1"><label for="ac-quota">总流量配额（MiB，0 不限）</label><input id="ac-quota" class="input mono" type="number" min="0" value="${esc(m.quotaMbDraft || 0)}"></div>
        </div>
        <div class="field"><label for="ac-note">备注（可选）</label><input id="ac-note" class="input" value="${esc(m.noteDraft || '')}" placeholder="例如：华东业务测试团队"></div>
        <details class="details-box" ${(m.nodesDraft || m.cidrsDraft) ? 'open' : ''}>
          <summary>高级选项：限定可访问节点 / 代理池与目标 CIDR</summary>
          <div class="details-body stack">
            <div class="field"><label for="ac-nodes">允许的节点 UUID 或代理池 ID（每行一个，留空表示全部允许）</label><textarea id="ac-nodes" class="textarea mono" placeholder="留空允许所有节点与代理池">${esc(m.nodesDraft || '')}</textarea></div>
            <div class="field"><label for="ac-cidrs">允许访问的目标网段 CIDR（每行一个，留空不限）</label><textarea id="ac-cidrs" class="textarea mono" placeholder="10.0.0.0/8&#10;172.16.0.0/12">${esc(m.cidrsDraft || '')}</textarea></div>
          </div>
        </details>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="acct-submit" ${busyAttr}>创建租户账号</button>`;
    } else if (m.type === 'webhook') {
      const ch = m.channel || 'feishu';
      const evSet = new Set(m.events || ['node_offline', 'security_alert', 'pool_failover', 'quota_exceeded', 'ha_alert']);
      const evOpts = [
        ['node_offline', '节点离线'],
        ['node_reonline', '节点重连'],
        ['security_alert', '安全策略拦截'],
        ['pool_failover', '代理池故障切换'],
        ['quota_exceeded', '租户配额耗尽'],
        ['ha_alert', 'HA 主备告警']
      ];
      title = '添加多通道告警 Webhook';
      body = `<div class="notice">仅允许公网 <code>https://</code> 目标，自动拦截回环、私网与云元数据地址，且直连校验后 IP 防止 DNS 重绑定。</div>
        <div class="row wrap gap-sm">
          <div class="field flex-1"><label for="wh-name">名称</label><input id="wh-name" class="input" value="${esc(m.nameDraft || '')}" placeholder="例如：运维告警群"></div>
          <div class="field flex-1"><label for="wh-chan">通道类型</label>
            <select id="wh-chan" class="select">
              <option value="feishu" ${ch === 'feishu' ? 'selected' : ''}>飞书机器人 (Feishu)</option>
              <option value="dingtalk" ${ch === 'dingtalk' ? 'selected' : ''}>钉钉机器人 (DingTalk)</option>
              <option value="telegram" ${ch === 'telegram' ? 'selected' : ''}>Telegram Bot</option>
              <option value="slack" ${ch === 'slack' ? 'selected' : ''}>Slack Incoming Webhook</option>
              <option value="generic" ${ch === 'generic' ? 'selected' : ''}>通用 JSON Webhook</option>
            </select>
          </div>
        </div>
        <div class="field"><label for="wh-url">Webhook HTTPS 地址</label><input id="wh-url" class="input mono" value="${esc(m.urlDraft || '')}" placeholder="${ch === 'telegram' ? 'https://api.telegram.org/bot<TOKEN>/sendMessage' : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'}"></div>
        ${ch === 'telegram' ? `<div class="field"><label for="wh-chatid">Telegram Chat ID</label><input id="wh-chatid" class="input mono" value="${esc(m.chatIdDraft || '')}" placeholder="-1001234567890"></div>` : `<div class="field"><label for="wh-secret">签名密钥（可选，加密保存，用于 HMAC 验签）</label><input id="wh-secret" class="input" type="password" value="${esc(m.secretDraft || '')}" placeholder="留空表示不启用签名校验"></div>`}
        <div class="field">
          <label>订阅告警事件</label>
          <div class="wh-ev-grid">
            ${evOpts.map(([id, lbl]) => `<label class="row"><input type="checkbox" class="wh-ev-cb" value="${id}" ${evSet.has(id) ? 'checked' : ''}><span>${lbl}</span></label>`).join('')}
          </div>
        </div>
        <div class="field"><label for="wh-cd">同类事件防抖冷却（秒，0–3600）</label><input id="wh-cd" class="input mono" type="number" min="0" max="3600" value="${esc(m.cooldown ?? 30)}"></div>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="wh-submit" ${busyAttr}>保存通道</button>`;
    } else if (m.type === 'op_create') {
      const roleVal = m.roleDraft || 'operator';
      title = '添加操作员账号';
      body = `<div class="notice">新令牌由加密随机数生成，服务端仅以 SHA-256 哈希原子落盘至 <code>operators.toml</code> (0600)，明文仅在创建成功时展示一次。</div>
        <div class="field"><label for="op-name">账号名称（仅限字母、数字与 <code>._-</code>，1–64 字符）</label><input id="op-name" class="input mono" value="${esc(m.nameDraft || '')}" placeholder="例如：ops-bob"></div>
        <div class="field"><label for="op-role">角色权限</label>
          <select id="op-role" class="select">
            <option value="viewer" ${roleVal === 'viewer' ? 'selected' : ''}>只读 (viewer) — 查看拓扑与基本状态</option>
            <option value="operator" ${roleVal === 'operator' ? 'selected' : ''}>操作员 (operator) — 管理隧道、映射、级联与文件传输</option>
            <option value="admin" ${roleVal === 'admin' ? 'selected' : ''}>管理员 (admin) — 全部权限（含证书、吊销、终端与账号管理）</option>
          </select>
        </div>
        <label class="row"><input id="op-with-ak" type="checkbox" ${m.withApiKey ? 'checked' : ''}><span>同时签发隔离的代理敲门 API Key（用于 OpenResty / curl 加白）</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="op-create-submit" ${busyAttr}>创建并生成令牌</button>`;
    } else if (m.type === 'op_rotate') {
      title = '轮换访问令牌 · ' + m.targetName;
      body = `${m.isCurrent
        ? `<div class="notice warn">注意：轮换当前账号的「控制台登录令牌」将立即结束本次会话。请务必在下一个窗口复制保存新令牌后再关闭。</div>`
        : `<div class="notice">轮换登录令牌会立即吊销 <b>${esc(m.targetName)}</b> 的所有已登录控制台会话；仅轮换代理敲门 API Key 不会打断其控制台会话。</div>`}
        <label class="row"><input id="op-rot-tok" type="checkbox" ${m.rotTok !== false ? 'checked' : ''}><span>轮换控制台登录令牌（生成新的 256-bit 高强度令牌）</span></label>
        <label class="row"><input id="op-rot-ak" type="checkbox" ${m.rotAk ? 'checked' : ''}><span>${m.hasApiKey ? '轮换代理敲门 API Key' : '新增代理敲门 API Key'}（与登录令牌严格隔离）</span></label>`;
      foot = `<button class="btn" data-act="close-modal">取消</button><button class="btn primary${busyCls}" data-act="op-rotate-submit" ${busyAttr}>确认轮换</button>`;
    } else if (m.type === 'info') {
      title = m.title;
      body = `<div class="notice">${esc(m.text)}</div>
        ${m.secretBlock ? `<div class="notice warn">一次性认证凭据（关闭窗口后不再显示明文）：</div><div class="code-wrap"><div class="pre">${esc(m.secretBlock)}</div><button class="copy-btn" data-copy="${esc(m.secretBlock)}">复制凭据</button></div>` : ''}
        ${m.code ? `<div class="code-wrap"><div class="pre">${esc(m.code)}</div><button class="copy-btn" data-copy="${esc(m.code)}">复制命令</button></div>` : ''}`;
      foot = `<button class="btn primary" data-act="close-modal">${m.onCloseRedirect ? '我已保存，重新登录' : '知道了'}</button>`;
    }

    return { title, body, foot };
  }

  function getFocusableIn(container) {
    if (!container) return [];
    return [...container.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], summary, [tabindex]:not([tabindex="-1"])')]
      .filter((el) => {
        if (el.closest('[inert]') || el.hasAttribute('hidden') || el.classList.contains('is-hidden')) return false;
        const det = el.closest('details:not([open])');
        if (det && !el.closest('summary')) return false;
        return true;
      });
  }

  function focusDialogDefault(container, preferSel) {
    if (!container) return;
    if (preferSel) {
      const pref = container.querySelector(preferSel);
      if (pref && !pref.disabled && !pref.closest('[inert]')) {
        try { pref.focus(); } catch (_) {}
        return;
      }
    }
    const items = getFocusableIn(container);
    const preferred = items.find((el) => /^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)) || items[0];
    if (preferred) {
      try { preferred.focus(); } catch (_) {}
    }
  }

  function captureFocusRef() {
    const ae = document.activeElement;
    if (!ae || ae === document.body) return null;
    return {
      el: ae,
      act: ae.dataset && ae.dataset.act ? ae.dataset.act : '',
      id: ae.id || ''
    };
  }

  function restoreFocusFrom(ref) {
    if (st.modal || st.terminal) return;
    const ae = document.activeElement;
    if (ae && ae !== document.body && !ae.closest('#ut-modal-layer') && !ae.closest('#ut-term-layer')) {
      return; // User already moved focus elsewhere — never steal it (#09)!
    }
    if (ref && ref.el && ref.el.isConnected && !ref.el.disabled && !ref.el.closest('[inert]')) {
      try { ref.el.focus(); return; } catch (_) {}
    }
    if (ref && ref.id) {
      const byId = document.getElementById(ref.id);
      if (byId && !byId.disabled) { try { byId.focus(); return; } catch (_) {} }
    }
    if (ref && ref.act) {
      const byAct = document.querySelector('[data-act="' + CSS.escape(ref.act) + '"]');
      if (byAct && !byAct.disabled) { try { byAct.focus(); return; } catch (_) {} }
    }
    const activeTabBtn = $('#ut-nav button[aria-current="page"]');
    if (activeTabBtn) { try { activeTabBtn.focus(); } catch (_) {} }
  }

  function renderModalLayer(opts = {}) {
    ensureShell();
    const layer = $('#ut-modal-layer');
    if (!layer) return;
    if (!st.modal) {
      syncOverlayInert();
      if (!layer.querySelector('.backdrop.is-closing')) layer.innerHTML = '';
      return;
    }
    let parts;
    try {
      parts = buildModalParts();
    } catch (err) {
      st.modal = null;
      syncOverlayInert();
      throw err;
    }
    if (!parts) {
      st.modal = null;
      syncOverlayInert();
      return;
    }
    syncOverlayInert();
    const gen = ++modalCloseGen;

    const existingBd = layer.querySelector('.backdrop');
    const existingModal = existingBd && existingBd.querySelector('.modal');
    if (existingBd && existingModal && existingBd.classList.contains('is-open')) {
      existingBd.classList.remove('is-closing');
      existingBd.removeAttribute('inert');
      existingModal.setAttribute('aria-label', parts.title);
      const h2 = existingModal.querySelector('.modal-head h2');
      const bodyEl = existingModal.querySelector('.modal-body');
      const footEl = existingModal.querySelector('.modal-foot');
      if (h2) h2.textContent = parts.title;
      if (bodyEl) {
        bodyEl.innerHTML = parts.body;
        if (opts.animateBody) {
          animRun(bodyEl, [
            { opacity: 0.4, transform: 'translateY(4px)' },
            { opacity: 1, transform: 'translateY(0)' }
          ], MOTION.tMicro, MOTION.out);
        }
      }
      if (footEl) footEl.innerHTML = parts.foot;
      requestAnimationFrame(() => {
        if (gen !== modalCloseGen || !st.modal) return;
        syncSegThumbs(existingModal, opts.segKey || null);
        if (opts.focusSel) {
          focusDialogDefault(existingModal, opts.focusSel);
        } else if (!existingModal.contains(document.activeElement)) {
          // #09: Replacing modal body/footer dropped focus to body — pull focus safely inside dialog!
          focusDialogDefault(existingModal, '[data-act="close-modal"]');
        }
      });
      return;
    }

    layer.innerHTML = `<div class="backdrop" data-act="backdrop"><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(parts.title)}">
      <div class="modal-head"><h2>${esc(parts.title)}</h2><button class="btn ghost sm" data-act="close-modal">关闭</button></div>
      <div class="modal-body">${parts.body}</div>
      <div class="modal-foot">${parts.foot}</div>
    </div></div>`;
    const bd = layer.querySelector('.backdrop');
    const modalEl = layer.querySelector('.modal');
    // Double-rAF entrance (#17) guarantees initial opacity:0 frame paints before transitioning to .is-open.
    requestAnimationFrame(() => {
      if (gen !== modalCloseGen || !st.modal) return;
      syncSegThumbs(modalEl, null);
      requestAnimationFrame(() => {
        if (gen !== modalCloseGen || !st.modal) return;
        if (bd) bd.classList.add('is-open');
        focusDialogDefault(modalEl, opts.focusSel || null);
      });
    });
  }

  function openModal(modalObj, triggerRef) {
    if (st.terminal) return; // #09: Enforce single active overlay — never stack under active terminal.
    if (!st.modal) lastFocusRef = triggerRef || captureFocusRef();
    modalReqSeq += 1;
    modalCloseGen += 1;
    const wasOpen = !!st.modal;
    st.modal = Object.assign({ busy: false }, modalObj);
    renderModalLayer({ animateBody: wasOpen });
  }

  // #06: Synchronize modal footer busy/disabled state while preserving keyboard focus inside dialog!
  function syncModalBusyUI(mRef) {
    if (st.modal !== mRef) return;
    const modalEl = $('#ut-modal-layer .modal');
    const footEl = modalEl && modalEl.querySelector('.modal-foot');
    const parts = buildModalParts();
    if (footEl && parts) {
      const ae = document.activeElement;
      const hadFootFocus = !!(ae && footEl.contains(ae));
      const activeAct = (hadFootFocus && ae.dataset && ae.dataset.act) || '';
      footEl.innerHTML = parts.foot;
      $$('.is-busy', footEl).forEach((b) => b.setAttribute('aria-busy', 'true'));
      if (hadFootFocus) {
        const sameBtn = activeAct && footEl.querySelector('[data-act="' + CSS.escape(activeAct) + '"]');
        if (sameBtn && !sameBtn.disabled) {
          try { sameBtn.focus(); } catch (_) {}
        } else if (modalEl) {
          focusDialogDefault(modalEl, '[data-act="close-modal"]');
        }
      } else if (modalEl && !modalEl.contains(document.activeElement)) {
        // Browser blurred a newly-disabled submit button to document.body — pull focus safely back inside dialog!
        focusDialogDefault(modalEl, '.modal-foot .btn.primary:not([disabled]), [data-act="close-modal"]');
      }
    }
    if (mRef.type === 'revoke') {
      const ackEl = $('#rev-ack');
      if (ackEl) ackEl.disabled = !!mRef.busy;
    }
  }

  function closeModal() {
    if (!st.modal) return;
    const redirectUrl = st.modal.onCloseRedirect || '';
    modalReqSeq += 1;
    const gen = ++modalCloseGen;
    st.modal = null;
    syncOverlayInert();
    if (redirectUrl) {
      suppressAuthRedirect = false;
      window.location.href = redirectUrl;
      return;
    }
    const layer = $('#ut-modal-layer');
    const bd = layer && layer.querySelector('.backdrop');
    const focusRef = lastFocusRef;
    lastFocusRef = null;

    const finish = () => {
      if (gen !== modalCloseGen) return;
      if (layer) layer.innerHTML = '';
      flushPendingRender();
      restoreFocusFrom(focusRef);
    };

    const closeDur = MOTION.dur(MOTION.tMicro);
    if (!bd || closeDur === 0) {
      finish();
      return;
    }
    bd.setAttribute('inert', '');
    bd.classList.remove('is-open');
    bd.classList.add('is-closing');
    setTimeout(finish, closeDur);
  }

  function sendRawTermBytes(data) {
    if (!data || !termWs || termWs.readyState !== 1 || !st.terminal || !st.terminal.connected) return;
    termWs.send(JSON.stringify({ type: 'input', data }));
  }

  function sendTermResizeNow() {
    const out = $('#term-out');
    if (!out || !st.terminal || !termWs || termWs.readyState !== 1) return;
    const rect = out.getBoundingClientRect();
    if (rect.width < 60 || rect.height < 60) return;
    const cols = Math.max(40, Math.min(240, Math.floor((rect.width - 34) / 7.5)));
    const rows = Math.max(10, Math.min(80, Math.floor((rect.height - 28) / 20)));
    if (cols === st.terminal.cols && rows === st.terminal.rows) return;
    st.terminal.cols = cols;
    st.terminal.rows = rows;
    const lbl = $('#term-size-lbl');
    if (lbl) lbl.textContent = cols + '×' + rows;
    try { termWs.send(JSON.stringify({ type: 'resize', cols, rows })); } catch (_) {}
  }

  function scheduleTermResize() {
    clearTimeout(termResizeTimer);
    termResizeTimer = setTimeout(sendTermResizeNow, 120);
  }

  function bindTermInput() {
    const out = $('#term-out');
    if (out && out.dataset.bound !== '1') {
      out.dataset.bound = '1';
      out.addEventListener('keydown', (e) => {
        if (!st.terminal || !st.terminal.connected || st.terminal.rawMode === false) return;
        if (e.isComposing || e.keyCode === 229) return;
        if (e.metaKey) return;
        if (e.ctrlKey && !e.altKey) {
          const k = e.key.toLowerCase();
          if (k === 'v') return;
          if (k === 'c' && window.getSelection && String(window.getSelection()).length > 0) return;
          if (k.length === 1 && k >= 'a' && k <= 'z') {
            e.preventDefault();
            e.stopPropagation();
            sendRawTermBytes(String.fromCharCode(k.charCodeAt(0) - 96));
            return;
          }
        }
        const keyMap = {
          Enter: '\r',
          Backspace: '\x7f',
          Tab: '\t',
          Escape: '\x1b',
          ArrowUp: '\x1b[A',
          ArrowDown: '\x1b[B',
          ArrowRight: '\x1b[C',
          ArrowLeft: '\x1b[D',
          Home: '\x1b[H',
          End: '\x1b[F',
          Delete: '\x1b[3~',
          PageUp: '\x1b[5~',
          PageDown: '\x1b[6~'
        };
        if (keyMap[e.key]) {
          e.preventDefault();
          e.stopPropagation();
          sendRawTermBytes(keyMap[e.key]);
          return;
        }
        if (e.key.length === 1 && !e.ctrlKey && !e.altKey) {
          e.preventDefault();
          e.stopPropagation();
          sendRawTermBytes(e.key);
        }
      });
      out.addEventListener('paste', (e) => {
        if (!st.terminal || !st.terminal.connected || st.terminal.rawMode === false) return;
        const txt = e.clipboardData && e.clipboardData.getData('text');
        if (txt) {
          e.preventDefault();
          sendRawTermBytes(txt.replace(/\r?\n/g, '\r'));
        }
      });
      if (typeof ResizeObserver !== 'undefined') {
        if (termResizeObs) termResizeObs.disconnect();
        termResizeObs = new ResizeObserver(scheduleTermResize);
        termResizeObs.observe(out);
      }
    }
    const termIn = $('#term-in');
    if (!termIn || termIn.dataset.bound === '1') return;
    termIn.dataset.bound = '1';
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

  function flushTermOutput() {
    termOutRaf = 0;
    const out = $('#term-out');
    if (!out || !st.terminal) return;
    const nearBottom = (out.scrollHeight - out.scrollTop - out.clientHeight) <= 36;
    out.innerHTML = renderAnsi(st.terminal.output);
    if (nearBottom) out.scrollTop = out.scrollHeight;
  }

  function renderTermLayer(animateBody) {
    ensureShell();
    syncOverlayInert();
    const layer = $('#ut-term-layer');
    if (!layer) return;
    if (!st.terminal) {
      if (!layer.querySelector('.backdrop.is-closing')) layer.innerHTML = '';
      return;
    }
    const gen = ++termCloseGen;
    const html = window.UTViews.terminal(st, h);
    const existingBd = layer.querySelector('.backdrop');
    if (existingBd && existingBd.classList.contains('is-open')) {
      existingBd.classList.remove('is-closing');
      existingBd.removeAttribute('inert');
      const tmp = document.createElement('div');
      tmp.innerHTML = html;
      const nextModal = tmp.querySelector('.modal');
      const curModal = existingBd.querySelector('.modal');
      if (curModal && nextModal) {
        curModal.innerHTML = nextModal.innerHTML;
        const bodyEl = curModal.querySelector('.modal-body');
        if (animateBody && bodyEl) {
          animRun(bodyEl, [
            { opacity: 0.45, transform: 'translateY(4px)' },
            { opacity: 1, transform: 'translateY(0)' }
          ], MOTION.tMicro, MOTION.out);
        }
        const out = $('#term-out');
        if (out) out.scrollTop = out.scrollHeight;
        bindTermInput();
        focusDialogDefault(curModal, st.terminal.awaitingSsh ? '#ssh-addr' : (st.terminal.connected ? (st.terminal.rawMode !== false ? '#term-out' : '#term-in') : '[data-act="term:close"]'));
        if (st.terminal.connected) scheduleTermResize();
        return;
      }
    }

    layer.innerHTML = html;
    const bd = layer.querySelector('.backdrop');
    const modalEl = layer.querySelector('.modal');
    requestAnimationFrame(() => {
      if (gen !== termCloseGen || !st.terminal) return;
      requestAnimationFrame(() => {
        if (gen !== termCloseGen || !st.terminal) return;
        if (bd) bd.classList.add('is-open');
        const out = $('#term-out');
        if (out) out.scrollTop = out.scrollHeight;
        bindTermInput();
        focusDialogDefault(modalEl, st.terminal.awaitingSsh ? '#ssh-addr' : (st.terminal.connected ? (st.terminal.rawMode !== false ? '#term-out' : '#term-in') : '[data-act="term:close"]'));
        if (st.terminal.connected) scheduleTermResize();
      });
    });
  }

  function ancestorEdgeSet(selectedId) {
    const set = new Set();
    if (!selectedId) return set;
    const byId = Object.fromEntries((st.nodes || []).map((n) => [n.id, n]));
    if (selectedId === 'ctrl') {
      (st.nodes || []).forEach((n) => {
        if (!n.parent_id || n.parent_id === 'ctrl') set.add('ctrl->' + n.id);
      });
      return set;
    }
    let cur = byId[selectedId];
    const seen = new Set();
    while (cur && !seen.has(cur.id)) {
      seen.add(cur.id);
      const pid = cur.parent_id || 'ctrl';
      set.add(pid + '->' + cur.id);
      if (pid === 'ctrl') break;
      cur = byId[pid];
    }
    return set;
  }

  function syncWireHot() {
    const svg = $('#ut-wires');
    if (!svg) return;
    const hotEdges = ancestorEdgeSet(st.selectedId);
    let anyHot = false;
    $$('.wire', svg).forEach((p) => {
      const isHot = hotEdges.has(p.dataset.edge || '');
      p.classList.toggle('hot', isHot);
      if (isHot) anyHot = true;
    });
    svg.classList.toggle('has-hot', anyHot);
  }

  // Reuses existing SVG <path> elements when topology edges are unchanged (#18).
  function drawWires() {
    const board = $('#ut-board');
    const svg = $('#ut-wires');
    if (!board || !svg) return;
    const bRect = board.getBoundingClientRect();
    if (bRect.width <= 0 || bRect.height <= 0) return;
    const rects = {};
    $$('.node-card', board).forEach((el) => { rects[el.dataset.node] = el.getBoundingClientRect(); });
    const hotEdges = ancestorEdgeSet(st.selectedId);
    const edges = [];
    let anyHot = false;
    $$('.node-card[data-parent]', board).forEach((el) => {
      const id = el.dataset.node;
      const pid = el.dataset.parent;
      if (!rects[id] || !rects[pid]) return;
      const p = rects[pid], c = rects[id];
      const x1 = p.right - bRect.left, y1 = (p.top + p.bottom) / 2 - bRect.top;
      const x2 = c.left - bRect.left, y2 = (c.top + c.bottom) / 2 - bRect.top;
      const xm = (x1 + x2) / 2;
      const edgeKey = pid + '->' + id;
      const hot = hotEdges.has(edgeKey);
      if (hot) anyHot = true;
      edges.push({
        key: edgeKey,
        hot,
        d: `M${x1.toFixed(1)} ${y1.toFixed(1)} C${xm.toFixed(1)} ${y1.toFixed(1)}, ${xm.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`
      });
    });
    svg.classList.toggle('has-hot', anyHot);
    const existing = $$('.wire', svg);
    const canReuse = existing.length === edges.length && edges.every((e, i) => existing[i].dataset.edge === e.key);
    if (canReuse) {
      for (let i = 0; i < edges.length; i++) {
        existing[i].setAttribute('d', edges[i].d);
        existing[i].classList.toggle('hot', edges[i].hot);
      }
    } else {
      svg.innerHTML = edges.map((e) => `<path class="wire${e.hot ? ' hot' : ''}" data-edge="${esc(e.key)}" d="${e.d}"/>`).join('');
    }
  }

  function scheduleWires() {
    if (wiresRaf) return;
    wiresRaf = requestAnimationFrame(() => {
      wiresRaf = 0;
      drawWires();
    });
  }

  function observeBoard() {
    if (boardResizeObs) {
      boardResizeObs.disconnect();
      boardResizeObs = null;
    }
    const board = $('#ut-board');
    if (board && window.ResizeObserver) {
      boardResizeObs = new ResizeObserver(() => scheduleWires());
      boardResizeObs.observe(board);
    }
  }

  function bindMemoInput() {
    const memoIn = $('#memo-input');
    if (!memoIn || memoIn.dataset.bound === '1') return;
    memoIn.dataset.bound = '1';
    let composing = false;
    if (!st.memoConflict) {
      memoIn.focus();
      memoIn.setSelectionRange(memoIn.value.length, memoIn.value.length);
    }
    memoIn.addEventListener('compositionstart', () => { composing = true; });
    memoIn.addEventListener('compositionend', () => { composing = false; });
    memoIn.addEventListener('input', (e) => { st.memoDraft = e.target.value; memoDraftVer += 1; });
    memoIn.addEventListener('keydown', (e) => {
      if (e.isComposing || e.keyCode === 229 || composing) return;
      if (e.key === 'Enter') {
        e.preventDefault();
        if (st.memoConflict) {
          toast('请先核对上方他人修改内容，确认无误后点击「覆盖保存」');
          return;
        }
        const saveBtn = $('[data-act="memo:save"]');
        if (saveBtn) withBusy(saveBtn, () => saveMemo(false));
        else saveMemo(false);
      } else if (e.key === 'Escape') {
        memoEditSeq += 1;
        st.editingMemo = false;
        st.memoConflict = null;
        renderDrawerOnly(false);
        flushPendingRender();
      }
    });
  }

  function renderDrawerOnly(animate) {
    const slot = $('#ut-drawer-slot');
    if (!slot) return;
    if (!st.drawerOpen) {
      slot.innerHTML = '';
      return;
    }
    slot.innerHTML = window.UTViews.topologyDrawer(st, h);
    if (animate) {
      const aside = slot.firstElementChild;
      animRun(aside, [
        { opacity: 0.45, transform: 'translateY(4px)' },
        { opacity: 1, transform: 'translateY(0)' }
      ], MOTION.tMicro, MOTION.out);
    }
    bindMemoInput();
  }

  function toggleDrawerInPlace(open) {
    if (!open && st.editingMemo) {
      toast('请先保存或取消当前备注编辑');
      shakeEl($('#memo-input'));
      return;
    }
    const split = $('#ut-topo-split');
    const slot = $('#ut-drawer-slot');
    if (!split || !slot) {
      st.drawerOpen = open;
      renderMain({});
      return;
    }
    const gen = ++drawerAnimGen;
    st.drawerOpen = open;
    const openBtn = $('#ut-drawer-open-btn');
    if (openBtn) openBtn.classList.toggle('is-hidden', open);
    const stacked = window.innerWidth <= 1100;

    if (open) {
      split.classList.remove('no-drawer');
      slot.innerHTML = window.UTViews.topologyDrawer(st, h);
      const aside = slot.firstElementChild;
      animRun(aside, stacked
        ? [{ opacity: 0, transform: 'translateY(6px)' }, { opacity: 1, transform: 'translateY(0)' }]
        : [{ opacity: 0, transform: 'translateX(12px)' }, { opacity: 1, transform: 'translateX(0)' }],
        MOTION.tUi, MOTION.out);
      bindMemoInput();
      scheduleWires();
      return;
    }

    const aside = slot.firstElementChild;
    const dur = MOTION.dur(MOTION.tMicro);
    if (!aside || dur === 0) {
      slot.innerHTML = '';
      split.classList.add('no-drawer');
      scheduleWires();
      return;
    }
    aside.setAttribute('inert', '');
    const finishClose = () => {
      if (gen !== drawerAnimGen || st.drawerOpen) return;
      slot.innerHTML = '';
      split.classList.add('no-drawer');
      scheduleWires();
    };
    const a = animRun(aside, stacked
      ? [{ opacity: 1, transform: 'translateY(0)' }, { opacity: 0, transform: 'translateY(6px)' }]
      : [{ opacity: 1, transform: 'translateX(0)' }, { opacity: 0, transform: 'translateX(10px)' }],
      dur, MOTION.exit);
    if (a) {
      a.addEventListener('finish', finishClose, { once: true });
      a.addEventListener('cancel', finishClose, { once: true });
    } else {
      setTimeout(finishClose, dur);
    }
  }

  function selectNodeInPlace(nodeId) {
    if (st.editingMemo && st.selectedId !== nodeId) {
      toast('请先保存或取消当前备注编辑');
      shakeEl($('#memo-input'));
      return;
    }
    if (st.selectedId === nodeId && st.drawerOpen) return;
    const prevId = st.selectedId;
    st.selectedId = nodeId;
    const body = $('#ut-topo-body');
    if (body) {
      if (prevId) {
        const prevBtn = body.querySelector('[data-act="select:' + CSS.escape(prevId) + '"]');
        if (prevBtn) prevBtn.setAttribute('aria-pressed', 'false');
      }
      const nextBtn = body.querySelector('[data-act="select:' + CSS.escape(nodeId) + '"]');
      if (nextBtn) nextBtn.setAttribute('aria-pressed', 'true');
    }
    syncWireHot();
    if (!st.drawerOpen) {
      toggleDrawerInPlace(true);
    } else {
      renderDrawerOnly(true);
    }
    // #14: On stacked narrow/mobile layout, scroll drawer into view gently so details aren't off-screen.
    if (window.innerWidth <= 1100) {
      const slot = $('#ut-drawer-slot');
      if (slot && slot.scrollIntoView) {
        slot.scrollIntoView({ behavior: MOTION.reduced() ? 'auto' : 'smooth', block: 'nearest' });
      }
    }
    if (st.pendingRender && !isUserInteracting()) {
      queueMicrotask(() => flushPendingRender());
    }
  }

  function renderTopoBodyOnly(animate) {
    const body = $('#ut-topo-body');
    if (!body) return;
    lastRenderedSearch = st.search;
    body.innerHTML = window.UTViews.topologyBody(st, h);
    if (animate) {
      animRun(body, [
        { opacity: 0.45, transform: 'translateY(4px)' },
        { opacity: 1, transform: 'translateY(0)' }
      ], MOTION.tMicro, MOTION.out);
    }
    observeBoard();
    scheduleWires();
  }

  function renderFileQueueOnly() {
    const q = $('#ut-file-queue');
    if (!q || !window.UTViews.fileQueue) return;
    q.innerHTML = window.UTViews.fileQueue(st, h);
    syncProgressBars();
  }

  // Refresh #ft-node options & offline banner in place without touching selected #ft-file or path inputs!
  function syncFileTargetSelectInPlace() {
    const sel = $('#ft-node');
    if (!sel) return;
    const nodes = st.nodes || [];
    const targetOnline = isNodeOnline(st.fileTargetNode);
    const placeholder = !targetOnline
      ? `<option value="" selected disabled>目标节点（${esc(st.fileTargetNode || '—')}）已离线，${nodes.length ? '请重新选择…' : '暂无在线节点'}</option>`
      : '';
    sel.innerHTML = placeholder + nodes.map((n) =>
      `<option value="${esc(n.id)}" ${n.id === st.fileTargetNode ? 'selected' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</option>`
    ).join('');
    const warnBox = $('#ft-target-warn');
    if (warnBox) {
      warnBox.classList.toggle('is-hidden', targetOnline);
      if (!targetOnline) {
        warnBox.innerHTML = `原目标节点（<code>${esc(st.fileTargetNode || '—')}</code>）已离线，为防误传已禁用提交；${nodes.length ? '请先重新选择在线节点。' : '当前暂无在线节点。'}`;
      }
    }
    const upBtn = $('[data-act="do-upload"]');
    const dlBtn = $('[data-act="do-download"]');
    if (upBtn) {
      upBtn.disabled = !targetOnline || !!st.fileUploadBusy;
      upBtn.classList.toggle('is-busy', !!st.fileUploadBusy);
    }
    if (dlBtn) {
      dlBtn.disabled = !targetOnline || !!st.fileDownloadBusy;
      dlBtn.classList.toggle('is-busy', !!st.fileDownloadBusy);
    }
  }

  // Idempotent splitter drag release (#08): safe across main rebuild, blur, narrow resize, pointercancel.
  function cancelSplitterDrag(persist = true) {
    if (!isDraggingSplitter) return;
    isDraggingSplitter = false;
    const pid = activeDragPointerId;
    activeDragPointerId = null;
    if (dragRaf) { cancelAnimationFrame(dragRaf); dragRaf = 0; }
    if (dragCleanupFallback) { dragCleanupFallback(); dragCleanupFallback = null; }
    document.body.classList.remove('is-resizing');
    const sp = $('#ut-splitter');
    if (sp) {
      sp.classList.remove('dragging');
      if (pid !== null) {
        try { sp.releasePointerCapture(pid); } catch (_) {}
      }
    }
    if (persist) applyDrawerWidth(dragLatestW, true);
    scheduleWires();
    flushPendingRender();
  }

  function bindSplitter() {
    const sp = $('#ut-splitter');
    const split = $('#ut-topo-split');
    if (!sp || !split || sp.dataset.bound === '1') return;
    sp.dataset.bound = '1';
    const initRaw = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--drawer-w'));
    if (Number.isFinite(initRaw)) {
      const r = Math.round(initRaw);
      sp.setAttribute('aria-valuenow', String(r));
      sp.setAttribute('aria-valuetext', r + ' 像素');
    }

    let startX = 0;
    let startW = DEFAULT_DRAWER_W;

    const currentW = () => {
      const slot = $('#ut-drawer-slot');
      if (slot && slot.offsetWidth >= 280) return slot.offsetWidth;
      const raw = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--drawer-w'));
      return Number.isFinite(raw) ? raw : DEFAULT_DRAWER_W;
    };

    sp.addEventListener('pointerdown', (e) => {
      if (isDraggingSplitter) return;
      if (e.button !== 0 && e.pointerType === 'mouse') return;
      if (window.innerWidth <= 1100 || !st.drawerOpen) return;
      e.preventDefault();
      isDraggingSplitter = true;
      activeDragPointerId = e.pointerId;
      startX = e.clientX;
      startW = currentW();
      dragLatestW = startW;
      const splitW = split.getBoundingClientRect().width;
      dragMaxW = Math.max(320, Math.min(540, splitW - 360));
      sp.classList.add('dragging');
      document.body.classList.add('is-resizing');
      try {
        sp.setPointerCapture(e.pointerId);
      } catch (_) {
        const onWinUp = (we) => { if (we.pointerId === activeDragPointerId) cancelSplitterDrag(true); };
        window.addEventListener('pointerup', onWinUp);
        window.addEventListener('pointercancel', onWinUp);
        dragCleanupFallback = () => {
          window.removeEventListener('pointerup', onWinUp);
          window.removeEventListener('pointercancel', onWinUp);
        };
      }
    });

    sp.addEventListener('pointermove', (e) => {
      if (!isDraggingSplitter || e.pointerId !== activeDragPointerId) return;
      dragLatestW = Math.max(300, Math.min(dragMaxW, startW + (startX - e.clientX)));
      if (!dragRaf) {
        dragRaf = requestAnimationFrame(() => {
          dragRaf = 0;
          applyDrawerWidth(dragLatestW, false);
          scheduleWires();
        });
      }
    });

    sp.addEventListener('pointerup', (e) => {
      if (e.pointerId === activeDragPointerId) cancelSplitterDrag(true);
    });
    sp.addEventListener('pointercancel', (e) => {
      if (e.pointerId === activeDragPointerId) cancelSplitterDrag(true);
    });
    sp.addEventListener('lostpointercapture', (e) => {
      if (e.pointerId === activeDragPointerId && $('#ut-splitter') === sp) cancelSplitterDrag(true);
    });

    sp.addEventListener('dblclick', () => {
      applyDrawerWidth(DEFAULT_DRAWER_W, true);
      scheduleWires();
      toast('详情面板宽度已复位');
    });

    sp.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); applyDrawerWidth(currentW() + 24, true); scheduleWires(); }
      else if (e.key === 'ArrowRight') { e.preventDefault(); applyDrawerWidth(currentW() - 24, true); scheduleWires(); }
      else if (e.key === 'Home') { e.preventDefault(); applyDrawerWidth(DEFAULT_DRAWER_W, true); scheduleWires(); }
    });
  }

  function syncProgressBars() {
    const liveIds = new Set((st.jobs || []).map((j) => String(j.id)));
    for (const k of Object.keys(prevJobPct)) {
      if (!liveIds.has(k)) delete prevJobPct[k];
    }
    $$('[data-job-prog]').forEach((bar) => {
      const id = bar.dataset.jobProg || '';
      const pct = Math.max(0, Math.min(100, Number(bar.dataset.pct || 0)));
      const prev = Object.prototype.hasOwnProperty.call(prevJobPct, id) ? prevJobPct[id] : pct;
      prevJobPct[id] = pct;
      const toTf = 'scaleX(' + (pct / 100) + ')';
      bar.style.transform = toTf;
      if (!MOTION.reduced() && prev !== pct) {
        animRun(bar, [
          { transform: 'scaleX(' + (prev / 100) + ')' },
          { transform: toTf }
        ], MOTION.tPanel, MOTION.out);
      }
    });
  }

  function bindMainView(opts = {}) {
    const main = $('#ut-main');
    if (!main) return;
    requestAnimationFrame(() => syncSegThumbs(main, opts.segKey || null));
    syncProgressBars();
    observeBoard();
    scheduleWires();
    bindSplitter();
    bindMemoInput();

    const search = $('#topo-search');
    if (search && search.dataset.bound !== '1') {
      search.dataset.bound = '1';
      let composing = false;
      let searchRaf = 0;
      const commitSearch = () => {
        if (searchRaf) cancelAnimationFrame(searchRaf);
        searchRaf = requestAnimationFrame(() => {
          searchRaf = 0;
          if (st.search !== lastRenderedSearch) renderTopoBodyOnly(false);
        });
      };
      search.addEventListener('compositionstart', () => { composing = true; });
      search.addEventListener('compositionend', (e) => {
        composing = false;
        st.search = e.target.value;
        commitSearch();
      });
      search.addEventListener('input', (e) => {
        st.search = e.target.value;
        if (!composing) commitSearch();
      });
      search.addEventListener('focusout', () => {
        setTimeout(() => flushPendingRender(), 0);
      });
    }

    const dz = $('#ft-dropzone');
    if (dz && dz.dataset.bound !== '1') {
      dz.dataset.bound = '1';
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
          dz.classList.add('dropped');
          clearTimeout(dropTimers.get(dz));
          dropTimers.set(dz, setTimeout(() => { if (dz.isConnected) dz.classList.remove('dropped'); }, 550));
          toast('已选定文件：' + e.dataTransfer.files[0].name);
        }
      });
    }
  }

  function renderMain(opts = {}) {
    cancelSplitterDrag(false);
    ensureShell();
    const main = $('#ut-main');
    if (!main) return;
    const viewFn = window.UTViews[st.tab] || window.UTViews.topology;
    lastRenderedSearch = st.search;
    main.innerHTML = viewFn(st, h);
    if (opts.tabFrom && opts.tabFrom !== st.tab && !MOTION.reduced()) {
      const fromIdx = TAB_ORDER.indexOf(opts.tabFrom);
      const toIdx = TAB_ORDER.indexOf(st.tab);
      const dir = toIdx >= fromIdx ? 1 : -1;
      animRun(main, [
        { opacity: 0.35, transform: 'translateX(' + (dir * 10) + 'px)' },
        { opacity: 1, transform: 'translateX(0)' }
      ], MOTION.tUi, MOTION.out);
    }
    bindMainView(opts);
  }

  function render(opts = {}) {
    ensureShell();
    renderHead(!!opts.animateInk);
    renderMain(opts);
    renderFooterOnly();
    renderModalLayer(opts);
    renderTermLayer(false);
  }

  // Smooth reveal for native <details class="details-box"> disclosures
  document.addEventListener('toggle', (e) => {
    const el = e.target;
    if (!el || el.tagName !== 'DETAILS' || !el.classList.contains('details-box') || !el.open) return;
    const body = el.querySelector('.details-body');
    animRun(body, [
      { opacity: 0, transform: 'translateY(-4px)' },
      { opacity: 1, transform: 'translateY(0)' }
    ], MOTION.tMicro, MOTION.out);
  }, true);

  // Track ALL user form edits cleanly without interrupting typing (#05, #07, P0-09, P0-10, P1-18).
  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!el || !el.id) return;
    if (el.id === 'ft-remote') {
      delete el.dataset.autofilled;
      st.fileUploadAuto = false;
      st.fileUploadRemote = el.value;
      fileUploadFormVer += 1;
    } else if (el.id === 'ft-dl-remote') {
      st.fileDownloadRemote = el.value;
      fileDownloadFormVer += 1;
    } else if (el.id === 'ft-bin-path') {
      st.pushBinPath = el.value;
      st.pushBinOpen = true;
    } else if (el.id === 'ssh-addr' && st.terminal) {
      st.terminal.sshAddr = el.value;
    } else if (el.id === 'ssh-user' && st.terminal) {
      st.terminal.sshUser = el.value;
    } else if (!st.modal) {
      return;
    } else if (el.id === 'ls-bind' && st.modal.type === 'add_listener') {
      st.modal.bindDraft = el.value;
      st.modal.bindUserEdited = true;
      // #05: Sync ls-scope buttons and pill in place without losing input focus!
      const v = el.value.trim();
      const scope = /^0\.0\.0\.0:/.test(v) ? 'all' : /^127\.0\.0\.1:/.test(v) ? 'loop' : 'custom';
      const seg = document.querySelector('.seg[data-seg="ls-scope"]');
      if (seg) {
        captureSegRect('ls-scope');
        $$('button', seg).forEach((b) => {
          const want = (scope === 'loop' && b.dataset.act === 'ls-scope:loop') || (scope === 'all' && b.dataset.act === 'ls-scope:all');
          b.setAttribute('aria-pressed', want ? 'true' : 'false');
        });
        syncSegThumbs(seg.parentElement || document, 'ls-scope');
      }
    } else if (el.id === 'ls-name' && st.modal.type === 'add_listener') {
      st.modal.nameDraft = el.value;
    } else if (el.id === 'ls-wspath' && st.modal.type === 'add_listener') {
      st.modal.wsPathDraft = el.value;
    } else if (el.id === 'ls-domain' && st.modal.type === 'add_listener') {
      st.modal.domainDraft = el.value;
    } else if (el.id === 'ls-covert-authname' && st.modal.type === 'add_listener') {
      st.modal.covertAuthName = el.value;
    } else if (el.id === 'ls-covert-decoyval' && st.modal.type === 'add_listener') {
      st.modal.covertDecoyVal = el.value;
    } else if (el.id === 'sk-bind' && st.modal.type === 'socks') {
      st.modal.bindDraft = el.value;
    } else if (el.id === 'sk-user' && st.modal.type === 'socks') {
      st.modal.userDraft = el.value;
    } else if (el.id === 'sk-pass' && st.modal.type === 'socks') {
      st.modal.passDraft = el.value;
    } else if (el.id === 'mm-src' && st.modal.type === 'map') {
      if (st.modal.kind === 'forward') st.modal.fwdSrc = el.value;
      else st.modal.bwdSrc = el.value;
    } else if (el.id === 'mm-dst' && st.modal.type === 'map') {
      if (st.modal.kind === 'forward') st.modal.fwdDst = el.value;
      else st.modal.bwdDst = el.value;
    } else if (el.id === 'dl-target' && st.modal.type === 'add_dial') {
      st.modal.targetDraft = el.value;
    } else if (el.id === 'cas-addr' && st.modal.type === 'cascade') {
      if (st.modal.mode === 'listen') st.modal.listenAddr = el.value;
      else {
        st.modal.connectAddr = el.value;
        syncCascadeCliPreview();
      }
    } else if (el.id === 'cas-child-target' && st.modal.type === 'cascade') {
      st.modal.childTarget = el.value;
      st.modal.childCert = null;
      st.modal.childPasteSh = '';
      st.modal.childPastePs = '';
      st.modal.childDelivered = false;
      syncCascadeCliPreview();
    } else if (el.id === 'cas-child-pub' && st.modal.type === 'cascade') {
      st.modal.childPub = el.value;
    } else if (el.id === 'cas-push-path' && st.modal.type === 'cascade') {
      st.modal.pushPath = el.value;
    } else if (el.id === 'cas-ssh' && st.modal.type === 'cascade') {
      st.modal.sshAddr = el.value;
    } else if (el.id === 'cas-port' && st.modal.type === 'cascade') {
      st.modal.sshPort = el.value;
    } else if (el.id === 'cas-user' && st.modal.type === 'cascade') {
      st.modal.sshUser = el.value;
    } else if (el.id === 'ob-addr' && st.modal.type === 'onboard') {
      if (st.modal.mode === 'cdn') st.modal.cdnAddrDraft = el.value;
      else st.modal.addrDraft = el.value;
    } else if (el.id === 'ob-domain' && st.modal.type === 'onboard') {
      st.modal.domainDraft = el.value;
    } else if (el.id === 'ob-wspath' && st.modal.type === 'onboard') {
      st.modal.wsPathDraft = el.value;
    } else if (el.id === 'ob-backups' && st.modal.type === 'onboard') {
      st.modal.backupsDraft = el.value;
    } else if (el.id === 'ob-binurl' && st.modal.type === 'onboard') {
      st.modal.binUrlDraft = el.value;
    } else if (el.id === 'ob-pubkey' && st.modal.type === 'onboard') {
      st.modal.pubkeyDraft = el.value;
    } else if (el.id === 'ob-covert-authname' && st.modal.type === 'onboard') {
      st.modal.covertAuthName = el.value;
    } else if (el.id === 'ic-pub' && st.modal.type === 'issue_cert') {
      st.modal.pubDraft = el.value;
    } else if (el.id === 'rg-uuid' && st.modal.type === 'restore_grant') {
      st.modal.uuidDraft = el.value;
    } else if (el.id === 'rg-listen' && st.modal.type === 'restore_grant') {
      st.modal.listenDraft = el.value;
    } else if (el.id === 'ac-user' && st.modal.type === 'proxy_account') {
      st.modal.userDraft = el.value;
    } else if (el.id === 'ac-pass' && st.modal.type === 'proxy_account') {
      st.modal.passDraft = el.value;
    } else if (el.id === 'ac-conns' && st.modal.type === 'proxy_account') {
      st.modal.maxConns = el.value;
    } else if (el.id === 'ac-kbps' && st.modal.type === 'proxy_account') {
      st.modal.kbpsDraft = el.value;
    } else if (el.id === 'ac-quota' && st.modal.type === 'proxy_account') {
      st.modal.quotaMbDraft = el.value;
    } else if (el.id === 'ac-note' && st.modal.type === 'proxy_account') {
      st.modal.noteDraft = el.value;
    } else if (el.id === 'ac-nodes' && st.modal.type === 'proxy_account') {
      st.modal.nodesDraft = el.value;
    } else if (el.id === 'ac-cidrs' && st.modal.type === 'proxy_account') {
      st.modal.cidrsDraft = el.value;
    } else if (el.id === 'wh-name' && st.modal.type === 'webhook') {
      st.modal.nameDraft = el.value;
    } else if (el.id === 'wh-url' && st.modal.type === 'webhook') {
      st.modal.urlDraft = el.value;
    } else if (el.id === 'wh-secret' && st.modal.type === 'webhook') {
      st.modal.secretDraft = el.value;
    } else if (el.id === 'wh-chatid' && st.modal.type === 'webhook') {
      st.modal.chatIdDraft = el.value;
    } else if (el.id === 'wh-cd' && st.modal.type === 'webhook') {
      st.modal.cooldown = el.value;
    } else if (el.id === 'op-name' && st.modal.type === 'op_create') {
      st.modal.nameDraft = el.value;
    } else if (el.id === 'sn-hex' && st.modal.type === 'snapshot') {
      st.modal.hex = el.value;
      st.modal.snContentSeq = (st.modal.snContentSeq || 0) + 1;
      const hadNotice = !!(st.modal.preview || st.modal.snReading || st.modal.snReadError);
      st.modal.snReading = false;
      st.modal.snReadError = '';
      if (hadNotice) {
        st.modal.preview = null;
        st.modal.previewSha256 = '';
        st.modal.previewLocalRev = '';
        st.modal.previewSeq = -1;
        const selStart = el.selectionStart;
        const selEnd = el.selectionEnd;
        renderModalLayer({ animateBody: false, focusSel: '#sn-hex' });
        const nextHex = $('#sn-hex');
        if (nextHex && typeof selStart === 'number') {
          try { nextHex.setSelectionRange(selStart, selEnd); } catch (_) {}
        }
      }
    }
  });

  // Flush pending SSE renders cleanly when file transfer inputs lose focus (#10).
  document.addEventListener('focusout', (e) => {
    const el = e.target;
    if (el && (el.id === 'ft-remote' || el.id === 'ft-dl-remote' || el.id === 'ft-node')) {
      setTimeout(() => flushPendingRender(), 0);
    }
  });

  // Dynamic reactive form controls (change events) — preserves all drafts & checkboxes (#05, #07, P2-8).
  document.addEventListener('change', (e) => {
    const el = e.target;
    if (!el) return;
    if (el.id === 'ft-bin-plat') {
      st.pushBinPlat = el.value;
      st.pushBinOpen = true;
      return;
    }
    if (el.id === 'ft-node') {
      st.fileTargetNode = el.value;
      fileUploadFormVer += 1;
      fileDownloadFormVer += 1;
      // Enable/disable submit buttons immediately without destroying #ft-file selection!
      const ok = isNodeOnline(el.value);
      const upBtn = $('[data-act="do-upload"]');
      const dlBtn = $('[data-act="do-download"]');
      if (upBtn) upBtn.disabled = !ok || !!st.fileUploadBusy;
      if (dlBtn) dlBtn.disabled = !ok || !!st.fileDownloadBusy;
      const warnBox = $('#ft-target-warn');
      if (warnBox) warnBox.classList.toggle('is-hidden', ok);
      return;
    }
    if (el.id === 'ft-file' && el.files && el.files[0]) {
      fileUploadFormVer += 1;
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
    if (el.id === 'ls-auto' && st.modal.type === 'add_listener') {
      st.modal.auto = el.checked;
      return;
    }
    if (el.id === 'ls-covert' && st.modal.type === 'add_listener') {
      st.modal.covert = el.checked;
      renderModalLayer({ animateBody: false, focusSel: '#ls-covert' });
      return;
    }
    if (el.id === 'ls-covert-auth' && st.modal.type === 'add_listener') {
      st.modal.covertAuth = el.value;
      st.modal.covertAuthName = el.value === 'subprotocol' ? 'graphql-ws' : 'ut_sid';
      renderModalLayer({ animateBody: false, focusSel: '#ls-covert-auth' });
      return;
    }
    if (el.id === 'ls-covert-decoy' && st.modal.type === 'add_listener') {
      st.modal.covertDecoy = el.value;
      st.modal.covertDecoyVal = '';
      renderModalLayer({ animateBody: false, focusSel: '#ls-covert-decoy' });
      return;
    }
    if (el.id === 'ls-covert-pad' && st.modal.type === 'add_listener') {
      st.modal.covertPad = el.checked;
      return;
    }
    if (el.id === 'ob-covert' && st.modal.type === 'onboard') {
      st.modal.useCovert = el.checked;
      renderModalLayer({ animateBody: false, focusSel: '#ob-covert' });
      return;
    }
    if (el.id === 'ob-covert-auth' && st.modal.type === 'onboard') {
      st.modal.covertAuth = el.value;
      st.modal.covertAuthName = el.value === 'subprotocol' ? 'graphql-ws' : 'ut_sid';
      renderModalLayer({ animateBody: false, focusSel: '#ob-covert-auth' });
      return;
    }
    if (el.id === 'ob-covert-pad' && st.modal.type === 'onboard') {
      st.modal.covertPad = el.checked;
      return;
    }
    if (el.id === 'dl-auto' && st.modal.type === 'add_dial') {
      st.modal.auto = el.checked;
      return;
    }
    if (el.id === 'dl-proto' && st.modal.type === 'add_dial') {
      st.modal.proto = el.value;
      return;
    }
    if (el.id === 'sk-auto' && st.modal.type === 'socks') {
      st.modal.auto = el.checked;
      return;
    }
    if (el.id === 'mm-auto' && st.modal.type === 'map') {
      st.modal.auto = el.checked;
      return;
    }
    if (el.id === 'cas-method' && st.modal.type === 'cascade') {
      st.modal.listenMethod = Number(el.value || 0);
      if ($('#cas-addr')) st.modal.listenAddr = $('#cas-addr').value;
      renderModalLayer({ animateBody: false, focusSel: '#cas-method' });
      return;
    }
    if (el.id === 'cas-push-plat' && st.modal.type === 'cascade') {
      st.modal.pushPlat = el.value;
      st.modal.pushBinOpen = true;
      return;
    }
    if (el.id === 'cas-auto' && st.modal.type === 'cascade') {
      st.modal.auto = el.checked;
      return;
    }
    if (el.id === 'cas-child-tls' && st.modal.type === 'cascade') {
      st.modal.childTls = el.checked;
      st.modal.childCert = null;
      st.modal.childPasteSh = '';
      st.modal.childPastePs = '';
      st.modal.childDelivered = false;
      const g = $('#cas-connect-guide');
      if (g) st.modal.connectGuideOpen = g.open;
      renderModalLayer({ animateBody: false, focusSel: '#cas-child-tls' });
      return;
    }
    if (el.id === 'ob-ttl' && st.modal.type === 'onboard') {
      st.modal.ttl = el.value;
      return;
    }
    if (el.id === 'ob-scene' && st.modal.type === 'onboard') {
      st.modal.scene = el.value;
      return;
    }
    if (el.id === 'ic-ttl' && st.modal.type === 'issue_cert') {
      st.modal.ttl = el.value;
      return;
    }
    if (el.id === 'rg-ttl' && st.modal.type === 'restore_grant') {
      st.modal.ttl = el.value;
      return;
    }
    if (el.id === 'acl-en' && st.modal.type === 'acl') {
      st.modal.aclEnabled = el.checked;
      const grp = $('#acl-sub-rules');
      if (grp) {
        grp.classList.toggle('disabled-group', !el.checked);
        if (el.checked) grp.removeAttribute('inert');
        else grp.setAttribute('inert', '');
        $$('input, textarea, select', grp).forEach((ctl) => { ctl.disabled = !el.checked; });
      }
      const subBtn = $('[data-act="acl-submit"]');
      if (subBtn) subBtn.textContent = el.checked ? '保存并启用' : '保存（保持关闭）';
      return;
    }
    if (el.id === 'sn-file' && st.modal.type === 'snapshot' && el.files && el.files[0]) {
      const f = el.files[0];
      const targetModal = st.modal;
      // #07: Immediately invalidate old preview, hash, and import eligibility BEFORE size check or async read!
      targetModal.snContentSeq = (targetModal.snContentSeq || 0) + 1;
      const expectedSeq = targetModal.snContentSeq;
      targetModal.preview = null;
      targetModal.previewSha256 = '';
      targetModal.previewLocalRev = '';
      targetModal.previewSeq = -1;
      targetModal.snReadError = '';
      if (f.size > 12 * 1024 * 1024) {
        targetModal.snReading = false;
        targetModal.snReadError = '所选快照文件超过 12 MiB 上限，请改用 CLI `fleet-snapshot` 恢复（旧预览已失效）';
        renderModalLayer({ animateBody: false });
        toast('所选快照文件超过 12 MiB 上限');
        return;
      }
      targetModal.snReading = true;
      renderModalLayer({ animateBody: false });
      const reader = new FileReader();
      reader.onerror = reader.onabort = () => {
        if (st.modal !== targetModal || targetModal.snContentSeq !== expectedSeq) return;
        targetModal.snReading = false;
        targetModal.snReadError = '读取快照文件失败，请重新选择或手动粘贴内容';
        renderModalLayer({ animateBody: false });
        toast('读取快照文件失败');
      };
      reader.onload = () => {
        if (st.modal !== targetModal || targetModal.snContentSeq !== expectedSeq) return;
        const hex = String(reader.result || '').trim();
        targetModal.snReading = false;
        targetModal.hex = hex;
        renderModalLayer({ animateBody: false });
        runSnapshotPreview(targetModal, expectedSeq);
      };
      reader.readAsText(f);
      return;
    }
    if (el.id === 'ob-listener' && st.modal.type === 'onboard') {
      st.modal.listenerId = el.value;
      const listeners = (st.snapshot && st.snapshot.listeners) || [];
      const picked = listeners.find((l) => l.id === el.value);
      st.modal.addrDraft = picked ? smartConnectAddr(picked.local_addr) : (($('#ob-addr') && $('#ob-addr').value) || '');
      if ($('#ob-ttl')) st.modal.ttl = $('#ob-ttl').value;
      if ($('#ob-backups')) st.modal.backupsDraft = $('#ob-backups').value;
      if ($('#ob-binurl')) st.modal.binUrlDraft = $('#ob-binurl').value;
      renderModalLayer({ animateBody: false, focusSel: '#ob-listener' });
    } else if (el.id === 'ls-proto' && st.modal.type === 'add_listener') {
      st.modal.proto = el.value;
      if ($('#ls-name')) st.modal.nameDraft = $('#ls-name').value;
      if ($('#ls-wspath')) st.modal.wsPathDraft = $('#ls-wspath').value;
      if ($('#ls-domain')) st.modal.domainDraft = $('#ls-domain').value;
      if ($('#ls-auto')) st.modal.auto = $('#ls-auto').checked;
      if (!st.modal.bindUserEdited) {
        const defPort = el.value === 'raw' ? '9000' : el.value === 'quic' ? '8443' : el.value === 'grpc' ? '50051' : el.value === 'icmp' ? '0' : el.value === 'dns' ? '5353' : '9443';
        st.modal.bindDraft = (el.value === 'icmp' ? '0.0.0.0:' : '127.0.0.1:') + defPort;
      } else if ($('#ls-bind')) {
        st.modal.bindDraft = $('#ls-bind').value;
      }
      renderModalLayer({ animateBody: false, focusSel: '#ls-proto' });
    } else if ((el.id === 'sk-gen' || el.id === 'sk-ttl' || el.id === 'sk-node') && st.modal.type === 'socks') {
      if (el.id === 'sk-node' && el.value) st.modal.nodeId = el.value;
      if ($('#sk-bind')) st.modal.bindDraft = $('#sk-bind').value;
      if ($('#sk-user')) st.modal.userDraft = $('#sk-user').value;
      if ($('#sk-pass')) st.modal.passDraft = $('#sk-pass').value;
      if ($('#sk-gen')) st.modal.genPw = $('#sk-gen').checked;
      if ($('#sk-ttl')) st.modal.ttl = Number($('#sk-ttl').value || 0);
      if ($('#sk-auto')) st.modal.auto = $('#sk-auto').checked;
      renderModalLayer({ animateBody: false, focusSel: '#' + el.id });
    } else if ((el.id === 'pl-gen' || el.id === 'pl-strat' || el.classList.contains('pl-member-cb')) && st.modal.type === 'pool') {
      if ($('#pl-name')) st.modal.nameDraft = $('#pl-name').value;
      if ($('#pl-bind')) st.modal.bindDraft = $('#pl-bind').value;
      if ($('#pl-user')) st.modal.userDraft = $('#pl-user').value;
      if ($('#pl-pass')) st.modal.passDraft = $('#pl-pass').value;
      if ($('#pl-gen')) st.modal.genPw = $('#pl-gen').checked;
      if ($('#pl-strat')) st.modal.strategy = $('#pl-strat').value;
      if ($('#pl-rules')) st.modal.rulesDraft = $('#pl-rules').value;
      if ($('#pl-maxconns')) st.modal.maxConns = Number($('#pl-maxconns').value || 256);
      if ($('#pl-bps')) st.modal.kbpsDraft = Number($('#pl-bps').value || 0);
      if ($('#pl-auto')) st.modal.auto = $('#pl-auto').checked;
      st.modal.members = $$('.pl-member-cb').filter((cb) => cb.checked).map((cb) => cb.value);
      renderModalLayer({ animateBody: false, focusSel: el.id ? ('#' + el.id) : null });
    } else if ((el.id === 'mm-ttl' || el.id === 'mm-node') && st.modal.type === 'map') {
      if (el.id === 'mm-node' && el.value) st.modal.nodeId = el.value;
      if (st.modal.kind === 'forward') {
        if ($('#mm-src')) st.modal.fwdSrc = $('#mm-src').value;
        if ($('#mm-dst')) st.modal.fwdDst = $('#mm-dst').value;
      } else {
        if ($('#mm-src')) st.modal.bwdSrc = $('#mm-src').value;
        if ($('#mm-dst')) st.modal.bwdDst = $('#mm-dst').value;
      }
      if ($('#mm-ttl')) st.modal.ttl = Number($('#mm-ttl').value || 0);
      if ($('#mm-auto')) st.modal.auto = $('#mm-auto').checked;
      renderModalLayer({ animateBody: false, focusSel: '#' + el.id });
    } else if ((el.id === 'ac-gen' || el.id === 'ac-exp') && st.modal.type === 'proxy_account') {
      if ($('#ac-user')) st.modal.userDraft = $('#ac-user').value;
      if ($('#ac-pass')) st.modal.passDraft = $('#ac-pass').value;
      if ($('#ac-gen')) st.modal.genPw = $('#ac-gen').checked;
      if ($('#ac-exp')) st.modal.expOpt = $('#ac-exp').value;
      if ($('#ac-conns')) st.modal.maxConns = $('#ac-conns').value;
      if ($('#ac-kbps')) st.modal.kbpsDraft = $('#ac-kbps').value;
      if ($('#ac-quota')) st.modal.quotaMbDraft = $('#ac-quota').value;
      if ($('#ac-note')) st.modal.noteDraft = $('#ac-note').value;
      if ($('#ac-nodes')) st.modal.nodesDraft = $('#ac-nodes').value;
      if ($('#ac-cidrs')) st.modal.cidrsDraft = $('#ac-cidrs').value;
      renderModalLayer({ animateBody: false, focusSel: '#' + el.id });
    } else if ((el.id === 'wh-chan' || el.classList.contains('wh-ev-cb')) && st.modal.type === 'webhook') {
      if ($('#wh-name')) st.modal.nameDraft = $('#wh-name').value;
      if ($('#wh-url')) st.modal.urlDraft = $('#wh-url').value;
      if ($('#wh-secret')) st.modal.secretDraft = $('#wh-secret').value;
      if ($('#wh-chatid')) st.modal.chatIdDraft = $('#wh-chatid').value;
      if ($('#wh-cd')) st.modal.cooldown = $('#wh-cd').value;
      if ($('#wh-chan')) st.modal.channel = $('#wh-chan').value;
      st.modal.events = $$('.wh-ev-cb').filter((cb) => cb.checked).map((cb) => cb.value);
      if (el.id === 'wh-chan') renderModalLayer({ animateBody: false, focusSel: '#wh-chan' });
    } else if (el.id === 'rev-ack' && st.modal.type === 'revoke') {
      st.modal.acked = el.checked;
      const btn = $('#rev-confirm-btn');
      if (btn) btn.disabled = !(st.modal.acked && st.modal.preview && !st.modal.busy);
    } else if ((el.id === 'op-role' || el.id === 'op-with-ak') && st.modal.type === 'op_create') {
      if ($('#op-role')) st.modal.roleDraft = $('#op-role').value;
      if ($('#op-with-ak')) st.modal.withApiKey = $('#op-with-ak').checked;
    } else if ((el.id === 'op-rot-tok' || el.id === 'op-rot-ak') && st.modal.type === 'op_rotate') {
      if ($('#op-rot-tok')) st.modal.rotTok = $('#op-rot-tok').checked;
      if ($('#op-rot-ak')) st.modal.rotAk = $('#op-rot-ak').checked;
    }
  });

  // Global keyboard handler (#01, #09): block key-repeat on 2-step arming buttons + strict focus trap + IME-safe Esc.
  document.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.repeat && (e.key === 'Enter' || e.key === ' ') && e.target && e.target.closest && e.target.closest('[data-armed-label]')) {
      e.preventDefault();
      return;
    }
    if (e.key === 'Tab' && (st.modal || st.terminal)) {
      const m = st.terminal ? $('#ut-term-layer .modal') : $('#ut-modal-layer .modal');
      if (m) {
        const items = getFocusableIn(m);
        if (items.length) {
          const first = items[0], last = items[items.length - 1];
          const inside = m.contains(document.activeElement);
          if (!inside) {
            e.preventDefault();
            (e.shiftKey ? last : first).focus();
          } else if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }
      return;
    }
    if (e.key !== 'Escape') return;
    if (st.terminal) {
      if (st.terminal.connected) {
        toast('终端会话活跃中，为防误断请点右上角「关闭并断开」');
      } else {
        closeTerminal();
      }
    } else if (st.modal) {
      closeModal();
    } else if (st.armedAct) {
      disarm(true);
    }
  });

  // Memo save (#04): shared request lock + editSeq + draftVer guard + readOnly input during flight.
  async function saveMemo(useRemoteEtag = false) {
    if (memoSaving || !st.editingMemo) return;
    const seq = memoEditSeq;
    const dVer = memoDraftVer;
    const nodeId = st.memoBaseNodeId || st.selectedId;
    const baseEtag = useRemoteEtag && st.memoConflict ? st.memoConflict.remoteEtag : st.memoBaseEtag;
    const draft = st.memoDraft;
    if (!nodeId || !baseEtag) return;
    memoSaving = true;
    const memoIn = $('#memo-input');
    if (memoIn) memoIn.readOnly = true;
    try {
      await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/memo', {
        method: 'PUT',
        headers: { 'If-Match': baseEtag, 'Idempotency-Key': 'memo-' + Date.now() },
        json: { text: draft }
      });
      if (seq !== memoEditSeq || !st.editingMemo || st.memoBaseNodeId !== nodeId) return;
      if (dVer !== memoDraftVer) {
        // User somehow edited draft mid-flight: preserve newer draft and advance baseline ETag!
        try {
          const latest = await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/memo');
          if (seq === memoEditSeq && st.editingMemo && st.memoBaseNodeId === nodeId && latest.etag) {
            st.memoBaseEtag = latest.etag;
          }
        } catch (_) {}
        toast('先前的版本已保存，你后续修改仍在输入框中');
        return;
      }
      st.editingMemo = false;
      st.memoConflict = null;
      toast('备注已保存');
      await refreshAll(true);
    } catch (err) {
      if (seq !== memoEditSeq || !st.editingMemo || st.memoBaseNodeId !== nodeId) return;
      if (err.status === 412) {
        try {
          const latest = await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/memo');
          if (seq !== memoEditSeq || !st.editingMemo || st.memoBaseNodeId !== nodeId) return;
          st.memoConflict = { remoteText: latest.text || '', remoteEtag: latest.etag || '' };
          renderDrawerOnly(false);
        } catch (_) {}
      }
      toast(err.message);
    } finally {
      memoSaving = false;
      const curIn = $('#memo-input');
      if (curIn && curIn.isConnected) curIn.readOnly = false;
    }
  }

  // Snapshot preview helper (#07): decoupled from button click, strict content-version & busy tracking.
  async function runSnapshotPreview(mRef, expectedSeq) {
    if (!mRef || st.modal !== mRef || mRef.type !== 'snapshot' || mRef.snReading) return;
    if (mRef.busy && mRef.previewInFlightSeq === expectedSeq) return;
    const hex = String(mRef.hex || '').trim();
    if (!hex) { shakeEl($('#sn-hex')); toast('请先选择快照文件或粘贴十六进制内容'); return; }
    const reqSeq = (mRef.previewReqSeq || 0) + 1;
    mRef.previewReqSeq = reqSeq;
    mRef.previewInFlightSeq = expectedSeq;
    mRef.busy = true;
    mRef.snReadError = '';
    syncModalBusyUI(mRef);
    const modalSeq = modalReqSeq;
    try {
      const res = await apiFetch('/api/v1/fleet/snapshot/preview', { method: 'POST', json: { snapshot_hex: hex } });
      if (modalSeq === modalReqSeq && st.modal === mRef && (mRef.snContentSeq || 0) === expectedSeq && mRef.previewReqSeq === reqSeq) {
        mRef.preview = res.preview;
        mRef.previewSha256 = res.snapshot_sha256 || '';
        mRef.previewLocalRev = (res.preview && res.preview.local_revision) || '';
        mRef.previewSeq = expectedSeq;
        mRef.busy = false;
        mRef.previewInFlightSeq = -1;
        renderModalLayer({ animateBody: true, focusSel: '[data-act="sn-import"]' });
      }
    } catch (err) {
      if (st.modal === mRef && mRef.previewReqSeq === reqSeq) {
        mRef.busy = false;
        mRef.previewInFlightSeq = -1;
        syncModalBusyUI(mRef);
      }
      toast(err.message || '快照验签预览失败');
    } finally {
      if (mRef.previewReqSeq === reqSeq) {
        mRef.busy = false;
        mRef.previewInFlightSeq = -1;
        syncModalBusyUI(mRef);
      }
    }
  }

  function connectTerminalWs(nodeId, mode, sshCreds) {
    if (termWs) { termWs.close(); termWs = null; }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/nodes/${encodeURIComponent(nodeId)}/terminal?kind=${mode}`);
    termWs = ws;
    ws.onmessage = (ev) => {
      if (ws !== termWs || !st.terminal) return;
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'await_ssh_auth') {
          if (sshCreds) {
            ws.send(JSON.stringify({ type: 'ssh_start', addr: sshCreds.addr, username: sshCreds.username, password: sshCreds.password }));
            sshCreds = null;
          } else if (!st.terminal.awaitingSsh) {
            st.terminal.awaitingSsh = true;
            st.terminal.phase = 'awaiting_ssh';
            renderTermLayer(true);
          }
        } else if (msg.type === 'ready') {
          st.terminal.awaitingSsh = false;
          st.terminal.connected = true;
          st.terminal.error = false;
          st.terminal.phase = 'ready';
          st.terminal.statusMsg = msg.note || '终端已就绪';
          renderTermLayer(true);
        } else if (msg.type === 'output') {
          let nextOut = st.terminal.output + (msg.data || '');
          if (nextOut.length > MAX_TERM_CHARS) nextOut = nextOut.slice(nextOut.length - MAX_TERM_CHARS);
          st.terminal.output = nextOut;
          if (!termOutRaf) termOutRaf = requestAnimationFrame(flushTermOutput);
        } else if (msg.type === 'exited') {
          st.terminal.connected = false;
          st.terminal.phase = 'exited';
          st.terminal.statusMsg = '远端会话已结束。';
          renderTermLayer(false);
        } else if (msg.type === 'error') {
          st.terminal.awaitingSsh = false;
          st.terminal.connected = false;
          st.terminal.error = true;
          st.terminal.phase = 'error';
          st.terminal.statusMsg = msg.message || '终端异常';
          renderTermLayer(false);
        }
      } catch (_) {}
    };
    ws.onclose = () => {
      if (ws !== termWs) return;
      termWs = null;
      if (!st.terminal) return;
      // #12: Handle pre-ready disconnect cleanly so UI never sticks on "正在连接"!
      if (st.terminal.phase === 'connecting') {
        st.terminal.connected = false;
        st.terminal.error = true;
        st.terminal.phase = 'error';
        st.terminal.statusMsg = '连接建立失败或被远端中断，请检查节点状态后重试。';
        renderTermLayer(false);
      } else if (st.terminal.connected) {
        st.terminal.connected = false;
        st.terminal.phase = 'exited';
        st.terminal.statusMsg = '连接已断开';
        renderTermLayer(false);
      }
    };
  }

  function openTerminal(nodeId, kind) {
    if (st.modal) closeModal();
    if (!st.terminal) lastTermFocusRef = captureFocusRef();
    const mode = kind === 'ssh' ? 'ssh' : 'shell';
    const nd = st.nodes.find((n) => n.id === nodeId);
    if (termWs) { termWs.close(); termWs = null; }
    termCloseGen += 1;
    st.terminal = {
      nodeId,
      kind: mode,
      phase: mode === 'ssh' ? 'awaiting_ssh' : 'connecting',
      awaitingSsh: mode === 'ssh',
      sshAddr: '',
      sshUser: '',
      history: [],
      histIdx: 0,
      nodeLabel: nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : nodeId,
      connected: false,
      error: false,
      rawMode: true,
      cols: 80,
      rows: 24,
      statusMsg: mode === 'ssh' ? '请填写目标 SSH 登录信息' : '正在连接远端 Shell…',
      output: ''
    };
    renderTermLayer(false);
    if (mode === 'shell') {
      connectTerminalWs(nodeId, 'shell', null);
    }
  }

  function submitSshConnect() {
    if (!st.terminal) return;
    const addrEl = $('#ssh-addr');
    const userEl = $('#ssh-user');
    const addr = (addrEl && addrEl.value.trim()) || '';
    const username = (userEl && userEl.value.trim()) || '';
    const password = ($('#ssh-pass') && $('#ssh-pass').value) || '';
    if (!addr) { shakeEl(addrEl); toast('请填写目标 SSH 地址'); return; }
    if (!username) { shakeEl(userEl); toast('请填写 SSH 用户名'); return; }
    st.terminal.sshAddr = addr;
    st.terminal.sshUser = username;
    st.terminal.awaitingSsh = false;
    st.terminal.error = false;
    st.terminal.phase = 'connecting';
    st.terminal.statusMsg = '正在经节点建立 SSH 连接…';
    renderTermLayer(true);
    connectTerminalWs(st.terminal.nodeId, 'ssh', { addr, username, password });
  }

  function sendTerminalInput() {
    const inp = $('#term-in');
    if (!inp || !termWs || termWs.readyState !== 1) return;
    const val = inp.value;
    if (st.terminal && val.trim()) {
      const hist = st.terminal.history;
      if (!hist.length || hist[hist.length - 1] !== val) hist.push(val);
      if (hist.length > 50) hist.shift();
      st.terminal.histIdx = hist.length;
    }
    inp.value = '';
    termWs.send(JSON.stringify({ type: 'input', data: val + '\r' }));
  }

  function closeTerminal() {
    clearTimeout(termResizeTimer);
    if (termResizeObs) { termResizeObs.disconnect(); termResizeObs = null; }
    if (termWs) {
      if (termWs.readyState === 1) {
        try { termWs.send(JSON.stringify({ type: 'close' })); } catch (_) {}
      }
      termWs.close();
      termWs = null;
    }
    if (!st.terminal) return;
    const gen = ++termCloseGen;
    st.terminal = null;
    syncOverlayInert();
    const layer = $('#ut-term-layer');
    const bd = layer && layer.querySelector('.backdrop');
    const focusRef = lastTermFocusRef;
    lastTermFocusRef = null;

    const finish = () => {
      if (gen !== termCloseGen) return;
      if (layer) layer.innerHTML = '';
      flushPendingRender();
      restoreFocusFrom(focusRef);
    };

    const closeDur = MOTION.dur(MOTION.tMicro);
    if (!bd || closeDur === 0) {
      finish();
      return;
    }
    bd.setAttribute('inert', '');
    bd.classList.remove('is-open');
    bd.classList.add('is-closing');
    setTimeout(finish, closeDur);
  }

  function switchTab(nextTab) {
    if (!TAB_ORDER.includes(nextTab)) return;
    const prevTab = st.tab;
    // #04: Early return BEFORE touching editingMemo so clicking current tab never discards active edit!
    if (prevTab === nextTab) {
      if (!st.editingMemo) flushPendingRender();
      return;
    }
    if (st.editingMemo) {
      toast('请先保存或取消当前备注编辑');
      shakeEl($('#memo-input'));
      return;
    }
    disarm(true);
    clearToast(true);
    st.tab = nextTab;
    st.pendingRender = false; // renderMain already uses latest state (#10: no double render!)
    renderHead(true);
    renderMain({ tabFrom: prevTab });
    renderFooterOnly();
  }

  document.addEventListener('click', async (e) => {
    const dlEl = e.target.closest('[data-one-time-dl]');
    if (dlEl) {
      // #15: Synchronously lock one-time link on first click so rapid double-click has 0ms window!
      if (dlEl.dataset.consumed === '1' || dlEl.getAttribute('aria-disabled') === 'true') {
        e.preventDefault();
        return;
      }
      dlEl.dataset.consumed = '1';
      dlEl.setAttribute('aria-disabled', 'true');
      dlEl.classList.add('consumed');
      setTimeout(() => {
        if (dlEl.isConnected) {
          dlEl.removeAttribute('href');
          dlEl.setAttribute('tabindex', '-1');
          dlEl.textContent = '已开始下载（本次链接已失效）';
        }
      }, 0);
      return;
    }

    const copyEl = e.target.closest('[data-copy]');
    if (copyEl) {
      if (copyEl.closest('.is-closing') || copyEl.closest('[inert]')) return;
      await copyText(copyEl.dataset.copy, copyEl);
      return;
    }

    const el = e.target.closest('[data-act]');
    if (!el || el.closest('.is-closing') || el.closest('[inert]')) return;
    const act = el.dataset.act;
    if (act === 'noop') return;
    if (act === 'backdrop' && e.target !== el) return;
    if (act === 'backdrop' || act === 'close-modal') {
      closeModal();
      return;
    }

    const parts = act.split(':');
    const k = parts[0], v = parts[1], v2 = parts[2];
    const modalActions = new Set([
      'sk-portmode', 'sk-submit', 'pl-portmode', 'pl-submit', 'tun-submit', 'tun-route-submit',
      'acct-submit', 'wh-submit', 'op-create-submit', 'op-rotate-submit',
      'mm-portmode', 'mm-kind', 'mm-submit',
      'cas-mode', 'cas-submit', 'cas-back', 'cas-issue-cert', 'cas-copy-paste', 'cas-os', 'cas-pick-ip', 'cas-push-bin',
      'ls-scope', 'ls-submit', 'dl-submit',
      'acl-submit', 'ic-submit', 'ob-mode', 'ob-cdn-proto', 'ob-issue',
      'rev-confirm', 'shutdown-confirm', 'rg-submit', 'sn-preview', 'sn-import'
    ]);
    if (modalActions.has(k) && !st.modal) return;
    if (k === 'term' && !st.terminal) return;

    try {
      if (k === 'tab') { switchTab(v); }
      else if (k === 'toggle-theme') { toggleTheme(el); }
      else if (k === 'refresh') { await withBusy(el, () => refreshAll(true)); if (!st.refreshFailed) toast('状态已刷新'); }
      else if (k === 'logout') {
        if (st.session && st.session.mode !== 'monitor') {
          await apiFetch('/api/logout', { method: 'POST' });
        } else {
          await fetch('/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'intent=logout', credentials: 'same-origin' });
        }
        window.location.href = '/login';
      }
      else if (k === 'topo-view') {
        if (st.topoView === v) return;
        captureSegRect('topo-view');
        st.topoView = v;
        const seg = document.querySelector('.seg[data-seg="topo-view"]');
        if (seg) {
          $$('button', seg).forEach((b) => {
            b.setAttribute('aria-pressed', b.dataset.act === ('topo-view:' + v) ? 'true' : 'false');
          });
          syncSegThumbs(seg.parentElement || document, 'topo-view');
        }
        renderTopoBodyOnly(true);
      }
      else if (k === 'drawer') { toggleDrawerInPlace(v === 'open'); }
      else if (k === 'select') { selectNodeInPlace(v); }
      else if (k === 'memo') {
        if (v === 'edit') {
          const nd = st.nodes.find((n) => n.id === st.selectedId);
          if (!nd) return;
          memoEditSeq += 1;
          st.editingMemo = true;
          st.memoDraft = nd.memo || '';
          st.memoBaseNodeId = nd.id;
          st.memoBaseEtag = nd.memo_etag || '';
          st.memoConflict = null;
          renderDrawerOnly(false);
        } else if (v === 'cancel') {
          memoEditSeq += 1;
          st.editingMemo = false;
          st.memoConflict = null;
          if ($('#ut-drawer-slot')) renderDrawerOnly(false);
          else renderMain({});
          flushPendingRender();
        } else if (v === 'save') {
          await withBusy(el, () => saveMemo(!!st.memoConflict));
        }
      }
      else if (k === 'quick-socks') {
        const ex = st.tunnels.find((t) => t.node_id === v && t.kind === 'socks');
        if (ex) { st.mapFilterNode = v; st.mapFilterKind = 'socks'; switchTab('mappings'); }
        else { openModal({ type: 'socks', nodeId: v, autoPort: true, genPw: true, ttl: 0, auto: true }); }
      }
      else if (k === 'open-pool-modal') {
        if (!st.nodes.length) { toast('请先上线至少一个节点'); return; }
        openModal({
          type: 'pool',
          members: st.nodes.map((n) => n.id),
          strategy: 'lowest_rtt',
          autoPort: true,
          genPw: true,
          maxConns: 256,
          kbpsDraft: 0,
          auto: true
        });
      }
      else if (k === 'pl-portmode') {
        captureSegRect('pl-portmode');
        if ($('#pl-name')) st.modal.nameDraft = $('#pl-name').value;
        if ($('#pl-bind')) st.modal.bindDraft = $('#pl-bind').value;
        if ($('#pl-user')) st.modal.userDraft = $('#pl-user').value;
        if ($('#pl-pass')) st.modal.passDraft = $('#pl-pass').value;
        if ($('#pl-rules')) st.modal.rulesDraft = $('#pl-rules').value;
        if ($('#pl-maxconns')) st.modal.maxConns = Number($('#pl-maxconns').value || 256);
        if ($('#pl-bps')) st.modal.kbpsDraft = Number($('#pl-bps').value || 0);
        if ($('#pl-auto')) st.modal.auto = $('#pl-auto').checked;
        st.modal.autoPort = (v === 'auto');
        if (!st.modal.autoPort && st.modal.bindDraft === undefined) st.modal.bindDraft = '127.0.0.1:10880';
        renderModalLayer({ animateBody: false, segKey: 'pl-portmode', focusSel: '[data-act="pl-portmode:' + v + '"]' });
      }
      else if (k === 'pl-submit') {
        const members = $$('.pl-member-cb').filter((cb) => cb.checked).map((cb) => cb.value);
        if (!members.length) { toast('请至少勾选一个成员节点'); return; }
        const rulesRaw = (($('#pl-rules') && $('#pl-rules').value) || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        const rules = [];
        for (const line of rulesRaw) {
          const idx = line.indexOf('=>');
          if (idx <= 0) { toast('分流规则格式错误（应为 目标 => 动作）：' + line); return; }
          const matcher = line.slice(0, idx).trim();
          const actRaw = line.slice(idx + 2).trim();
          if (actRaw === 'pool' || actRaw === 'direct' || actRaw === 'reject') {
            rules.push({ matcher, action: actRaw });
          } else if (actRaw.startsWith('node:') && actRaw.length > 5) {
            rules.push({ matcher, action: 'node', node_uuid: actRaw.slice(5).trim() });
          } else {
            toast('不支持的分流动作（请用 pool / node:<UUID> / reject / direct）：' + actRaw);
            return;
          }
        }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const genPw = !!($('#pl-gen') && $('#pl-gen').checked);
          const bindAddr = mRef.autoPort !== false ? '127.0.0.1:0' : (($('#pl-bind') && $('#pl-bind').value.trim()) || '127.0.0.1:0');
          const kbps = Math.max(0, Math.floor(Number(($('#pl-bps') && $('#pl-bps').value) || 0)));
          const maxConns = Math.max(1, Math.min(4096, Math.floor(Number(($('#pl-maxconns') && $('#pl-maxconns').value) || 256))));
          const res = await apiFetch('/api/v1/proxy-pools', {
            method: 'POST',
            json: {
              name: (($('#pl-name') && $('#pl-name').value) || '').trim(),
              listen_addr: bindAddr,
              members,
              strategy: ($('#pl-strat') && $('#pl-strat').value) || 'lowest_rtt',
              rules,
              username: ($('#pl-user') && $('#pl-user').value) || '',
              password: genPw ? '' : (($('#pl-pass') && $('#pl-pass').value) || ''),
              generate_password: genPw,
              max_conns: maxConns,
              bandwidth_limit_bps: kbps * 1024,
              auto_restore: !!($('#pl-auto') && $('#pl-auto').checked)
            }
          });
          const pool = res.pool || {};
          toast('多节点代理池已创建：' + (pool.listen_addr || ''));
          if (seq === modalReqSeq) {
            if (res.generated_password_once) {
              openModal({
                type: 'info',
                title: '代理池已创建（密码仅展示本次）',
                text: '入口地址：' + pool.listen_addr + '（同端口自动兼容 SOCKS5 与 HTTP CONNECT，按策略动态调度至 ' + (pool.members || []).length + ' 个成员节点）。请立即保存密码：',
                secretBlock: 'username: ' + (pool.username || 'ut') + '\npassword: ' + res.generated_password_once,
                code: '# SOCKS5（请替换 <PASSWORD>）：\ncurl --socks5-hostname ' + (pool.username || 'ut') + ':<PASSWORD>@' + pool.listen_addr + ' https://internal.example/\n\n# HTTP CONNECT：\ncurl -x http://' + (pool.username || 'ut') + ':<PASSWORD>@' + pool.listen_addr + ' https://internal.example/'
              });
            } else {
              closeModal();
            }
          }
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'stop-pool') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/proxy-pools/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已停止代理池');
          await refreshAll(false);
        });
      }
      else if (k === 'open-tun-modal') {
        openModal({ type: 'create_tun', nameDraft: '', cidrDraft: '10.254.0.1/24', mtuDraft: 1500 });
      }
      else if (k === 'tun-submit') {
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/tun', {
            method: 'POST',
            json: {
              name: (($('#tn-name') && $('#tn-name').value) || '').trim(),
              cidr: (($('#tn-cidr') && $('#tn-cidr').value) || '10.254.0.1/24').trim(),
              mtu: Number(($('#tn-mtu') && $('#tn-mtu').value) || 1500)
            }
          });
          toast('TUN 虚拟网卡已创建：' + (res.name || ''));
          if (seq === modalReqSeq) closeModal();
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'stop-tun') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/tun/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已销毁 TUN 虚拟网卡');
          await refreshAll(false);
        });
      }
      else if (k === 'open-tun-route-modal') {
        openModal({ type: 'tun_route', ifaceName: v, cidrDraft: '' });
      }
      else if (k === 'tun-route-submit') {
        const cidr = (($('#tr-cidr') && $('#tr-cidr').value) || '').trim();
        const rawTarget = ($('#tr-target') && $('#tr-target').value) || '';
        if (!cidr) { shakeEl($('#tr-cidr')); toast('请填写目标内网 CIDR'); return; }
        const body = rawTarget.startsWith('pool:')
          ? { cidr, kind: 'pool', pool_id: rawTarget.slice(5) }
          : { cidr, kind: 'node', node_uuid: rawTarget.slice(5) };
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          await apiFetch('/api/v1/tun/' + encodeURIComponent(mRef.ifaceName) + '/routes', {
            method: 'POST',
            json: body
          });
          toast('已添加子网路由：' + cidr);
          if (seq === modalReqSeq) closeModal();
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'del-tun-route') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/tun/' + encodeURIComponent(v) + '/routes/' + encodeURIComponent(v2), { method: 'DELETE' });
          toast('已删除子网路由');
          await refreshAll(false);
        });
      }
      else if (k === 'open-socks-modal') {
        const firstFree = st.nodes.find((n) => !st.tunnels.some((t) => t.node_id === n.id && t.kind === 'socks'));
        if (!firstFree) { toast('所有在线节点均已开启代理，可直接管理现有代理'); return; }
        const selFree = st.selectedId && st.nodes.some((n) => n.id === st.selectedId) && !st.tunnels.some((t) => t.node_id === st.selectedId && t.kind === 'socks');
        openModal({ type: 'socks', nodeId: selFree ? st.selectedId : firstFree.id, autoPort: true, genPw: true, ttl: 0, auto: true });
      }
      else if (k === 'sk-portmode') {
        captureSegRect('sk-portmode');
        if ($('#sk-bind')) st.modal.bindDraft = $('#sk-bind').value;
        if ($('#sk-auto')) st.modal.auto = $('#sk-auto').checked;
        st.modal.autoPort = (v === 'auto');
        if (!st.modal.autoPort && st.modal.bindDraft === undefined) st.modal.bindDraft = '127.0.0.1:10808';
        renderModalLayer({ animateBody: false, segKey: 'sk-portmode', focusSel: '[data-act="sk-portmode:' + v + '"]' });
      }
      else if (k === 'sk-submit') {
        const selEl = $('#sk-node');
        const nodeId = selEl ? selEl.value : st.modal.nodeId;
        const isSocksBusy = !!(nodeId && st.tunnels.some((t) => t.node_id === nodeId && t.kind === 'socks'));
        if (!isNodeOnline(nodeId) || nodeId !== st.modal.nodeId || isSocksBusy) {
          toast(isSocksBusy ? '该节点已开启代理，请重新选择其他空闲节点' : '目标节点已离线或未选定，请重新选择在线节点');
          renderModalLayer({ animateBody: false });
          return;
        }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const ttl = Number(($('#sk-ttl') && $('#sk-ttl').value) || 0);
          const genPw = !!($('#sk-gen') && $('#sk-gen').checked);
          const bindAddr = mRef.autoPort !== false ? '127.0.0.1:0' : (($('#sk-bind') && $('#sk-bind').value.trim()) || '127.0.0.1:0');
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
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-map-modal') { openModal({ type: 'map', nodeId: v, kind: 'forward', autoPort: true, fwdSrc: '127.0.0.1:8080', fwdDst: '', bwdSrc: '', bwdDst: '', ttl: 0, auto: true }); }
      else if (k === 'mm-portmode') {
        captureSegRect('mm-portmode');
        if ($('#mm-src')) st.modal.fwdSrc = $('#mm-src').value;
        if ($('#mm-dst')) st.modal.fwdDst = $('#mm-dst').value;
        if ($('#mm-auto')) st.modal.auto = $('#mm-auto').checked;
        st.modal.autoPort = (v === 'auto');
        renderModalLayer({ animateBody: false, segKey: 'mm-portmode', focusSel: '[data-act="mm-portmode:' + v + '"]' });
      }
      else if (k === 'mm-kind') {
        if (st.modal.kind === v) return;
        captureSegRect('mm-kind');
        if (st.modal.kind === 'forward') {
          if ($('#mm-src')) st.modal.fwdSrc = $('#mm-src').value;
          if ($('#mm-dst')) st.modal.fwdDst = $('#mm-dst').value;
        } else {
          if ($('#mm-src')) st.modal.bwdSrc = $('#mm-src').value;
          if ($('#mm-dst')) st.modal.bwdDst = $('#mm-dst').value;
        }
        if ($('#mm-auto')) st.modal.auto = $('#mm-auto').checked;
        st.modal.kind = v;
        renderModalLayer({ animateBody: true, segKey: 'mm-kind', focusSel: '[data-act="mm-kind:' + v + '"]' });
      }
      else if (k === 'mm-submit') {
        const selEl = $('#mm-node');
        const nodeId = selEl ? selEl.value : st.modal.nodeId;
        if (!isNodeOnline(nodeId) || nodeId !== st.modal.nodeId) {
          toast('目标节点已离线或未选定，请重新选择在线节点');
          renderModalLayer({ animateBody: false });
          return;
        }
        const srcEl = $('#mm-src');
        const dstEl = $('#mm-dst');
        const src = (st.modal.kind === 'forward' && st.modal.autoPort !== false)
          ? '127.0.0.1:0'
          : ((srcEl && srcEl.value.trim()) || '');
        const dst = (dstEl && dstEl.value.trim()) || '';
        if (!src) { shakeEl(srcEl); toast(st.modal.kind === 'forward' ? '请填写控制端监听地址' : '请填写节点侧监听端口'); return; }
        if (!dst) { shakeEl(dstEl); toast(st.modal.kind === 'forward' ? '请填写节点内网目标地址' : '请填写控制端目标地址'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const ttl = Number(($('#mm-ttl') && $('#mm-ttl').value) || 0);
          const auto = ttl > 0 ? false : !!($('#mm-auto') && $('#mm-auto').checked);
          if (mRef.kind === 'forward') {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/forwards', { method: 'POST', json: { local_bind: src, remote_addr: dst, auto_restore: auto, ttl_secs: ttl > 0 ? ttl : null } });
          } else {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nodeId) + '/backwards', { method: 'POST', json: { rport: src, lport: dst, auto_restore: auto, ttl_secs: ttl > 0 ? ttl : null } });
          }
          if (seq === modalReqSeq) closeModal();
          toast('端口映射已创建');
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'stop-socks') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/socks', { method: 'DELETE' });
          toast('已停止 SOCKS5 / HTTP 代理');
          await refreshAll(false);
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
          await refreshAll(false);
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
          await refreshAll(false);
        });
      }
      else if (k === 'toggle-auto') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/desired-tunnels/' + encodeURIComponent(v), { method: 'PATCH', json: { auto_restore: v2 === '1' } });
          toast(v2 === '1' ? '已设为常驻（重启自动恢复）' : '已改为仅本次会话');
          await refreshAll(false);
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
      else if (k === 'open-cascade') { openModal({ type: 'cascade', nodeId: v, mode: 'listen', listenMethod: 0, listenAddr: '', connectAddr: '', sshAddr: '', sshPort: '', sshUser: '', auto: true, done: false, fromGuide: false, childTls: false, childOs: st.lastBootstrapOs === 'windows' ? 'ps' : 'posix' }); }
      else if (k === 'open-cascade-guide') {
        const rules = (st.snapshot && st.snapshot.desired_cascades) || [];
        const rule = rules.find((c) => c.id === v);
        if (!rule) { toast('未找到该级联规则，请刷新后重试'); return; }
        openModal({
          type: 'cascade',
          nodeId: rule.node_uuid,
          mode: rule.kind === 'connect' ? 'connect' : 'listen',
          listenMethod: 0,
          listenAddr: rule.kind === 'listen' ? rule.addr : '',
          connectAddr: rule.kind === 'connect' ? rule.addr : '',
          auto: !!rule.auto_restore,
          done: true,
          fromGuide: true,
          childTls: false,
          childOs: st.lastBootstrapOs === 'windows' ? 'ps' : 'posix'
        });
      }
      else if (k === 'cas-back') {
        st.modal.done = false;
        st.modal.childCert = null;
        st.modal.childPasteSh = '';
        st.modal.childPastePs = '';
        st.modal.childDelivered = false;
        renderModalLayer({ animateBody: true, focusSel: '#cas-addr' });
      }
      else if (k === 'cas-os') {
        if (st.modal.childOs === v) return;
        captureSegRect('cas-os');
        st.modal.childOs = v === 'ps' ? 'ps' : 'posix';
        const g = $('#cas-connect-guide');
        if (g) st.modal.connectGuideOpen = g.open;
        renderModalLayer({ animateBody: false, segKey: 'cas-os', focusSel: '[data-act="cas-os:' + st.modal.childOs + '"]' });
      }
      else if (k === 'cas-pick-ip') {
        const picked = el.dataset.ip || '';
        if (!picked) return;
        st.modal.childTarget = picked;
        st.modal.childCert = null;
        st.modal.childPasteSh = '';
        st.modal.childPastePs = '';
        st.modal.childDelivered = false;
        const g = $('#cas-connect-guide');
        if (g) st.modal.connectGuideOpen = g.open;
        renderModalLayer({ animateBody: false, focusSel: '#cas-child-target' });
      }
      else if (k === 'cas-push-bin') {
        const mRef = st.modal;
        const plat = ($('#cas-push-plat') && $('#cas-push-plat').value) || mRef.pushPlat || ((st.nodeBins[0] && st.nodeBins[0].platform) || '');
        const rpath = ($('#cas-push-path') && $('#cas-push-path').value.trim()) || (mRef.pushPath || '').trim();
        if (!plat) { toast('服务端尚未托管任何节点程序'); return; }
        mRef.pushPlat = plat;
        mRef.pushPath = rpath;
        mRef.pushBinOpen = true;
        mRef.pushBusy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(mRef.nodeId) + '/push-binary', {
            method: 'POST',
            json: { platform: plat, remote_path: rpath }
          });
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.lastPushJob = res.id || 'ok';
            mRef.pushBusy = false;
            renderModalLayer({ animateBody: false });
          }
          toast('已开始向节点推送 undertow-node (' + plat + ')');
          await refreshAll(false);
        }, () => { mRef.pushBusy = false; renderModalLayer({ animateBody: false }); });
      }
      else if (k === 'cas-issue-cert') {
        const pubEl = $('#cas-child-pub');
        const pubVal = (pubEl && pubEl.value.trim()) || (st.modal.childPub || '').trim();
        if (!pubVal) { shakeEl(pubEl); toast('请粘贴目标终端输出的 64 位公钥'); return; }
        const targetEl = $('#cas-child-target');
        const isPassive = st.modal.mode === 'connect';
        const targetAddr = (targetEl && targetEl.value.trim()) || (st.modal.childTarget || '').trim();
        if (!targetAddr || targetAddr.includes('<')) {
          shakeEl(targetEl);
          toast(isPassive ? '请填写下级被动监听地址（如 0.0.0.0:9009）' : '请将连接地址中的占位符改为下级可达的父节点 IP:端口');
          return;
        }
        const g = $('#cas-connect-guide');
        if (g) st.modal.connectGuideOpen = true;
        const mRef = st.modal;
        mRef.childPub = pubVal;
        mRef.childTarget = targetAddr;
        mRef.certBusy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const payload = {
            node_pubkey: pubVal,
            ttl_secs: 2592000,
            scopes: ['relay'],
            scene: 'raw',
            tls_enable: !!mRef.childTls
          };
          if (isPassive) payload.listen_addr = targetAddr;
          else payload.connect_addr = targetAddr;
          const res = await apiFetch('/api/v1/fleet/issue-cert', { method: 'POST', json: payload });
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.childCert = res;
            mRef.childPasteSh = '';
            mRef.childPastePs = '';
            mRef.childDelivered = false;
            mRef.certBusy = false;
            renderModalLayer({ animateBody: true, focusSel: '[data-act="cas-copy-paste"]' });
          }
          toast('下级 V3 证书与配置已签发');
        }, () => { mRef.certBusy = false; renderModalLayer({ animateBody: false }); });
      }
      else if (k === 'cas-copy-paste') {
        const mRef = st.modal;
        const osKey = mRef.childOs === 'ps' ? 'ps' : 'posix';
        const existing = osKey === 'ps' ? mRef.childPastePs : mRef.childPasteSh;
        if (existing) {
          await copyText(existing, el);
          return;
        }
        if (!mRef.childCert || !mRef.childCert.bundle_delivery_id || !mRef.childCert.config_delivery_id) {
          toast('请先签发下级证书包');
          return;
        }
        const g = $('#cas-connect-guide');
        if (g) mRef.connectGuideOpen = true;
        mRef.pasteBusy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const [bRes, cRes] = await Promise.all([
            fetch('/api/v1/deliveries/' + encodeURIComponent(mRef.childCert.bundle_delivery_id), { credentials: 'same-origin' }),
            fetch('/api/v1/deliveries/' + encodeURIComponent(mRef.childCert.config_delivery_id), { credentials: 'same-origin' })
          ]);
          if (!bRes.ok || !cRes.ok) {
            throw new Error('单次交付已被下载或已过期，请点击「重新签发」生成新凭证');
          }
          const bTxt = (await bRes.text()).trim();
          const cTxt = (await cRes.text()).trim();
          const bName = String(mRef.childCert.bundle_filename || 'node.bundle').replace(/[^a-zA-Z0-9._-]/g, '');
          const mark = '__UNDERTOW_EOF__';
          if (bTxt.includes(mark) || cTxt.includes(mark) || bTxt.includes("'@") || cTxt.includes("'@")) {
            throw new Error('凭证内容含保留分隔符，请直接下载文件部署');
          }
          const shCmd = [
            '(umask 077',
            `cat <<'${mark}' > ${bName}`,
            bTxt,
            mark,
            `cat <<'${mark}' > node.toml`,
            cTxt,
            mark,
            `chmod 600 node.id ${bName} node.toml`,
            'undertow-node --daemon)'
          ].join('\n');
          const psCmd = [
            `$b = @'\n${bTxt}\n'@`,
            `$c = @'\n${cTxt}\n'@`,
            `Set-Content -Encoding Ascii -Path .\\${bName} -Value $b`,
            `Set-Content -Encoding Ascii -Path .\\node.toml -Value $c`,
            `icacls .\\${bName} /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null`,
            `icacls .\\node.toml /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null`,
            `.\\undertow-node.exe --daemon`
          ].join('\n');
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.childPasteSh = shCmd;
            mRef.childPastePs = psCmd;
            mRef.childDelivered = true;
            mRef.pasteBusy = false;
            const outCmd = osKey === 'ps' ? psCmd : shCmd;
            await copyText(outCmd);
            renderModalLayer({ animateBody: true, focusSel: '[data-act="cas-copy-paste"]' });
          }
        }, () => { mRef.pasteBusy = false; renderModalLayer({ animateBody: false }); });
      }
      else if (k === 'cas-mode') {
        if (st.modal.mode === v) return;
        captureSegRect('cas-mode');
        if ($('#cas-auto')) st.modal.auto = $('#cas-auto').checked;
        if (st.modal.mode === 'listen') {
          if ($('#cas-method')) st.modal.listenMethod = Number($('#cas-method').value || 0);
          if ($('#cas-addr')) st.modal.listenAddr = $('#cas-addr').value;
        } else if (st.modal.mode === 'connect') {
          if ($('#cas-addr')) st.modal.connectAddr = $('#cas-addr').value;
        } else {
          if ($('#cas-ssh')) st.modal.sshAddr = $('#cas-ssh').value;
          if ($('#cas-port')) st.modal.sshPort = $('#cas-port').value;
          if ($('#cas-user')) st.modal.sshUser = $('#cas-user').value;
        }
        st.modal.mode = v;
        st.modal.childTarget = undefined;
        st.modal.childCert = null;
        st.modal.childPasteSh = '';
        st.modal.childPastePs = '';
        st.modal.childDelivered = false;
        renderModalLayer({ animateBody: true, segKey: 'cas-mode', focusSel: '[data-act="cas-mode:' + v + '"]' });
      }
      else if (k === 'cas-submit') {
        if (!isNodeOnline(st.modal.nodeId)) {
          toast('目标节点已离线，无法执行级联操作');
          renderModalLayer({ animateBody: false });
          return;
        }
        if (st.modal.mode === 'sshtunnel') {
          if (!$('#cas-ssh').value.trim()) { shakeEl($('#cas-ssh')); toast('请填写 SSH 跳板地址'); return; }
          if (!$('#cas-port').value.trim()) { shakeEl($('#cas-port')); toast('请填写目标被动节点端口'); return; }
          if (!$('#cas-user').value.trim()) { shakeEl($('#cas-user')); toast('请填写 SSH 用户名'); return; }
        } else if (!$('#cas-addr').value.trim()) {
          shakeEl($('#cas-addr'));
          toast(st.modal.mode === 'listen' ? '请填写监听地址' : '请填写被动节点地址');
          return;
        }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const nid = encodeURIComponent(mRef.nodeId);
          const autoRestore = $('#cas-auto') ? !!$('#cas-auto').checked : (mRef.auto !== false);
          const addrVal = ($('#cas-addr') && $('#cas-addr').value.trim()) || '';
          if (mRef.mode === 'listen') {
            const method = Number(($('#cas-method') && $('#cas-method').value) || 0);
            await apiFetch('/api/v1/nodes/' + nid + '/listen', { method: 'POST', json: { method, addr: addrVal, auto_restore: method === 0 && autoRestore } });
            if (seq === modalReqSeq && st.modal === mRef) {
              mRef.listenAddr = addrVal;
              mRef.listenMethod = method;
              mRef.auto = autoRestore;
              mRef.done = true;
              mRef.busy = false;
              mRef.childTarget = undefined;
              mRef.childCert = null;
              mRef.childPasteSh = '';
              mRef.childPastePs = '';
              mRef.childDelivered = false;
              renderModalLayer({ animateBody: true, focusSel: '#cas-child-pub' });
            }
            toast('监听已开启，请按指引启动下级节点');
            await refreshAll(false);
            return;
          } else if (mRef.mode === 'connect') {
            await apiFetch('/api/v1/nodes/' + nid + '/connect', { method: 'POST', json: { addr: addrVal, auto_restore: autoRestore } });
          } else {
            await apiFetch('/api/v1/nodes/' + nid + '/sshtunnel', { method: 'POST', json: { ssh_addr: $('#cas-ssh').value.trim(), agent_port: $('#cas-port').value.trim(), username: $('#cas-user').value.trim(), password: $('#cas-pass').value } });
          }
          if (seq === modalReqSeq) closeModal();
          toast('级联指令已执行');
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'del-cascade') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/desired-cascades/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已移除常驻级联规则');
          await refreshAll(false);
        });
      }
      else if (k === 'open-add-listener') { openModal({ type: 'add_listener', proto: 'wss', bindDraft: '127.0.0.1:9443', bindUserEdited: false, auto: true }); }
      else if (k === 'ls-scope') {
        captureSegRect('ls-scope');
        if ($('#ls-auto')) st.modal.auto = $('#ls-auto').checked;
        if ($('#ls-name')) st.modal.nameDraft = $('#ls-name').value;
        if ($('#ls-wspath')) st.modal.wsPathDraft = $('#ls-wspath').value;
        if ($('#ls-domain')) st.modal.domainDraft = $('#ls-domain').value;
        const cur = ($('#ls-bind') && $('#ls-bind').value.trim()) || st.modal.bindDraft || '127.0.0.1:9443';
        const portMatch = cur.match(/:(\d+)$/);
        const p = portMatch ? portMatch[1] : (st.modal.proto === 'raw' ? '9000' : st.modal.proto === 'quic' ? '8443' : '9443');
        st.modal.bindDraft = (v === 'all' ? '0.0.0.0:' : '127.0.0.1:') + p;
        st.modal.bindUserEdited = true;
        renderModalLayer({ animateBody: false, segKey: 'ls-scope', focusSel: '[data-act="ls-scope:' + v + '"]' });
      }
      else if (k === 'ls-submit') {
        const bindEl = $('#ls-bind');
        const bindVal = (bindEl && bindEl.value.trim()) || '';
        if (!bindVal) { shakeEl(bindEl); toast('请填写监听地址 (ip:port)'); return; }
        const rawP = ($('#ls-proto') && $('#ls-proto').value) || 'raw';
        const protocol = rawP === 'raw_tls' ? 'raw' : rawP;
        const tls_enable = rawP === 'raw_tls' || rawP === 'wss' || rawP === 'grpcs' || rawP === 'quic';
        const covertOn = (protocol === 'ws' || protocol === 'wss') && !!($('#ls-covert') && $('#ls-covert').checked);
        let wire_profile = null;
        if (covertOn) {
          const domEl = $('#ls-domain');
          const domVal = (domEl && domEl.value.trim()) || '';
          if (!domVal) { shakeEl(domEl); toast('隐蔽伪装监听必须填写绑定域名 Host'); return; }
          const pathVal = (($('#ls-wspath') && $('#ls-wspath').value.trim()) || '/api/v2/events');
          const authKind = ($('#ls-covert-auth') && $('#ls-covert-auth').value) || 'cookie';
          const authName = ($('#ls-covert-authname') && $('#ls-covert-authname').value.trim()) || '';
          const decoyKind = ($('#ls-covert-decoy') && $('#ls-covert-decoy').value) || 'static';
          const decoyVal = ($('#ls-covert-decoyval') && $('#ls-covert-decoyval').value.trim()) || '';
          if (decoyKind === 'proxy' && !decoyVal) {
            shakeEl($('#ls-covert-decoyval'));
            toast('反向代理伪装需填写真实上游地址 (host:port)');
            return;
          }
          const padOn = !!($('#ls-covert-pad') && $('#ls-covert-pad').checked);
          wire_profile = {
            name: (($('#ls-name') && $('#ls-name').value.trim()) || 'web-covert'),
            mode: 'ws',
            host: domVal,
            path: pathVal,
            auth_kind: authKind,
            auth_name: authKind === 'cookie' ? (authName || 'ut_sid') : null,
            subprotocol_value: authKind === 'subprotocol' ? (authName || 'graphql-ws') : null,
            decoy: decoyKind === 'proxy'
              ? { kind: 'proxy', upstream: decoyVal, root: null }
              : { kind: 'static', upstream: null, root: decoyVal || null },
            padding: padOn
              ? { buckets: [256, 1024, 4096], max_pad: 512, jitter_ms: 5 }
              : { buckets: [], max_pad: 0, jitter_ms: 0 },
            tls_webpki: false,
            ticket_ttl_secs: 60
          };
        }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/listeners', {
            method: 'POST',
            json: {
              name: ($('#ls-name') && $('#ls-name').value.trim()) || '',
              bind_addr: bindVal,
              protocol,
              tls_enable,
              ws_path: ($('#ls-wspath') && $('#ls-wspath').value.trim()) || null,
              domain: ($('#ls-domain') && $('#ls-domain').value.trim()) || '',
              wire_profile,
              auto_restore: !!($('#ls-auto') && $('#ls-auto').checked)
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('监听已开启：' + res.local_addr + ' (' + res.protocol.toUpperCase() + (res.wire_profile ? ' · 隐蔽伪装' : '') + ')');
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'del-listener') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/listeners/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已停止该监听端口');
          await refreshAll(false);
        });
      }
      else if (k === 'open-add-dial') { openModal({ type: 'add_dial', proto: 'raw', auto: true }); }
      else if (k === 'dl-submit') {
        const targetEl = $('#dl-target');
        const targetVal = (targetEl && targetEl.value.trim()) || '';
        if (!targetVal) { shakeEl(targetEl); toast('请填写被动节点地址 (ip:port)'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const rawP = ($('#dl-proto') && $('#dl-proto').value) || 'raw';
          const protocol = rawP === 'raw_tls' ? 'raw' : rawP;
          const tls_enable = rawP === 'raw_tls' || rawP === 'wss' || rawP === 'grpcs' || rawP === 'quic';
          await apiFetch('/api/v1/dials', {
            method: 'POST',
            json: {
              target_addr: targetVal,
              protocol,
              tls_enable,
              auto_restore: !!($('#dl-auto') && $('#dl-auto').checked)
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('已发起主动外连');
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'del-dial') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/dials/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已断开该主动外连');
          await refreshAll(false);
        });
      }
      else if (k === 'open-acl-modal') {
        const acl = (st.snapshot && st.snapshot.proxy_acl) || {};
        openModal({ type: 'acl', acl, aclEnabled: true, aclVersion: acl.version || null });
      }
      else if (k === 'acl-submit') {
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const splitLines = (s) => (s || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
          await apiFetch('/api/v1/proxy-acl', {
            method: 'PUT',
            json: {
              expected_version: mRef.aclVersion || null,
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
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-issue-cert') { openModal({ type: 'issue_cert', result: null, ttl: '2592000' }); }
      else if (k === 'ic-submit') {
        const pubEl = $('#ic-pub');
        const pubVal = (pubEl && pubEl.value.trim()) || '';
        if (!pubVal) { shakeEl(pubEl); toast('请粘贴 64 位节点公钥'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const ttlRaw = ($('#ic-ttl') && $('#ic-ttl').value.trim()) || '';
          const res = await apiFetch('/api/v1/fleet/issue-cert', {
            method: 'POST',
            json: {
              node_pubkey: pubVal,
              ttl_secs: ttlRaw ? Number(ttlRaw) : null,
              scopes: ['relay']
            }
          });
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.result = res;
            mRef.busy = false;
            renderModalLayer({ animateBody: true, focusSel: '[data-one-time-dl]' });
          }
          toast('证书包已签发');
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'export-snapshot') {
        const trigRef = captureFocusRef();
        await withBusy(el, async () => {
          const seq = ++modalReqSeq;
          const res = await apiFetch('/api/v1/fleet/snapshot/export', { method: 'POST' });
          if (seq === modalReqSeq && !st.terminal) openModal({ type: 'export_snapshot', result: res }, trigRef);
        });
      }
      else if (k === 'open-onboard') {
        const listeners = (st.snapshot && st.snapshot.listeners) || [];
        const hasWs = listeners.some((l) => l.protocol === 'ws' || l.protocol === 'wss');
        const hasGrpc = listeners.some((l) => l.protocol === 'grpc' || l.protocol === 'grpcs');
        openModal({
          type: 'onboard',
          mode: 'direct',
          cdnProto: (!hasWs && hasGrpc) ? 'grpcs' : 'ws',
          result: null,
          bootstrap: null,
          bsOs: st.lastBootstrapOs || 'linux',
          bsRun: st.lastBootstrapRun || 'daemon',
          binUrlDraft: st.lastBinUrl || '',
          listenerId: listeners[0] ? listeners[0].id : '__manual__',
          scene: 'raw',
          ttl: '600'
        });
      }
      else if (k === 'ob-os') {
        if (!st.modal || st.modal.type !== 'onboard' || st.modal.bsOs === v) return;
        captureSegRect('ob-os');
        st.modal.bsOs = v;
        st.lastBootstrapOs = v;
        renderModalLayer({ animateBody: false, segKey: 'ob-os', focusSel: '[data-act="ob-os:' + v + '"]' });
      }
      else if (k === 'ob-run') {
        if (!st.modal || st.modal.type !== 'onboard' || st.modal.bsRun === v) return;
        captureSegRect('ob-run');
        st.modal.bsRun = v;
        st.lastBootstrapRun = v;
        renderModalLayer({ animateBody: false, segKey: 'ob-run', focusSel: '[data-act="ob-run:' + v + '"]' });
      }
      else if (k === 'ob-copy-cmd' || k === 'ob-copy-uninst') {
        if (!st.modal || st.modal.type !== 'onboard' || !st.modal.bootstrap) return;
        const osKey = ['linux', 'macos', 'windows'].includes(st.modal.bsOs) ? st.modal.bsOs : 'linux';
        const runKey = st.modal.bsRun === 'service' ? 'service' : 'daemon';
        const text = k === 'ob-copy-uninst'
          ? st.modal.bootstrap[`uninstall_${osKey}`]
          : st.modal.bootstrap[`${osKey}_${runKey}`];
        if (text) await copyText(text, el);
      }
      else if (k === 'ob-mode') {
        if (st.modal.mode === v) return;
        captureSegRect('ob-mode');
        if ($('#ob-ttl')) st.modal.ttl = $('#ob-ttl').value;
        if ($('#ob-backups')) st.modal.backupsDraft = $('#ob-backups').value;
        if ($('#ob-binurl')) st.modal.binUrlDraft = $('#ob-binurl').value;
        if (st.modal.mode === 'cdn') {
          if ($('#ob-addr')) st.modal.cdnAddrDraft = $('#ob-addr').value;
          if ($('#ob-domain')) st.modal.domainDraft = $('#ob-domain').value;
          if ($('#ob-wspath')) st.modal.wsPathDraft = $('#ob-wspath').value;
        } else {
          if ($('#ob-addr')) st.modal.addrDraft = $('#ob-addr').value;
        }
        st.modal.mode = v === 'cdn' ? 'cdn' : 'direct';
        renderModalLayer({ animateBody: true, segKey: 'ob-mode', focusSel: '[data-act="ob-mode:' + st.modal.mode + '"]' });
      }
      else if (k === 'ob-cdn-proto') {
        const nextProto = ['ws', 'wss', 'grpc', 'grpcs'].includes(v) ? v : 'ws';
        if (st.modal.cdnProto === nextProto) return;
        captureSegRect('ob-cdn-proto');
        if ($('#ob-ttl')) st.modal.ttl = $('#ob-ttl').value;
        if ($('#ob-backups')) st.modal.backupsDraft = $('#ob-backups').value;
        if ($('#ob-binurl')) st.modal.binUrlDraft = $('#ob-binurl').value;
        if ($('#ob-domain')) st.modal.domainDraft = $('#ob-domain').value;
        const prevPath = $('#ob-wspath') ? $('#ob-wspath').value.trim() : (st.modal.wsPathDraft || '');
        const wasGrpc = st.modal.cdnProto === 'grpc' || st.modal.cdnProto === 'grpcs';
        const willGrpc = nextProto === 'grpc' || nextProto === 'grpcs';
        if (wasGrpc !== willGrpc && (!prevPath || prevPath === '/api/v1/stream' || prevPath === '/api/v2/events' || prevPath === '/undertow.v1.Tunnel/Stream')) {
          st.modal.wsPathDraft = undefined;
        } else if ($('#ob-wspath')) {
          st.modal.wsPathDraft = $('#ob-wspath').value;
        }
        if ($('#ob-addr')) {
          const cur = $('#ob-addr').value.trim();
          const wantTls = nextProto === 'wss' || nextProto === 'grpcs';
          if (wantTls && cur.endsWith(':80')) st.modal.cdnAddrDraft = cur.slice(0, -3) + ':443';
          else if (!wantTls && cur.endsWith(':443')) st.modal.cdnAddrDraft = cur.slice(0, -4) + ':80';
          else st.modal.cdnAddrDraft = cur;
        }
        st.modal.cdnProto = nextProto;
        renderModalLayer({ animateBody: false, segKey: 'ob-cdn-proto', focusSel: '[data-act="ob-cdn-proto:' + nextProto + '"]' });
      }
      else if (k === 'ob-issue') {
        const mRef = st.modal;
        const isCdn = mRef.mode === 'cdn';
        const addrEl = $('#ob-addr');
        const addrVal = (addrEl && addrEl.value.trim()) || '';
        if (!addrVal) {
          shakeEl(addrEl);
          toast(isCdn ? '请填写 CDN 边缘节点地址 (边缘 IP:端口 或 CNAME:端口)' : '请填写节点连接地址 (host:port)');
          return;
        }
        let domainVal = null;
        let wsPathVal = null;
        let wireProfile = null;
        let pubkeyVal = '';
        if (isCdn) {
          const domEl = $('#ob-domain');
          domainVal = (domEl && domEl.value.trim()) || '';
          if (!domainVal) {
            shakeEl(domEl);
            toast('请填写 CDN 绑定域名（作为 Host / SNI）');
            return;
          }
          const wpEl = $('#ob-wspath');
          const wpRaw = (wpEl && wpEl.value.trim()) || (mRef.wsPathDraft && mRef.wsPathDraft.trim()) || '';
          if (wpRaw) wsPathVal = wpRaw;
          const useCovert = !!($('#ob-covert') && $('#ob-covert').checked);
          if (useCovert) {
            const authKind = ($('#ob-covert-auth') && $('#ob-covert-auth').value) || mRef.covertAuth || 'cookie';
            const authName = ($('#ob-covert-authname') && $('#ob-covert-authname').value.trim()) || '';
            const padOn = !!($('#ob-covert-pad') && $('#ob-covert-pad').checked);
            wireProfile = {
              name: 'web-covert',
              mode: 'ws',
              host: domainVal,
              path: wsPathVal || '/api/v2/events',
              auth_kind: authKind,
              auth_name: authKind === 'cookie' ? (authName || 'ut_sid') : null,
              subprotocol_value: authKind === 'subprotocol' ? (authName || 'graphql-ws') : null,
              decoy: { kind: 'static', upstream: null, root: null },
              padding: padOn
                ? { buckets: [256, 1024, 4096], max_pad: 512, jitter_ms: 5 }
                : { buckets: [], max_pad: 0, jitter_ms: 0 },
              tls_webpki: false,
              ticket_ttl_secs: 60
            };
            pubkeyVal = ($('#ob-pubkey') && $('#ob-pubkey').value.trim()) || '';
          }
        }
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const cdnProtoVal = ['ws', 'wss', 'grpc', 'grpcs'].includes(mRef.cdnProto) ? mRef.cdnProto : 'ws';
          const cdnTls = cdnProtoVal === 'wss' || cdnProtoVal === 'grpcs';
          const backupsEl = $('#ob-backups');
          const backupsRaw = backupsEl ? backupsEl.value : (mRef.backupsDraft || '');
          const backupEndpoints = backupsRaw.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
          const binUrlEl = $('#ob-binurl');
          const binUrlVal = (binUrlEl ? binUrlEl.value : (mRef.binUrlDraft || '')).trim();
          st.lastBinUrl = binUrlVal;
          let res;
          if (isCdn && wireProfile && pubkeyVal) {
            res = await apiFetch('/api/v1/fleet/issue-cert', {
              method: 'POST',
              json: {
                node_pubkey: pubkeyVal,
                ttl_secs: Number(($('#ob-ttl') && $('#ob-ttl').value) || 2592000),
                scopes: ['relay'],
                connect_addr: addrVal,
                connect_endpoints: backupEndpoints,
                scene: cdnProtoVal,
                tls_enable: cdnTls,
                domain: domainVal,
                ws_path: wsPathVal,
                wire_profile: wireProfile,
                bin_url: binUrlVal || null
              }
            });
          } else {
            const payload = isCdn
              ? {
                  listener_id: null,
                  scene: cdnProtoVal,
                  tls_enable: cdnTls,
                  connect_addr: addrVal,
                  connect_endpoints: backupEndpoints,
                  domain: domainVal,
                  ws_path: wsPathVal,
                  wire_profile: wireProfile,
                  bin_url: binUrlVal || null,
                  ttl_secs: Number(($('#ob-ttl') && $('#ob-ttl').value) || 600)
                }
              : {
                  listener_id: (() => {
                    const lidRaw = ($('#ob-listener') && $('#ob-listener').value) || '';
                    return lidRaw && lidRaw !== '__manual__' ? lidRaw : null;
                  })(),
                  scene: ($('#ob-scene') && $('#ob-scene').value) || 'raw',
                  connect_addr: addrVal,
                  connect_endpoints: backupEndpoints,
                  bin_url: binUrlVal || null,
                  ttl_secs: Number(($('#ob-ttl') && $('#ob-ttl').value) || 600)
                };
            res = await apiFetch('/api/v1/fleet/enroll-token', {
              method: 'POST',
              json: payload
            });
          }
          let bootstrapBundle = null;
          if (res && res.bootstrap_delivery_id) {
            try {
              bootstrapBundle = await apiFetch('/api/v1/deliveries/' + encodeURIComponent(res.bootstrap_delivery_id));
            } catch (_) {
              bootstrapBundle = null;
            }
          }
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.result = res;
            mRef.bootstrap = bootstrapBundle;
            mRef.busy = false;
            renderModalLayer({ animateBody: true, focusSel: bootstrapBundle ? '[data-act="ob-copy-cmd"]' : '[data-one-time-dl]' });
          }
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-revoke') {
        const trigRef = captureFocusRef();
        await withBusy(el, async () => {
          const seq = ++modalReqSeq;
          const preview = await apiFetch('/api/v1/nodes/' + encodeURIComponent(v) + '/revocation');
          if (seq === modalReqSeq && !st.terminal) openModal({ type: 'revoke', nodeId: v, preview, report: null, acked: false }, trigRef);
        });
      }
      else if (k === 'rev-confirm') {
        // #03: Derive confirmation & disabled state strictly from acked && preview && !busy, scoped to mRef!
        if (!st.modal || st.modal.type !== 'revoke' || !st.modal.acked || !st.modal.preview || st.modal.busy) return;
        const mRef = st.modal;
        mRef.busy = true;
        const ackEl = $('#rev-ack');
        if (ackEl) ackEl.disabled = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const rep = await apiFetch('/api/v1/nodes/' + encodeURIComponent(mRef.nodeId) + '/revocation', {
            method: 'PUT',
            headers: { 'If-Match': mRef.preview.etag, 'Idempotency-Key': 'rev-' + Date.now() },
            json: { confirmed: true, reason: 'admin_web_revoke' }
          });
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.report = rep;
            mRef.busy = false;
            renderModalLayer({ animateBody: true, focusSel: '[data-act="close-modal"]' });
          }
          await refreshAll(false);
        }, () => {
          mRef.busy = false;
          if (st.modal !== mRef) return; // #03: Never touch a different newly-opened modal's checkbox/button!
          syncModalBusyUI(mRef);
        });
      }
      else if (k === 'open-shutdown') { openModal({ type: 'shutdown', nodeId: v }); }
      else if (k === 'shutdown-confirm') {
        if (!isNodeOnline(st.modal.nodeId)) {
          toast('目标节点已离线');
          renderModalLayer({ animateBody: false });
          return;
        }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/nodes/' + encodeURIComponent(mRef.nodeId) + '/shutdown', { method: 'POST', json: { confirmed: true } });
          if (seq === modalReqSeq) closeModal();
          toast(res.message);
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-term') { openTerminal(v, v2 || 'shell'); }
      else if (k === 'term') {
        if (v === 'send') sendTerminalInput();
        else if (v === 'ctrlc') { sendRawTermBytes('\x03'); const o = $('#term-out'); if (o) o.focus(); }
        else if (v === 'ctrld') { sendRawTermBytes('\x04'); const o = $('#term-out'); if (o) o.focus(); }
        else if (v === 'tab') { sendRawTermBytes('\t'); const o = $('#term-out'); if (o) o.focus(); }
        else if (v === 'mode' && st.terminal) {
          st.terminal.rawMode = st.terminal.rawMode === false;
          renderTermLayer(false);
        }
        else if (v === 'ssh-connect') submitSshConnect();
        else if (v === 'reconnect' && st.terminal) {
          if (st.terminal.kind === 'ssh') {
            st.terminal.awaitingSsh = true;
            st.terminal.error = false;
            st.terminal.phase = 'awaiting_ssh';
            st.terminal.statusMsg = '请重新确认 SSH 登录信息';
            renderTermLayer(true);
          } else {
            st.terminal.error = false;
            st.terminal.phase = 'connecting';
            st.terminal.statusMsg = '正在重新连接远端 Shell…';
            renderTermLayer(true);
            connectTerminalWs(st.terminal.nodeId, 'shell', null);
          }
        }
        else if (v === 'clear' && st.terminal) { st.terminal.output = ''; const o = $('#term-out'); if (o) o.textContent = ''; }
        else if (v === 'close') closeTerminal();
      }
      else if (k === 'clear-done-jobs') {
        (st.jobs || []).forEach((j) => {
          if ((st.fileFilterNode === 'all' || j.node_id === st.fileFilterNode) && h.jobState(j).canClear) {
            st.hiddenDoneJobs[j.id] = true;
          }
        });
        renderFileQueueOnly();
      }
      else if (k === 'jump-maps') { st.mapFilterNode = v; st.mapFilterKind = 'all'; switchTab('mappings'); }
      else if (k === 'jump-files') { st.fileFilterNode = v; switchTab('files'); }
      else if (k === 'map-kind') {
        if (st.mapFilterKind === v) return;
        captureSegRect('map-kind');
        st.mapFilterKind = v;
        renderMain({ segKey: 'map-kind' });
      }
      else if (k === 'map-kind-toggle') {
        captureSegRect('map-kind');
        st.mapFilterKind = st.mapFilterKind === v ? 'all' : v;
        renderMain({ segKey: 'map-kind' });
      }
      else if (k === 'map-node') { st.mapFilterNode = v; renderMain({}); }
      else if (k === 'toggle-allow-guide') { st.showAllowGuide = !st.showAllowGuide; renderMain({}); }
      else if (k === 'file-tab') {
        if (st.fileTab === v) return;
        captureSegRect('file-tab');
        st.fileTab = v;
        renderMain({ segKey: 'file-tab' });
      }
      else if (k === 'file-node') { st.fileFilterNode = v; renderFileQueueOnly(); }
      else if (k === 'do-upload') {
        if (st.fileUploadBusy) return;
        const nid = ($('#ft-node') && $('#ft-node').value) || '';
        const fileIn = $('#ft-file');
        const remEl = $('#ft-remote');
        const remote = remEl.value.trim();
        if (!nid || !isNodeOnline(nid) || nid !== st.fileTargetNode) {
          syncFileTargetSelectInPlace();
          shakeEl($('#ft-node'));
          toast('目标节点已离线或未确认，请重新选择在线节点');
          return;
        }
        if (!fileIn.files.length) { shakeEl(fileIn); toast('请先选择或拖入要上传的文件'); return; }
        if (!remote) { shakeEl(remEl); toast('请填写节点保存路径'); return; }
        const chosen = fileIn.files[0];
        const startVer = fileUploadFormVer;
        st.fileUploadBusy = true;
        syncFileTargetSelectInPlace();
        try {
          await withBusy(el, async () => {
            const fd = new FormData();
            fd.append('remote_path', remote);
            fd.append('file', chosen);
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/upload', { method: 'POST', body: fd });
            // #06: Only clear file input & remote path if form version hasn't changed while uploading!
            if (fileUploadFormVer === startVer) {
              const curIn = $('#ft-file');
              if (curIn) curIn.value = '';
              st.fileUploadRemote = '';
              st.fileUploadAuto = false;
              const curRem = $('#ft-remote');
              if (curRem) curRem.value = '';
            }
            toast('已加入上传队列');
            await refreshAll(false);
          });
        } finally {
          st.fileUploadBusy = false;
          syncFileTargetSelectInPlace();
        }
      }
      else if (k === 'do-download') {
        if (st.fileDownloadBusy) return;
        const nid = ($('#ft-node') && $('#ft-node').value) || '';
        const remEl = $('#ft-dl-remote');
        const remote = remEl.value.trim();
        if (!nid || !isNodeOnline(nid) || nid !== st.fileTargetNode) {
          syncFileTargetSelectInPlace();
          shakeEl($('#ft-node'));
          toast('目标节点已离线或未确认，请重新选择在线节点');
          return;
        }
        if (!remote) { shakeEl(remEl); toast('请填写节点上的文件完整路径'); return; }
        const startVer = fileDownloadFormVer;
        st.fileDownloadBusy = true;
        syncFileTargetSelectInPlace();
        try {
          await withBusy(el, async () => {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/files/download', { method: 'POST', json: { remote_path: remote } });
            if (fileDownloadFormVer === startVer) {
              st.fileDownloadRemote = '';
              const curRem = $('#ft-dl-remote');
              if (curRem) curRem.value = '';
            }
            toast('开始从节点拉取文件');
            await refreshAll(false);
          });
        } finally {
          st.fileDownloadBusy = false;
          syncFileTargetSelectInPlace();
        }
      }
      else if (k === 'do-push-bin') {
        if (st.pushBinBusy) return;
        const nid = ($('#ft-node') && $('#ft-node').value) || '';
        if (!nid || !isNodeOnline(nid) || nid !== st.fileTargetNode) {
          syncFileTargetSelectInPlace();
          shakeEl($('#ft-node'));
          toast('目标节点已离线或未确认，请重新选择在线节点');
          return;
        }
        const plat = ($('#ft-bin-plat') && $('#ft-bin-plat').value) || st.pushBinPlat || ((st.nodeBins[0] && st.nodeBins[0].platform) || '');
        const rpath = ($('#ft-bin-path') && $('#ft-bin-path').value.trim()) || (st.pushBinPath || '').trim();
        if (!plat) { toast('服务端尚未托管节点程序'); return; }
        st.pushBinPlat = plat;
        st.pushBinPath = rpath;
        st.pushBinOpen = true;
        st.pushBinBusy = true;
        try {
          await withBusy(el, async () => {
            await apiFetch('/api/v1/nodes/' + encodeURIComponent(nid) + '/push-binary', {
              method: 'POST',
              json: { platform: plat, remote_path: rpath }
            });
            toast('已开始推送 undertow-node (' + plat + ')');
            await refreshAll(false);
          });
        } finally {
          st.pushBinBusy = false;
          renderMain({});
        }
      }
      else if (k === 'cancel-job') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/jobs/' + encodeURIComponent(v) + '/cancel', { method: 'POST' });
          toast('已发送取消指令');
          await refreshAll(false);
        });
      }
      else if (k === 'allowlist-policy') {
        if (v === '0' && !checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/allowlist/policy', { method: 'PUT', json: { enforced: v === '1' } });
          toast(v === '1' ? '已开启入口动态 IP 加白拦截' : '已关闭入口强制加白');
          await refreshAll(false);
        });
      }
      else if (k === 'allowlist-revoke') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/allowlist/' + encodeURIComponent(parts.slice(1).join(':')), { method: 'DELETE' });
          toast('已撤销该白名单 IP');
          await refreshAll(false);
        });
      }
      else if (k === 'open-restore-grant') { openModal({ type: 'restore_grant', deliveryId: null, ttl: '3600' }); }
      else if (k === 'rg-submit') {
        const uuidEl = $('#rg-uuid');
        const lsEl = $('#rg-listen');
        if (!uuidEl.value.trim()) { shakeEl(uuidEl); toast('请填写节点 UUID'); return; }
        if (!lsEl.value.trim()) { shakeEl(lsEl); toast('请填写授权恢复监听地址'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/fleet/restore-grant', { method: 'POST', json: { node_uuid: uuidEl.value.trim(), listen_addr: lsEl.value.trim(), ttl_secs: Number($('#rg-ttl').value || 3600) } });
          if (seq === modalReqSeq && st.modal === mRef) {
            mRef.deliveryId = res.grant_delivery_id;
            mRef.busy = false;
            renderModalLayer({ animateBody: true, focusSel: '[data-one-time-dl]' });
          }
          toast('恢复授权已签发');
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-snapshot-modal') { openModal({ type: 'snapshot', hex: '', preview: null, previewSha256: '', previewLocalRev: '', snContentSeq: 0, previewSeq: -1, snReading: false, snReadError: '' }); }
      else if (k === 'sn-preview') {
        const mRef = st.modal;
        const hexEl = $('#sn-hex');
        if (hexEl) mRef.hex = hexEl.value;
        await runSnapshotPreview(mRef, mRef.snContentSeq || 0);
      }
      else if (k === 'sn-import') {
        const mRef = st.modal;
        const expectedSeq = mRef.snContentSeq || 0;
        // #07: Strictly require preview version === current content version, not reading, not busy, 0 conflicts!
        if (!mRef.preview || mRef.previewSeq !== expectedSeq || mRef.snReading || mRef.busy || Number(mRef.preview.binding_conflicts || 0) > 0) return;
        const hex = String(mRef.hex || '').trim();
        const opSeq = (mRef.previewReqSeq || 0) + 1;
        mRef.previewReqSeq = opSeq;
        mRef.busy = true;
        syncModalBusyUI(mRef);
        const liveImportBtn = $('#ut-modal-layer [data-act="sn-import"]') || el;
        await withBusy(liveImportBtn, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/fleet/snapshot/import', {
            method: 'POST',
            json: {
              snapshot_hex: hex,
              confirmed: true,
              expected_sha256: mRef.previewSha256 || '',
              expected_local_revision: mRef.previewLocalRev || ''
            }
          });
          if (seq === modalReqSeq && st.modal === mRef && (mRef.snContentSeq || 0) === expectedSeq && mRef.previewReqSeq === opSeq) closeModal();
          toast(res.message);
          await refreshAll(seq === modalReqSeq);
        }, () => {
          if (mRef.previewReqSeq === opSeq) {
            mRef.busy = false;
            syncModalBusyUI(mRef);
          }
        });
      }
      else if (k === 'open-account-modal') {
        openModal({ type: 'proxy_account', genPw: true, expOpt: '0', maxConns: 64, kbpsDraft: 0, quotaMbDraft: 0 });
      }
      else if (k === 'acct-submit') {
        const userEl = $('#ac-user');
        const username = (userEl && userEl.value.trim()) || '';
        const genPw = !!($('#ac-gen') && $('#ac-gen').checked);
        const passEl = $('#ac-pass');
        const password = genPw ? '' : ((passEl && passEl.value) || '');
        if (!username) { shakeEl(userEl); toast('请填写租户用户名'); return; }
        if (!genPw && password.trim().length < 6) { shakeEl(passEl); toast('自定义密码至少需要 6 位有效字符'); return; }
        const splitLines = (s) => (s || '').split(/[\r\n,]+/).map((x) => x.trim()).filter(Boolean);
        const expSecs = Number(($('#ac-exp') && $('#ac-exp').value) || 0);
        const expires_at_ms = expSecs > 0 ? (Date.now() + expSecs * 1000) : null;
        const max_conns = Number(($('#ac-conns') && $('#ac-conns').value) || 64);
        const kbps = Math.max(0, Number(($('#ac-kbps') && $('#ac-kbps').value) || 0));
        const quotaMb = Math.max(0, Number(($('#ac-quota') && $('#ac-quota').value) || 0));
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/proxy-accounts', {
            method: 'POST',
            json: {
              username,
              password,
              generate_password: genPw,
              enabled: true,
              expires_at_ms,
              max_conns,
              bandwidth_limit_bps: Math.round(kbps * 1024),
              quota_bytes: Math.round(quotaMb * 1048576),
              allowed_nodes: splitLines($('#ac-nodes') && $('#ac-nodes').value),
              allowed_cidrs: splitLines($('#ac-cidrs') && $('#ac-cidrs').value),
              note: ($('#ac-note') && $('#ac-note').value.trim()) || ''
            }
          });
          toast('租户账号已创建：' + username);
          if (seq === modalReqSeq) {
            if (res && res.generated_password_once) {
              openModal({
                type: 'info',
                title: '租户账号已创建（密码仅展示本次）',
                text: '该账号可用于所有单节点 SOCKS5/HTTP 代理与多节点代理池。请立即单独保存下方密码，关闭窗口后不再回显明文。',
                secretBlock: 'username: ' + username + '\npassword: ' + res.generated_password_once,
                code: '# SOCKS5 示例（将 <ADDR> 和 <PASSWORD> 替换）：\ncurl --socks5-hostname ' + username + ':<PASSWORD>@<ADDR> https://internal.example/\n\n# HTTP CONNECT 示例：\ncurl -x http://' + username + ':<PASSWORD>@<ADDR> https://internal.example/'
              });
            } else {
              closeModal();
            }
          }
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'acct-toggle') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/proxy-accounts/' + encodeURIComponent(v), { method: 'PATCH', json: { enabled: v2 === '1' } });
          toast(v2 === '1' ? '已启用租户账号' : '已停用租户账号');
          await refreshAll(false);
        });
      }
      else if (k === 'acct-reset') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/proxy-accounts/' + encodeURIComponent(v) + '/reset-usage', { method: 'POST' });
          toast('已清零该租户的累计流量配额');
          await refreshAll(false);
        });
      }
      else if (k === 'acct-del') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/proxy-accounts/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已删除代理租户账号');
          await refreshAll(false);
        });
      }
      else if (k === 'acct-policy') {
        if (v === '0' && !checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/proxy-accounts/policy', { method: 'PUT', json: { require_auth: v === '1' } });
          toast(v === '1' ? '已开启代理全局强制租户认证' : '已取消代理全局强制认证');
          await refreshAll(false);
        });
      }
      else if (k === 'open-op-create') {
        openModal({ type: 'op_create', nameDraft: '', roleDraft: 'operator', withApiKey: false });
      }
      else if (k === 'op-create-submit') {
        const nameEl = $('#op-name');
        const name = (nameEl && nameEl.value.trim()) || '';
        const role = ($('#op-role') && $('#op-role').value) || 'operator';
        const withApiKey = !!($('#op-with-ak') && $('#op-with-ak').checked);
        if (!name) { shakeEl(nameEl); toast('请填写操作员账号名称'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          const res = await apiFetch('/api/v1/operators', {
            method: 'POST',
            json: { name, role, with_api_key: withApiKey }
          });
          toast('操作员已创建：' + res.name);
          if (seq === modalReqSeq) {
            const lines = ['operator: ' + res.name + ' (' + res.role + ')', 'login_token: ' + res.token_once];
            if (res.api_key_once) lines.push('proxy_knock_api_key: ' + res.api_key_once);
            openModal({
              type: 'info',
              title: '操作员已创建（凭据仅展示本次）',
              text: '请立即复制并离线保存下方凭据；服务端仅保留 SHA-256 哈希，关闭窗口后无法再次查看明文。',
              secretBlock: lines.join('\n'),
              code: res.api_key_once
                ? ('# 代理入口加白敲门示例（请替换 <API_KEY>）：\ncurl -X POST ' + window.location.origin + '/api/v1/allowlist/knock -H "Authorization: Bearer <API_KEY>"')
                : ''
            });
          }
          await refreshAll(false);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'open-op-rotate') {
        const item = ((st.operators && st.operators.items) || []).find((o) => o.name === v);
        openModal({
          type: 'op_rotate',
          targetName: v,
          isCurrent: !!(item && item.is_current),
          hasApiKey: !!(item && item.has_api_key),
          rotTok: true,
          rotAk: false
        });
      }
      else if (k === 'op-rotate-submit') {
        const rotTok = !!($('#op-rot-tok') && $('#op-rot-tok').checked);
        const rotAk = !!($('#op-rot-ak') && $('#op-rot-ak').checked);
        if (!rotTok && !rotAk) { toast('请至少勾选一项要轮换的凭据'); return; }
        const mRef = st.modal;
        const willSelfRotate = !!(mRef.isCurrent && rotTok);
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          if (willSelfRotate) {
            suppressAuthRedirect = true;
            clearTimeout(sseTimer);
            clearTimeout(sseMaxWaitTimer);
            sseTimer = null;
            sseMaxWaitTimer = null;
            if (es) { es.close(); es = null; }
          }
          let res;
          try {
            res = await apiFetch('/api/v1/operators/' + encodeURIComponent(mRef.targetName) + '/rotate', {
              method: 'POST',
              json: { rotate_token: rotTok, rotate_api_key: rotAk }
            });
          } catch (err) {
            if (willSelfRotate) {
              suppressAuthRedirect = false;
              connectSse();
            }
            throw err;
          }
          if (res.self_rotated) {
            suppressAuthRedirect = true;
            if (es) { es.close(); es = null; }
          } else if (willSelfRotate) {
            suppressAuthRedirect = false;
            connectSse();
          }
          toast('令牌轮换成功：' + res.name);
          if (seq === modalReqSeq) {
            const lines = ['operator: ' + res.name];
            if (res.token_once) lines.push('new_login_token: ' + res.token_once);
            if (res.api_key_once) lines.push('new_proxy_knock_api_key: ' + res.api_key_once);
            openModal({
              type: 'info',
              title: res.self_rotated ? '当前账号令牌已轮换（请立即保存）' : '令牌轮换成功（仅展示本次）',
              text: res.self_rotated
                ? '你的登录令牌已轮换，旧会话已失效。请立即复制保存上方新令牌，关闭此窗口后将跳转登录页使用新令牌重新登录。'
                : (rotTok ? '旧登录令牌与所有已登录会话已立即失效，请将下方新凭据安全交付对应操作员。' : '新的代理敲门 API Key 已生效，原控制台登录会话未受影响。'),
              secretBlock: lines.join('\n'),
              onCloseRedirect: res.self_rotated ? '/login' : ''
            });
          }
          if (!res.self_rotated) await refreshAll(false);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'op-del') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/operators/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已删除操作员并吊销其全部会话');
          await refreshAll(false);
        });
      }
      else if (k === 'open-webhook-modal') {
        openModal({ type: 'webhook', channel: 'feishu', events: ['node_offline', 'security_alert', 'pool_failover', 'quota_exceeded', 'ha_alert'], cooldown: 30 });
      }
      else if (k === 'wh-submit') {
        const urlEl = $('#wh-url');
        const url = (urlEl && urlEl.value.trim()) || '';
        const channel = ($('#wh-chan') && $('#wh-chan').value) || 'feishu';
        const chatId = ($('#wh-chatid') && $('#wh-chatid').value.trim()) || '';
        const events = $$('.wh-ev-cb').filter((cb) => cb.checked).map((cb) => cb.value);
        if (!url) { shakeEl(urlEl); toast('请填写 HTTPS Webhook 地址'); return; }
        if (channel === 'telegram' && !chatId) { shakeEl($('#wh-chatid')); toast('Telegram 通道必须填写 Chat ID'); return; }
        if (!events.length) { toast('请至少勾选一个告警事件'); return; }
        const mRef = st.modal;
        mRef.busy = true;
        await withBusy(el, async () => {
          const seq = modalReqSeq;
          await apiFetch('/api/v1/webhooks', {
            method: 'POST',
            json: {
              name: ($('#wh-name') && $('#wh-name').value.trim()) || '',
              channel,
              url,
              secret: ($('#wh-secret') && $('#wh-secret').value) || '',
              chat_id: chatId,
              events,
              cooldown_secs: Number(($('#wh-cd') && $('#wh-cd').value) || 30),
              enabled: true
            }
          });
          if (seq === modalReqSeq) closeModal();
          toast('告警 Webhook 已保存');
          await refreshAll(seq === modalReqSeq);
        }, () => { mRef.busy = false; syncModalBusyUI(mRef); });
      }
      else if (k === 'wh-test') {
        await withBusy(el, async () => {
          const res = await apiFetch('/api/v1/webhooks/' + encodeURIComponent(v) + '/test', { method: 'POST' });
          toast(res.ok ? ('测试告警发送成功（HTTP ' + (res.status_code || 200) + '，' + res.latency_ms + 'ms）') : ('测试发送失败：' + (res.error || '未知错误')));
          await refreshAll(false);
        });
      }
      else if (k === 'wh-toggle') {
        await withBusy(el, async () => {
          await apiFetch('/api/v1/webhooks/' + encodeURIComponent(v), { method: 'PATCH', json: { enabled: v2 === '1' } });
          toast(v2 === '1' ? '已启用告警通道' : '已停用告警通道');
          await refreshAll(false);
        });
      }
      else if (k === 'wh-del') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/webhooks/' + encodeURIComponent(v), { method: 'DELETE' });
          toast('已删除告警通道');
          await refreshAll(false);
        });
      }
      else if (k === 'ha-sync-now') {
        await withBusy(el, async () => {
          const res = await apiFetch('/api/v1/ha/sync-now', { method: 'POST' });
          toast(res.already_current ? ('当前已是最新状态 (#' + res.bundle_revision + ')') : ('HA 同步完成：#' + res.bundle_revision));
          await refreshAll(false);
        });
      }
      else if (k === 'ha-promote') {
        if (!checkArmed(act)) return;
        await withBusy(el, async () => {
          await apiFetch('/api/v1/ha/promote', { method: 'POST' });
          toast('热备已提升为主控，正在拉起暂存服务');
          await refreshAll(true);
        });
      }
      else if (k === 'toggle-metrics-cmd') {
        st.showMetricsCmd = !st.showMetricsCmd;
        renderMain({});
      }
      else if (k === 'audit-view') {
        if (st.auditView === v) return;
        captureSegRect('audit-view');
        st.auditView = v;
        renderMain({ segKey: 'audit-view' });
      }
      else if (k === 'audit-pause') { st.auditPaused = !st.auditPaused; renderMain({}); }
    } catch (err) {
      toast(err.message || '操作失败');
    }
  });

  window.addEventListener('blur', () => cancelSplitterDrag(true));
  window.addEventListener('resize', () => {
    if (window.innerWidth <= 1100) cancelSplitterDrag(false);
    if (resizeRaf) return;
    resizeRaf = requestAnimationFrame(() => {
      resizeRaf = 0;
      scheduleWires();
      syncNavInk(false);
      syncSegThumbs(document, null);
    });
  });

  // Periodically refresh live telemetry trend chart while viewing Security tab (P2-9).
  setInterval(async () => {
    if (st.booted && st.tab === 'security' && !isUserInteracting() && !document.hidden && !refreshInFlight && !st.armedAct && !document.querySelector('#ut-main .is-busy')) {
      try {
        const nextTel = await apiFetch('/api/v1/telemetry/series');
        if (nextTel && st.tab === 'security' && !isUserInteracting() && !st.armedAct && !document.querySelector('#ut-main .is-busy')) {
          st.telemetry = nextTel;
          renderMain({});
        }
      } catch (_) {}
    }
  }, 5000);

  initThemeAndDrawer();
  ensureShell();
  refreshAll(true).then(connectSse);
})();
