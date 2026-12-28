'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.terminal = function (st, h) {
  const esc = h.esc;
  const term = st.terminal;
  if (!term) return '';
  const isSsh = term.kind === 'ssh';
  const rawMode = term.rawMode !== false;
  const cols = term.cols || 80;
  const rows = term.rows || 24;
  return `<div class="backdrop" data-act="noop">
    <div class="modal wide" role="dialog" aria-modal="true" aria-label="目标锁定交互终端">
      <div class="modal-head">
        <div>
          <h2>${isSsh ? 'SSH 终端' : 'Shell 终端'} · ${esc(term.nodeLabel)}</h2>
          <p class="xs">目标节点已锁定 · ${rawMode ? '实时 PTY 交互（支持 Tab 补全 / Ctrl+C / 彩色输出 / 窗口自适应）' : '行输入模式（回车发送整行，↑/↓ 翻历史）'} · 绝不落盘审计</p>
        </div>
        <button class="btn danger-outline sm" data-act="term:close">关闭并断开</button>
      </div>
      <div class="modal-body">
        ${isSsh && term.awaitingSsh ? `
          <div class="notice">经节点 <b>${esc(term.nodeLabel)}</b> 跳板登录目标 SSH；点击「连接 SSH」后才发起握手，密码仅用于本次认证、绝不落盘。</div>
          <div class="field"><label for="ssh-addr">目标 SSH 地址 (host:port)</label><input id="ssh-addr" class="input mono" value="${esc(term.sshAddr || '')}" placeholder="10.0.0.10:22" autofocus></div>
          <div class="field"><label for="ssh-user">用户名</label><input id="ssh-user" class="input" value="${esc(term.sshUser || '')}" placeholder="root"></div>
          <div class="field"><label for="ssh-pass">密码</label><input id="ssh-pass" class="input" type="password"></div>
          <button class="btn primary" data-act="term:ssh-connect">连接 SSH</button>
        ` : `
          ${term.statusMsg && (!term.connected || term.error) ? `<div class="notice ${term.error ? 'red' : ''}" role="status">${esc(term.statusMsg)}</div>` : ''}
          <div class="term-bar">
            <div class="row wrap gap-xs">
              <button class="btn sm" data-act="term:ctrlc" ${term.connected ? '' : 'disabled'} title="发送中断信号 (SIGINT)">Ctrl+C</button>
              <button class="btn sm" data-act="term:ctrld" ${term.connected ? '' : 'disabled'} title="发送 EOF">Ctrl+D</button>
              <button class="btn sm" data-act="term:tab" ${term.connected ? '' : 'disabled'} title="发送 Tab 补全">Tab</button>
              <button class="btn ghost sm" data-act="term:mode" title="在实时 PTY 击键与整行输入之间切换">${rawMode ? '切行输入' : '切实时 PTY'}</button>
            </div>
            <span class="xs mono" id="term-size-lbl">${esc(cols)}×${esc(rows)}</span>
          </div>
          <div class="term-out${rawMode ? ' is-raw' : ''}" id="term-out" tabindex="0" role="textbox" aria-multiline="true" aria-label="交互式终端屏幕">${h.renderAnsi ? h.renderAnsi(term.output) : esc(term.output)}</div>
          <div class="term-in-row">
            <input id="term-in" class="term-in" placeholder="${rawMode ? '也可在此整行输入或粘贴命令后按 Enter 发送（点击上方黑框直接实时击键）…' : '输入命令后按 Enter 发送（↑ / ↓ 翻历史命令）…'}" ${term.connected ? '' : 'disabled'}>
            <button class="btn primary" data-act="term:send" ${term.connected ? '' : 'disabled'}>发送</button>
          </div>
        `}
      </div>
      <div class="modal-foot">
        <span class="xs mr-auto">${term.connected ? (rawMode ? '点击终端区域直接击键（Tab/Ctrl+C/方向键实时送达）· 活跃会话按 Esc 不会误关窗口' : '↑ / ↓ 翻历史命令 · Enter 发送 · 活跃会话按 Esc 不会误关窗口') : term.phase === 'connecting' ? '正在握手连接中，可点右上角取消' : '会话未连接，按 Esc 或右上角按钮可关闭窗口'}</span>
        ${!term.awaitingSsh && !term.connected && term.phase !== 'connecting' ? `<button class="btn sm" data-act="term:reconnect">${isSsh ? '重新填写 SSH' : '重新连接'}</button>` : ''}
        ${!term.awaitingSsh ? `<button class="btn ghost sm" data-act="term:clear">清屏</button>` : ''}
      </div>
    </div>
  </div>`;
};
