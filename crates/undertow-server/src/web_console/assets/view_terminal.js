'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.terminal = function (st, h) {
  const esc = h.esc;
  const term = st.terminal;
  if (!term) return '';
  return `<div class="backdrop" data-act="noop">
    <div class="modal wide" role="dialog" aria-modal="true" aria-label="目标锁定交互终端">
      <div class="modal-head">
        <div>
          <h2>目标锁定终端 · ${esc(term.nodeLabel)}</h2>
          <p class="xs">切换拓扑不会改变此终端目标 · 具名 admin · --web-allow-exec · 输入输出不落盘审计</p>
        </div>
        <button class="btn danger-outline sm" data-act="term:close">结束并关闭会话</button>
      </div>
      <div class="modal-body">
        <div class="notice">节点侧 <code>ShellResize</code> 暂未实现真 PTY 缩放，当前为诚实标准行交互，暂不承诺 <code>vim</code>/<code>htop</code> 全屏渲染。</div>
        ${term.statusMsg ? `<div class="notice ${term.error ? 'red' : 'ok'}">${esc(term.statusMsg)}</div>` : ''}
        <div class="term-out" id="term-out">${esc(term.output)}</div>
        <div class="term-in-row">
          <input id="term-in" class="term-in" placeholder="输入命令后按回车发送（如 whoami、id、uname -a）…" ${term.connected ? '' : 'disabled'}>
          <button class="btn primary" data-act="term:send" ${term.connected ? '' : 'disabled'}>发送</button>
        </div>
      </div>
      <div class="modal-foot">
        <span class="xs mr-auto">关闭窗口将立即向节点发送 ShellExit</span>
        <button class="btn danger-outline" data-act="term:close">关闭终端</button>
      </div>
    </div>
  </div>`;
};
