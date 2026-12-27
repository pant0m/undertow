'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.files = function (st, h) {
  const esc = h.esc;
  const jobs = st.jobs || [];
  const meta = st.jobsMeta || { total_count: 0, staging_used_bytes: '0', staging_max_bytes: '1' };
  const canTransfer = h.hasCap('files_transfer');
  const nodes = st.nodes || [];
  const filtered = jobs.filter((j) => st.fileFilterNode === 'all' || j.node_id === st.fileFilterNode);
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));

  return `<div class="bar">
    <div>
      <h1>文件传输</h1>
      <p class="sub mt-xs">所有经网页发起的传输都经过控制服务器私有 0700/0600 暂存区，诚实区分传输、前缀校验、最终提交与浏览器接收状态。</p>
    </div>
    <span class="tag">暂存占用 ${esc(h.fmtBytes(meta.staging_used_bytes))} / ${esc(h.fmtBytes(meta.staging_max_bytes))}</span>
  </div>

  <div class="pipe">
    <div class="pipe-box"><div class="xs">第 1 端</div><b>此浏览器所在电脑</b><div class="xs">选择上传或保存下载附件</div></div>
    <span>→</span>
    <div class="pipe-box"><div class="xs">第 2 端 · 私有暂存</div><b>控制服务器暂存区</b><div class="xs">0600 隔离 · 配额与 TTL 回收</div></div>
    <span>→</span>
    <div class="pipe-box"><div class="xs">第 3 端 · 线协议无 ls</div><b>所选目标节点</b><div class="xs">直填远端路径 · .undertow.part</div></div>
  </div>

  ${!canTransfer ? `<section class="card">
    <div class="card-head"><h2>传输汇总（只读视图）</h2><span class="tag">仅展示计数</span></div>
    <div class="card-body"><div class="notice">当前身份不可发起文件传输或查看他人路径。当前控制端共有传输记录 <b>${esc(meta.total_count)}</b> 条。</div></div>
  </section>` : `<div class="two-col">
    <section class="card">
      <div class="card-head">
        <h2>发起传输</h2>
        <div class="seg">
          <button data-act="file-tab:upload" aria-pressed="${st.fileTab === 'upload'}">上传到节点</button>
          <button data-act="file-tab:download" aria-pressed="${st.fileTab === 'download'}">从节点下载</button>
        </div>
      </div>
      <div class="card-body stack">
        ${!nodes.length ? '<div class="notice warn">暂无在线节点，请先接入节点。</div>' : `
          <div class="field">
            <label for="ft-node">目标节点</label>
            <select id="ft-node" class="select">
              ${nodes.map((n) => `<option value="${esc(n.id)}" ${n.id === st.selectedId ? 'selected' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</option>`).join('')}
            </select>
          </div>
          ${st.fileTab === 'upload' ? `
            <div class="field"><label for="ft-file">选择浏览器本地文件</label><input id="ft-file" class="input" type="file"></div>
            <div class="field"><label for="ft-remote">节点远端目标路径（线协议无远端目录树）</label><input id="ft-remote" class="input mono" placeholder="例如 /tmp/package.tar.gz"></div>
            <button class="btn primary" data-act="do-upload">上传至暂存区并下发节点</button>
          ` : `
            <div class="field"><label for="ft-dl-remote">节点远端源路径（线协议无远端目录树）</label><input id="ft-dl-remote" class="input mono" placeholder="输入节点上要拉取的完整路径"></div>
            <div class="notice">文件会先拉取到控制服务器私有暂存区，确认提交后在右侧点击“下载到此电脑”。</div>
            <button class="btn primary" data-act="do-download">拉取到控制服务器暂存区</button>
          `}
        `}
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>传输队列 <span class="xs">${filtered.length} 项</span></h2>
          ${st.fileFilterNode !== 'all' ? `<span class="tag blue">节点：${esc(st.fileFilterNode)} <button class="btn link sm" data-act="file-node:all">清除</button></span>` : ''}
        </div>
      </div>
      <div>
        ${filtered.length ? filtered.map((j) => {
          const nd = byId[j.node_id];
          const tot = Number(j.total_bytes || 0);
          const done = Number(j.done_bytes || 0);
          const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : (j.ready_for_browser_download ? 100 : 0);
          return `<div class="qitem">
            <div class="bar">
              <div class="row">
                <span class="tag ${j.direction === 'upload' ? 'blue' : 'ok'}">${j.direction === 'upload' ? '上传' : '下载'}</span>
                <div><b>${esc(j.display_name)}</b><div class="xs">${esc(nd ? (nd.hostname || nd.id) : j.node_id)} · ${esc(h.fmtBytes(j.done_bytes))} / ${esc(h.fmtBytes(j.total_bytes))}</div></div>
              </div>
              <span class="tag ${pct >= 100 ? 'ok' : 'blue'}">${esc(j.stage)} · ${pct}%</span>
            </div>
            <progress class="ut-prog ${pct >= 100 ? 'done' : ''}" value="${pct}" max="100"></progress>
            <div class="row wrap xs gap-sm">
              <span>前缀校验：<b>${esc(j.prefix_check)}</b></span>
              <span>· 整文件 SHA-256：<b>${esc(j.whole_check)}</b></span>
              <span>· 提交：<b>${esc(j.commit_state)}</b></span>
            </div>
            <div class="bar mt-xs">
              <span class="xs">${esc(j.browser_receipt)}</span>
              <div class="row gap-sm">
                ${j.ready_for_browser_download ? `<a class="btn primary sm" href="/api/v1/jobs/${esc(j.id)}/download">下载到此电脑</a>` : ''}
                ${pct < 100 && !j.cancel_requested ? `<button class="btn danger-outline sm" data-act="cancel-job:${esc(j.id)}">请求取消</button>` : ''}
              </div>
            </div>
          </div>`;
        }).join('') : `<div class="center-cell sub">当前没有传输任务。</div>`}
      </div>
    </section>
  </div>`}`;
};
