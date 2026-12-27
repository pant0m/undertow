'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.files = function (st, h) {
  const esc = h.esc;
  const jobs = st.jobs || [];
  const meta = st.jobsMeta || { total_count: 0, staging_used_bytes: '0', staging_max_bytes: '1' };
  const canTransfer = h.hasCap('files_transfer');
  const nodes = st.nodes || [];
  const hidden = st.hiddenDoneJobs || {};
  const visibleJobs = jobs.filter((j) => (st.fileFilterNode === 'all' || j.node_id === st.fileFilterNode) && !hidden[j.id]);
  const doneCount = visibleJobs.filter((j) => {
    const tot = Number(j.total_bytes || 0);
    const done = Number(j.done_bytes || 0);
    return (tot > 0 && done >= tot) || j.ready_for_browser_download || /完成|已取消|失败/.test(String(j.stage || ''));
  }).length;
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const isUp = st.fileTab === 'upload';

  return `<div class="bar">
    <div>
      <h1>文件传输</h1>
      <p class="sub mt-xs">经控制端私有暂存区安全中转收发文件；支持拖拽选文件自动填路径，拉取完成后一键保存到本机。</p>
    </div>
    <span class="tag">暂存空间 ${esc(h.fmtBytes(meta.staging_used_bytes))} / ${esc(h.fmtBytes(meta.staging_max_bytes))}</span>
  </div>

  <div class="pipe">
    ${isUp ? `
      <div class="pipe-box"><div class="xs">第 1 步</div><b>本机浏览器</b><div class="xs">拖拽或挑选本地文件</div></div>
      <span>→</span>
      <div class="pipe-box"><div class="xs">第 2 步</div><b>控制端安全暂存</b><div class="xs">0600 隔离 · 定期自动回收</div></div>
      <span>→</span>
      <div class="pipe-box"><div class="xs">第 3 步</div><b>目标节点</b><div class="xs">写入指定的完整路径</div></div>
    ` : `
      <div class="pipe-box"><div class="xs">第 1 步</div><b>目标节点</b><div class="xs">读取指定路径的远端文件</div></div>
      <span>→</span>
      <div class="pipe-box"><div class="xs">第 2 步</div><b>控制端安全暂存</b><div class="xs">0600 隔离 · 定期自动回收</div></div>
      <span>→</span>
      <div class="pipe-box"><div class="xs">第 3 步</div><b>本机浏览器</b><div class="xs">就绪后在右侧点击「保存到本机」</div></div>
    `}
  </div>

  ${!canTransfer ? `<section class="card">
    <div class="card-head"><h2>传输汇总</h2><span class="tag">只读视图</span></div>
    <div class="card-body"><div class="notice">当前身份不可发起传输或查看文件路径。控制端累计记录 <b>${esc(meta.total_count)}</b> 条传输任务。</div></div>
  </section>` : `<div class="two-col">
    <section class="card">
      <div class="card-head">
        <h2>发起传输</h2>
        <div class="seg">
          <button data-act="file-tab:upload" aria-pressed="${isUp}">上传到节点</button>
          <button data-act="file-tab:download" aria-pressed="${!isUp}">从节点下载</button>
        </div>
      </div>
      <div class="card-body stack">
        ${!nodes.length ? '<div class="notice warn">暂无在线节点，请先在「网络拓扑」接入节点。</div>' : `
          <div class="field">
            <label for="ft-node">目标节点</label>
            <select id="ft-node" class="select">
              ${st.fileTargetNode && !byId[st.fileTargetNode] ? `<option value="" selected disabled>原选节点已离线，请重新选择…</option>` : ''}
              ${nodes.map((n) => `<option value="${esc(n.id)}" ${n.id === (st.fileTargetNode || st.selectedId || nodes[0].id) ? 'selected' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</option>`).join('')}
            </select>
          </div>
          ${isUp ? `
            <div class="field">
              <label for="ft-file">选择或拖拽本机文件</label>
              <div id="ft-dropzone" class="dropzone">
                <input id="ft-file" class="input" type="file">
                <span class="xs">可直接把文件拖到此处，选中后自动填充远端文件名</span>
              </div>
            </div>
            <div class="field"><label for="ft-remote">节点保存路径（首次选文件自动填充，手工修改后不再覆盖）</label><input id="ft-remote" class="input mono" value="${esc(st.fileUploadRemote || '')}" placeholder="例如 /tmp/package.tar.gz"></div>
            <button class="btn primary" data-act="do-upload">上传并发送到节点</button>
          ` : `
            <div class="field"><label for="ft-dl-remote">节点文件完整路径</label><input id="ft-dl-remote" class="input mono" value="${esc(st.fileDownloadRemote || '')}" placeholder="例如 /var/log/app.log"></div>
            <p class="xs">文件会先拉取到控制端暂存区，就绪后在右侧点击「保存到本机」。</p>
            <button class="btn primary" data-act="do-download">开始拉取</button>
          `}
        `}
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="row wrap">
          <h2>传输队列 <span class="xs">${visibleJobs.length} 项</span></h2>
          ${st.fileFilterNode !== 'all' ? `<span class="tag blue">节点：${esc(byId[st.fileFilterNode] ? ('#' + byId[st.fileFilterNode].numeric_id + ' ' + byId[st.fileFilterNode].hostname) : st.fileFilterNode)} <button class="btn link sm" data-act="file-node:all">清除</button></span>` : ''}
        </div>
        ${doneCount ? `<button class="btn ghost sm" data-act="clear-done-jobs">清理已完成 (${doneCount})</button>` : ''}
      </div>
      <div>
        ${visibleJobs.length ? visibleJobs.map((j) => {
          const nd = byId[j.node_id];
          const tot = Number(j.total_bytes || 0);
          const done = Number(j.done_bytes || 0);
          const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : (j.ready_for_browser_download ? 100 : 0);
          return `<div class="qitem">
            <div class="bar">
              <div class="row">
                <span class="tag ${j.direction === 'upload' ? 'blue' : 'ok'}">${j.direction === 'upload' ? '上传' : '下载'}</span>
                <div><b>${esc(j.display_name)}</b><div class="xs">${esc(nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : j.node_id)} · ${esc(h.fmtBytes(j.done_bytes))} / ${esc(h.fmtBytes(j.total_bytes))}</div></div>
              </div>
              <span class="tag ${pct >= 100 ? 'ok' : 'blue'}">${esc(j.stage)} · ${pct}%</span>
            </div>
            <progress class="ut-prog ${pct >= 100 ? 'done' : ''}" value="${pct}" max="100"></progress>
            <div class="bar mt-xs">
              <span class="xs">${esc(j.commit_state)} · ${esc(j.browser_receipt)}</span>
              <div class="row gap-sm">
                ${j.ready_for_browser_download ? `<a class="btn primary sm" href="/api/v1/jobs/${esc(j.id)}/download">保存到本机</a>` : ''}
                ${pct < 100 && !j.cancel_requested ? `<button class="btn danger-outline sm" data-act="cancel-job:${esc(j.id)}">取消</button>` : ''}
              </div>
            </div>
          </div>`;
        }).join('') : `<div class="center-cell sub">当前没有传输任务。</div>`}
      </div>
    </section>
  </div>`}`;
};
