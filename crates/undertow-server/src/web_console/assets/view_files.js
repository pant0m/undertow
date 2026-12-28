'use strict';
window.UTViews = window.UTViews || {};

window.UTViews.files = function (st, h) {
  const esc = h.esc;
  const meta = st.jobsMeta || { total_count: 0, staging_used_bytes: '0', staging_max_bytes: '1' };
  const canTransfer = h.hasCap('files_transfer');
  const nodes = st.nodes || [];
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const isUp = st.fileTab === 'upload';
  // #02: Explicitly bind the displayed default target to state so offline transitions never reroute silently!
  if (!st.fileTargetNode && nodes.length) {
    st.fileTargetNode = (st.selectedId && byId[st.selectedId]) ? st.selectedId : nodes[0].id;
  }
  const targetOnline = !!(st.fileTargetNode && byId[st.fileTargetNode]);

  return `<div class="page-head">
    <div>
      <h1>文件传输</h1>
      <p class="sub mt-xs">经控制端 0600 私有暂存区安全中转，支持拖拽上传与一键拉取。</p>
    </div>
    <span class="xs mono">暂存 ${esc(h.fmtBytes(meta.staging_used_bytes))} / ${esc(h.fmtBytes(meta.staging_max_bytes))}</span>
  </div>

  ${!canTransfer ? `<section class="card">
    <div class="card-head"><h2>传输汇总</h2><span class="xs">只读视角</span></div>
    <div class="card-body"><p class="sub">当前身份不可发起传输。控制端累计记录 <b>${esc(meta.total_count)}</b> 条传输任务。</p></div>
  </section>` : `<div class="two-col">
    <section class="card">
      <div class="card-head">
        <h2>发起传输</h2>
        <div class="seg" data-seg="file-tab">
          <button data-act="file-tab:upload" aria-pressed="${isUp}">上传到节点</button>
          <button data-act="file-tab:download" aria-pressed="${!isUp}">从节点下载</button>
        </div>
      </div>
      <div class="card-body stack">
        ${!nodes.length ? `<div class="notice warn">${st.fileTargetNode ? `原目标节点（<code>${esc(st.fileTargetNode)}</code>）已离线，且` : ''}暂无在线节点，请先在「网络拓扑」接入节点。</div>` : `
          <div id="ft-target-warn" class="notice red${targetOnline ? ' is-hidden' : ''}">原目标节点（<code>${esc(st.fileTargetNode)}</code>）已离线，请先重新选择在线节点。</div>
          <div class="field">
            <label for="ft-node">目标节点</label>
            <select id="ft-node" class="select">
              ${!targetOnline ? `<option value="" selected disabled>目标节点（${esc(st.fileTargetNode)}）已离线，请重新选择…</option>` : ''}
              ${nodes.map((n) => `<option value="${esc(n.id)}" ${n.id === st.fileTargetNode ? 'selected' : ''}>#${esc(n.numeric_id)} ${esc(n.hostname || n.id)}</option>`).join('')}
            </select>
          </div>
          ${isUp ? `
            <div class="field">
              <label for="ft-file">本机文件</label>
              <div id="ft-dropzone" class="dropzone">
                <input id="ft-file" class="input" type="file">
                <span class="xs">支持拖拽文件到此处，选中后自动填入远端路径</span>
              </div>
            </div>
            <div class="field"><label for="ft-remote">节点保存路径</label><input id="ft-remote" class="input mono" value="${esc(st.fileUploadRemote || '')}" placeholder="例如 /tmp/package.tar.gz"></div>
            <button class="btn primary${st.fileUploadBusy ? ' is-busy' : ''}" data-act="do-upload" ${(targetOnline && !st.fileUploadBusy) ? '' : 'disabled'}>上传到节点</button>
          ` : `
            <div class="field"><label for="ft-dl-remote">节点文件路径</label><input id="ft-dl-remote" class="input mono" value="${esc(st.fileDownloadRemote || '')}" placeholder="例如 /var/log/app.log"></div>
            <button class="btn primary${st.fileDownloadBusy ? ' is-busy' : ''}" data-act="do-download" ${(targetOnline && !st.fileDownloadBusy) ? '' : 'disabled'}>开始拉取</button>
          `}
          ${(st.nodeBins || []).length ? `<details class="details-box" ${st.pushBinOpen ? 'open' : ''}>
            <summary>从控制端托管库一键推送 undertow-node</summary>
            <div class="details-body">
              <p class="xs">直接从服务端托管目录经加密隧道推送到所选节点，无需经本机中转。</p>
              <div class="field"><label for="ft-bin-plat">节点程序架构</label>
                <select id="ft-bin-plat" class="select">
                  ${st.nodeBins.map((b) => `<option value="${esc(b.platform)}" ${(st.pushBinPlat || st.nodeBins[0].platform) === b.platform ? 'selected' : ''}>${esc(b.platform)} (${esc(h.fmtBytes(b.size_bytes))})</option>`).join('')}
                </select>
              </div>
              <div class="field"><label for="ft-bin-path">节点保存路径（留空自动命名）</label><input id="ft-bin-path" class="input mono" value="${esc(st.pushBinPath || '')}" placeholder="例如 /tmp/undertow-node-linux-amd64"></div>
              <button class="btn sm${st.pushBinBusy ? ' is-busy' : ''}" data-act="do-push-bin" ${(targetOnline && !st.pushBinBusy) ? '' : 'disabled'}>推送到所选节点</button>
            </div>
          </details>` : ''}
        `}
      </div>
    </section>

    <section class="card" id="ut-file-queue">
      ${window.UTViews.fileQueue(st, h)}
    </section>
  </div>`}`;
};

window.UTViews.fileQueue = function (st, h) {
  const esc = h.esc;
  const jobs = st.jobs || [];
  const nodes = st.nodes || [];
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const hidden = st.hiddenDoneJobs || {};
  const visibleJobs = jobs.filter((j) => (st.fileFilterNode === 'all' || j.node_id === st.fileFilterNode) && !hidden[j.id]);
  const doneCount = visibleJobs.filter((j) => h.jobState(j).canClear).length;

  return `<div class="card-head">
    <div class="row wrap">
      <h2>传输队列</h2>
      <span class="xs">${visibleJobs.length} 项</span>
      ${st.fileFilterNode !== 'all' ? `<span class="tag blue">节点：${esc(byId[st.fileFilterNode] ? ('#' + byId[st.fileFilterNode].numeric_id + ' ' + byId[st.fileFilterNode].hostname) : st.fileFilterNode)} <button class="btn link sm" data-act="file-node:all">清除</button></span>` : ''}
    </div>
    ${doneCount ? `<button class="btn ghost sm" data-act="clear-done-jobs">清理已完成 (${doneCount})</button>` : ''}
  </div>
  <div>
    ${visibleJobs.length ? visibleJobs.map((j) => {
      const nd = byId[j.node_id];
      const js = h.jobState(j);
      const valText = j.stage + (js.pct !== null ? (' · ' + js.pct + '%') : '');
      const progAttrs = js.pct !== null
        ? `aria-valuenow="${js.pct}" aria-valuemin="0" aria-valuemax="100" aria-valuetext="${esc(valText)}"`
        : `aria-valuetext="${esc(valText)}"`;
      return `<div class="qitem">
        <div class="bar">
          <div class="row">
            <span class="tag ${j.direction === 'upload' ? 'blue' : 'ok'}">${j.direction === 'upload' ? '上传' : '下载'}</span>
            <div><b>${esc(j.display_name)}</b><div class="xs">${esc(nd ? ('#' + nd.numeric_id + ' ' + (nd.hostname || nd.id)) : j.node_id)} · ${esc(h.fmtBytes(j.done_bytes))} / ${Number(j.total_bytes || 0) > 0 ? esc(h.fmtBytes(j.total_bytes)) : '未知大小'}</div></div>
          </div>
          <span class="tag ${js.isDone ? 'ok' : js.isFailed ? 'red' : 'blue'}">${esc(valText)}</span>
        </div>
        <div class="ut-prog-track" role="progressbar" aria-label="${esc(j.display_name)} 传输进度" ${progAttrs}><div class="ut-prog-fill ${js.isDone ? 'done' : ''}" data-job-prog="${esc(j.id)}" data-pct="${js.pct !== null ? js.pct : 0}"></div></div>
        <div class="bar mt-xs">
          <span class="xs">${esc(j.commit_state)} · ${esc(j.browser_receipt)}</span>
          <div class="row gap-sm">
            ${j.ready_for_browser_download ? `<a class="btn primary sm" href="/api/v1/jobs/${esc(j.id)}/download">保存到本机</a>` : ''}
            ${js.canCancel ? `<button class="btn danger-outline sm" data-act="cancel-job:${esc(j.id)}">取消</button>` : ''}
          </div>
        </div>
      </div>`;
    }).join('') : `<div class="center-cell sub">当前没有传输任务。</div>`}
  </div>`;
};
