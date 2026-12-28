//! Controlled server-side staging file upload/download manager with strict quota,
//! `0700`/`0600` isolation, real-time progress tracking, and honest cancel/commit semantics.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Multipart, Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::task::AbortHandle;
use undertow_core::{FileProgress, ProgressCallback};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::sessions::random_hex_32;
use crate::web_console::state::SharedWebState;
use crate::web_console::views::now_unix_ms;

const STAGING_TTL_MS: u64 = 30 * 60 * 1000;
const MAX_JOBS_HISTORY: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct FileJobView {
    pub id: String,
    pub node_id: String,
    pub owner: String,
    pub display_name: String,
    pub direction: &'static str,
    pub stage: String,
    pub total_bytes: String,
    pub done_bytes: String,
    pub verified_prefix_bytes: String,
    pub prefix_check: &'static str,
    pub whole_check: &'static str,
    pub commit_state: String,
    pub browser_receipt: String,
    pub ready_for_browser_download: bool,
    pub cancel_requested: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

struct FileJobEntry {
    view: FileJobView,
    staging_path: PathBuf,
    reserved_bytes: u64,
    delete_on_cleanup: bool,
    finished: bool,
    abort: Option<AbortHandle>,
}

#[derive(Default)]
struct FileJobsInner {
    jobs: HashMap<String, FileJobEntry>,
    reserved_total: u64,
}

#[derive(Default)]
pub struct FileJobStore {
    inner: Mutex<FileJobsInner>,
}

impl FileJobStore {
    pub fn list_for(
        &self,
        actor: &str,
        role: OperatorRole,
        is_shared: bool,
    ) -> (usize, Vec<FileJobView>, u64) {
        self.prune_expired();
        let g = self.inner.lock().unwrap();
        let total_count = g.jobs.len();
        let used = g.reserved_total;
        if is_shared || role == OperatorRole::Viewer {
            return (total_count, Vec::new(), used);
        }
        let mut items: Vec<FileJobView> = g
            .jobs
            .values()
            .filter(|e| role == OperatorRole::Admin || e.view.owner == actor)
            .map(|e| e.view.clone())
            .collect();
        items.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        (total_count, items, used)
    }

    fn insert_job(&self, entry: FileJobEntry, max_bytes: u64) -> Result<(), ApiError> {
        self.prune_expired();
        let mut g = self.inner.lock().unwrap();
        if g.reserved_total.saturating_add(entry.reserved_bytes) > max_bytes {
            return Err(ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "staging_quota_exceeded",
                "控制端暂存空间配额不足，任务未启动，请先清理旧任务。",
            ));
        }
        if g.jobs.len() >= MAX_JOBS_HISTORY {
            if let Some(old_id) = g
                .jobs
                .iter()
                .filter(|(_, e)| e.finished || e.abort.is_none())
                .min_by_key(|(_, e)| e.view.created_at_ms)
                .map(|(k, _)| k.clone())
            {
                if let Some(rm) = g.jobs.remove(&old_id) {
                    g.reserved_total = g.reserved_total.saturating_sub(rm.reserved_bytes);
                    if rm.delete_on_cleanup {
                        let _ = std::fs::remove_file(&rm.staging_path);
                    }
                }
            } else {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_active_jobs",
                    "进行中的文件传输任务已达上限，请等待部分任务完成或取消后再试。",
                ));
            }
        }
        g.reserved_total = g.reserved_total.saturating_add(entry.reserved_bytes);
        g.jobs.insert(entry.view.id.clone(), entry);
        Ok(())
    }

    fn set_abort(&self, id: &str, handle: AbortHandle) {
        if let Some(e) = self.inner.lock().unwrap().jobs.get_mut(id) {
            if !e.finished {
                e.abort = Some(handle);
            }
        }
    }

    fn update_progress(&self, id: &str, prog: &FileProgress) {
        let mut g = self.inner.lock().unwrap();
        let Some(e) = g.jobs.get_mut(id) else { return };
        match prog {
            FileProgress::Started { total_bytes } => {
                e.view.total_bytes = total_bytes.to_string();
                e.view.stage = "数据传输中".to_string();
            }
            FileProgress::Bytes { done, total, .. } => {
                e.view.done_bytes = done.to_string();
                e.view.total_bytes = total.to_string();
                e.view.stage = "数据传输中".to_string();
            }
            FileProgress::Completed { total_bytes } => {
                e.view.done_bytes = total_bytes.to_string();
                e.view.total_bytes = total_bytes.to_string();
            }
            FileProgress::Failed => {
                e.view.stage = "传输中断".to_string();
            }
        }
    }

    fn finish_upload(&self, id: &str, res: Result<u64, String>) {
        let mut guard = self.inner.lock().unwrap();
        let g = &mut *guard;
        let Some(e) = g.jobs.get_mut(id) else { return };
        e.finished = true;
        e.abort = None;
        g.reserved_total = g.reserved_total.saturating_sub(e.reserved_bytes);
        e.reserved_bytes = 0;
        if e.delete_on_cleanup {
            let _ = std::fs::remove_file(&e.staging_path);
        }
        match res {
            Ok(bytes) => {
                e.view.done_bytes = bytes.to_string();
                e.view.total_bytes = bytes.to_string();
                e.view.stage = if e.view.cancel_requested {
                    "已提交，取消未生效".to_string()
                } else {
                    "上传已完成".to_string()
                };
                e.view.commit_state = "节点已接收完成".to_string();
            }
            Err(err) => {
                e.view.stage = if e.view.cancel_requested {
                    "已取消（未提交）".to_string()
                } else {
                    format!("上传失败：{err}")
                };
                e.view.commit_state = "未提交".to_string();
            }
        }
    }

    fn finish_download(&self, id: &str, res: Result<u64, String>) {
        let mut guard = self.inner.lock().unwrap();
        let g = &mut *guard;
        let Some(e) = g.jobs.get_mut(id) else { return };
        e.finished = true;
        e.abort = None;
        match res {
            Ok(bytes) => {
                let actual = std::fs::metadata(&e.staging_path)
                    .map(|m| m.len())
                    .unwrap_or(bytes);
                g.reserved_total = g
                    .reserved_total
                    .saturating_sub(e.reserved_bytes)
                    .saturating_add(actual);
                e.reserved_bytes = actual;
                e.view.done_bytes = bytes.to_string();
                e.view.total_bytes = bytes.to_string();
                e.view.stage = "控制端已备妥".to_string();
                e.view.commit_state = "已提交至私有暂存区".to_string();
                e.view.browser_receipt = "待下载到此浏览器电脑".to_string();
                e.view.ready_for_browser_download = true;
            }
            Err(err) => {
                g.reserved_total = g.reserved_total.saturating_sub(e.reserved_bytes);
                e.reserved_bytes = 0;
                let _ = std::fs::remove_file(&e.staging_path);
                e.view.stage = if e.view.cancel_requested {
                    "已取消（暂存已清理）".to_string()
                } else {
                    format!("拉取失败：{err}")
                };
                e.view.commit_state = "未提交".to_string();
            }
        }
    }

    fn prune_expired(&self) {
        let now = now_unix_ms();
        let mut g = self.inner.lock().unwrap();
        let expired: Vec<String> = g
            .jobs
            .iter()
            .filter(|(_, e)| (e.finished || e.abort.is_none()) && e.view.expires_at_ms <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            if let Some(rm) = g.jobs.remove(&id) {
                g.reserved_total = g.reserved_total.saturating_sub(rm.reserved_bytes);
                if rm.delete_on_cleanup {
                    let _ = std::fs::remove_file(&rm.staging_path);
                }
            }
        }
    }
}

fn ensure_private_staging_dir(dir: &Path) -> Result<(), ApiError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        ApiError::unavailable("staging_dir_error", format!("无法创建暂存目录：{e}"))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn sanitize_display_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | '"' | '\0'))
        .take(120)
        .collect();
    if clean.is_empty() {
        "file.bin".to_string()
    } else {
        clean
    }
}

#[derive(Debug, Deserialize)]
pub struct StartDownloadReq {
    pub remote_path: String,
}

pub async fn get_jobs(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_read(&headers, false)?;
    let (total_count, items, used_bytes) = st.file_jobs.list_for(&p.actor, p.role, p.is_shared);
    Ok(Json(json!({
        "total_count": total_count,
        "staging_used_bytes": used_bytes.to_string(),
        "staging_max_bytes": st.staging_max_bytes.to_string(),
        "server_file_root_configured": st.file_root.is_some(),
        "items": items,
    })))
}

pub async fn post_upload_to_node(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    ensure_private_staging_dir(&st.staging_dir)?;

    let job_id = format!(
        "job_{}",
        &random_hex_32().map_err(|_| ApiError::unavailable("csprng_failed", "随机数失败"))?[..16]
    );
    let staging_path = st.staging_dir.join(format!("{job_id}.up.tmp"));
    let mut remote_path = String::new();
    let mut display_name = String::from("upload.bin");
    let mut written_bytes: u64 = 0;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("上传表单解析失败：{e}")))?
    {
        let fname = field.name().unwrap_or("").to_string();
        if fname == "remote_path" {
            remote_path = field
                .text()
                .await
                .map_err(|e| ApiError::bad_request(e.to_string()))?
                .trim()
                .to_string();
        } else if fname == "file" {
            if let Some(dn) = field.file_name() {
                display_name = sanitize_display_name(dn);
            }
            let mut file = create_private_staging_file(&staging_path).await?;
            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|e| ApiError::bad_request(format!("读取上传分块失败：{e}")))?
            {
                written_bytes = written_bytes.saturating_add(chunk.len() as u64);
                if written_bytes > st.staging_max_bytes {
                    drop(file);
                    let _ = std::fs::remove_file(&staging_path);
                    return Err(ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "staging_quota_exceeded",
                        "上传文件超过控制端暂存配额限制。",
                    ));
                }
                file.write_all(&chunk)
                    .await
                    .map_err(|e| ApiError::unavailable("staging_write_error", e.to_string()))?;
            }
            file.flush()
                .await
                .map_err(|e| ApiError::unavailable("staging_write_error", e.to_string()))?;
        }
    }

    if remote_path.is_empty() || !staging_path.exists() {
        let _ = std::fs::remove_file(&staging_path);
        return Err(ApiError::bad_request(
            "必须提供 file 文件内容和 remote_path 远端目标路径。",
        ));
    }

    let now = now_unix_ms();
    let view = FileJobView {
        id: job_id.clone(),
        node_id: node_id.clone(),
        owner: p.actor.clone(),
        display_name,
        direction: "upload",
        stage: "已写入暂存区，等待下发节点".to_string(),
        total_bytes: written_bytes.to_string(),
        done_bytes: "0".to_string(),
        verified_prefix_bytes: "0".to_string(),
        prefix_check: "待节点回复",
        whole_check: "未提供",
        commit_state: "尚未确认".to_string(),
        browser_receipt: "浏览器已上传至控制端暂存区".to_string(),
        ready_for_browser_download: false,
        cancel_requested: false,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(STAGING_TTL_MS),
    };
    if let Err(e) = st.file_jobs.insert_job(
        FileJobEntry {
            view: view.clone(),
            staging_path: staging_path.clone(),
            reserved_bytes: written_bytes,
            delete_on_cleanup: true,
            finished: false,
            abort: None,
        },
        st.staging_max_bytes,
    ) {
        let _ = std::fs::remove_file(&staging_path);
        return Err(e);
    }

    let st_bg = st.clone();
    let jid_bg = job_id.clone();
    let nid_bg = node_id.clone();
    let local_str = staging_path.to_string_lossy().into_owned();
    let handle = tokio::spawn(async move {
        let st_cb = st_bg.clone();
        let jid_cb = jid_bg.clone();
        let cb: ProgressCallback = Arc::new(move |prog: FileProgress| {
            st_cb.file_jobs.update_progress(&jid_cb, &prog);
            st_cb.next_event_rev();
        });
        let res = st_bg
            .controller
            .upload_with_progress(&nid_bg, &local_str, &remote_path, Some(cb))
            .await
            .map_err(|e| e.to_string());
        st_bg.file_jobs.finish_upload(&jid_bg, res);
        st_bg.next_event_rev();
    });
    st.file_jobs.set_abort(&job_id, handle.abort_handle());
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_file_upload_started"),
    );

    Ok((StatusCode::ACCEPTED, Json(json!(view))))
}

pub async fn post_download_from_node(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(req): Json<StartDownloadReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let remote_path = req.remote_path.trim().to_string();
    if remote_path.is_empty() {
        return Err(ApiError::bad_request("remote_path 不能为空。"));
    }
    ensure_private_staging_dir(&st.staging_dir)?;
    let job_id = format!(
        "job_{}",
        &random_hex_32().map_err(|_| ApiError::unavailable("csprng_failed", "随机数失败"))?[..16]
    );
    let staging_path = st.staging_dir.join(format!("{job_id}.dn.tmp"));
    let display_name = sanitize_display_name(&remote_path);
    let now = now_unix_ms();
    let view = FileJobView {
        id: job_id.clone(),
        node_id: node_id.clone(),
        owner: p.actor.clone(),
        display_name,
        direction: "download",
        stage: "正在从节点拉取至控制端暂存区".to_string(),
        total_bytes: "0".to_string(),
        done_bytes: "0".to_string(),
        verified_prefix_bytes: "0".to_string(),
        prefix_check: "待节点回复",
        whole_check: "未提供",
        commit_state: "尚未确认".to_string(),
        browser_receipt: "等待服务端拉取完成".to_string(),
        ready_for_browser_download: false,
        cancel_requested: false,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(STAGING_TTL_MS),
    };
    st.file_jobs.insert_job(
        FileJobEntry {
            view: view.clone(),
            staging_path: staging_path.clone(),
            reserved_bytes: 0,
            delete_on_cleanup: true,
            finished: false,
            abort: None,
        },
        st.staging_max_bytes,
    )?;

    let st_bg = st.clone();
    let jid_bg = job_id.clone();
    let nid_bg = node_id.clone();
    let local_str = staging_path.to_string_lossy().into_owned();
    let handle = tokio::spawn(async move {
        let st_cb = st_bg.clone();
        let jid_cb = jid_bg.clone();
        let cb: ProgressCallback = Arc::new(move |prog: FileProgress| {
            st_cb.file_jobs.update_progress(&jid_cb, &prog);
            st_cb.next_event_rev();
        });
        let res = st_bg
            .controller
            .download_with_progress(&nid_bg, &remote_path, &local_str, Some(cb))
            .await
            .map_err(|e| e.to_string());
        st_bg.file_jobs.finish_download(&jid_bg, res);
        st_bg.next_event_rev();
    });
    st.file_jobs.set_abort(&job_id, handle.abort_handle());
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail("web_file_download_started"),
    );

    Ok((StatusCode::ACCEPTED, Json(json!(view))))
}

pub async fn get_job_download(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let p = st.authenticate_read(&headers, true)?;
    p.require_manage(st.mode, OperatorRole::Operator)?;
    let (path, name) = {
        let mut g = st.file_jobs.inner.lock().unwrap();
        let entry = g
            .jobs
            .get_mut(&job_id)
            .ok_or_else(|| ApiError::not_found("未找到该传输任务或暂存已过期。"))?;
        if p.role != OperatorRole::Admin && entry.view.owner != p.actor {
            return Err(ApiError::not_found("未找到该传输任务。"));
        }
        if !entry.view.ready_for_browser_download {
            return Err(ApiError::conflict(
                "job_not_ready",
                "文件尚未完成拉取提交，暂不可下载。",
            ));
        }
        entry.view.browser_receipt = "已交给浏览器（保存结果由浏览器确认）".to_string();
        (entry.staging_path.clone(), entry.view.display_name.clone())
    };
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| ApiError::not_found("暂存文件已清理或不存在。"))?;
    let disp = format!("attachment; filename=\"{name}\"");
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, disp),
        ],
        bytes,
    )
        .into_response())
}

pub async fn post_cancel_job(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let view = {
        let mut guard = st.file_jobs.inner.lock().unwrap();
        let g = &mut *guard;
        let entry = g
            .jobs
            .get_mut(&job_id)
            .ok_or_else(|| ApiError::not_found("未找到该传输任务。"))?;
        if p.role != OperatorRole::Admin && entry.view.owner != p.actor {
            return Err(ApiError::not_found("未找到该传输任务。"));
        }
        entry.view.cancel_requested = true;
        if let Some(ab) = entry.abort.take() {
            entry.finished = true;
            ab.abort();
            entry.view.stage = "取消请求已发出（已中止任务）".to_string();
            entry.view.commit_state = "未提交".to_string();
            g.reserved_total = g.reserved_total.saturating_sub(entry.reserved_bytes);
            entry.reserved_bytes = 0;
            if entry.delete_on_cleanup {
                let _ = std::fs::remove_file(&entry.staging_path);
            }
        } else if entry.view.ready_for_browser_download {
            entry.view.stage = "已提交至暂存区，取消未生效".to_string();
        }
        entry.view.clone()
    };
    st.next_event_rev();
    Ok(Json(json!(view)))
}

async fn create_private_staging_file(path: &Path) -> Result<tokio::fs::File, ApiError> {
    #[cfg(unix)]
    let f = {
        use tokio::fs::OpenOptions;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .await
    };
    #[cfg(not(unix))]
    let f = {
        tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .await
    };
    f.map_err(|e| ApiError::unavailable("staging_open_error", format!("创建暂存文件失败：{e}")))
}

#[derive(Debug, Deserialize)]
pub struct PushBinaryReq {
    pub platform: String,
    #[serde(default)]
    pub remote_path: String,
}

pub async fn get_hosted_node_bins(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let dl_store = st.controller.bootstrap_download_store();
    let catalog = tokio::task::spawn_blocking(move || dl_store.scan_catalog())
        .await
        .map_err(|_| ApiError::unavailable("scan_failed", "扫描服务端托管节点程序失败。"))?;
    let items: Vec<Value> = crate::services::node_bins::PLATFORM_KEYS
        .iter()
        .filter_map(|&plat| catalog.get(plat))
        .map(|entry| {
            let filename = entry
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(entry.platform);
            json!({
                "platform": entry.platform,
                "filename": filename,
                "size_bytes": entry.size_bytes,
                "sha256_hex": entry.sha256_hex,
                "is_archive": entry.is_archive,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

pub async fn post_push_node_binary(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(req): Json<PushBinaryReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let p = st.authenticate_mutation(&headers, OperatorRole::Operator)?;
    let plat_req = req.platform.trim().to_ascii_lowercase();
    let Some(&plat_key) = crate::services::node_bins::PLATFORM_KEYS
        .iter()
        .find(|&&k| k == plat_req)
    else {
        return Err(ApiError::bad_request(
            "不支持的平台标识，请选择服务端已托管的节点架构。",
        ));
    };
    let node_os = {
        let topo = st.controller.topology_snapshot();
        let node = topo
            .node_by_uuid(&node_id)
            .ok_or_else(|| ApiError::not_found("目标节点当前不在线。"))?;
        node.os.clone()
    };

    let dl_store = st.controller.bootstrap_download_store();
    let entry = tokio::task::spawn_blocking(move || dl_store.scan_catalog().remove(plat_key))
        .await
        .map_err(|_| ApiError::unavailable("scan_failed", "扫描托管节点程序失败。"))?
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "服务端尚未托管 {plat_key} 节点程序，请放入 node-bins 目录。"
            ))
        })?;

    let mut remote_path = req.remote_path.trim().to_string();
    if remote_path.is_empty() {
        let fallback_name = if plat_key.starts_with("windows-") {
            format!("undertow-node-{plat_key}.exe")
        } else {
            format!("undertow-node-{plat_key}")
        };
        let fname = entry
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_name);
        if node_os.eq_ignore_ascii_case("windows") {
            remote_path = fname.to_string();
        } else {
            remote_path = format!("/tmp/{fname}");
        }
    }
    if remote_path.len() > 512 || remote_path.chars().any(|c| c.is_control() || c == '\0') {
        return Err(ApiError::bad_request(
            "远端保存路径包含非法控制字符或超长。",
        ));
    }

    let job_id = format!(
        "job_{}",
        &random_hex_32().map_err(|_| ApiError::unavailable("csprng_failed", "随机数失败"))?[..16]
    );
    let short_sha = &entry.sha256_hex[..entry.sha256_hex.len().min(12)];
    let display_name = format!("undertow-node ({plat_key})");
    let now = now_unix_ms();
    let view = FileJobView {
        id: job_id.clone(),
        node_id: node_id.clone(),
        owner: p.actor.clone(),
        display_name,
        direction: "upload",
        stage: "正在从控制端托管库直推至节点".to_string(),
        total_bytes: entry.size_bytes.to_string(),
        done_bytes: "0".to_string(),
        verified_prefix_bytes: "0".to_string(),
        prefix_check: "待节点回复",
        whole_check: "服务端已校验 SHA-256",
        commit_state: "尚未确认".to_string(),
        browser_receipt: format!("控制端托管直推 · SHA-256 {short_sha}"),
        ready_for_browser_download: false,
        cancel_requested: false,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(STAGING_TTL_MS),
    };
    st.file_jobs.insert_job(
        FileJobEntry {
            view: view.clone(),
            staging_path: entry.path.clone(),
            reserved_bytes: 0,
            delete_on_cleanup: false,
            finished: false,
            abort: None,
        },
        st.staging_max_bytes,
    )?;

    let st_bg = st.clone();
    let jid_bg = job_id.clone();
    let nid_bg = node_id.clone();
    let local_str = entry.path.to_string_lossy().into_owned();
    let handle = tokio::spawn(async move {
        let st_cb = st_bg.clone();
        let jid_cb = jid_bg.clone();
        let cb: ProgressCallback = Arc::new(move |prog: FileProgress| {
            st_cb.file_jobs.update_progress(&jid_cb, &prog);
            st_cb.next_event_rev();
        });
        let res = st_bg
            .controller
            .upload_with_progress(&nid_bg, &local_str, &remote_path, Some(cb))
            .await
            .map_err(|e| e.to_string());
        st_bg.file_jobs.finish_upload(&jid_bg, res);
        st_bg.next_event_rev();
    });
    st.file_jobs.set_abort(&job_id, handle.abort_handle());
    st.controller.audit_event(
        AuditEvent::new(AuditAction::OperatorCommand, AuditOutcome::Success)
            .with_actor(&p.actor)
            .with_subject(&node_id)
            .with_detail(&format!("web_node_bin_push_started:{plat_key}")),
    );
    Ok((StatusCode::ACCEPTED, Json(json!(view))))
}

#[allow(dead_code)]
pub fn staging_ttl() -> Duration {
    Duration::from_millis(STAGING_TTL_MS)
}
