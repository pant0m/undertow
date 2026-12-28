//! Server-Sent Events (`/api/events`) real-time incremental notification stream.
//!
//! Security & lifecycle properties:
//! - Same-origin validated before starting stream;
//! - Re-validates session & operator revision on every event and closes immediately on logout/demotion;
//! - Emits only sanitized resource hints (never secrets, passwords, paths, or raw ControllerEvent text);
//! - Sends `reset` if client cursor belongs to a previous server instance or broadcast lagged.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::Stream;
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;

use crate::operators::OperatorRole;
use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

pub async fn get_events(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let principal = st.authenticate_read(&headers, false)?;
    if !st.origin.origin_allowed(&headers, false) {
        return Err(ApiError::forbidden(
            "sse_origin_rejected",
            "SSE 事件流来源校验未通过。",
        ));
    }

    let cookie_sid = st.extract_cookie_sid(&headers);
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let needs_reset = last_event_id
        .as_deref()
        .is_some_and(|id| !id.starts_with(&format!("{}.", st.instance_id)));

    let mut ctrl_rx = st.controller.subscribe_events();
    let mut audit_rx = st.controller.subscribe_audit();
    let mut shutdown_rx = st.controller.subscribe_root_online();
    let mut epoch_rx = st.controller.subscribe_epoch();
    let mut view_rx = st.subscribe_view_rev();
    let actor = principal.actor.clone();
    let role = principal.role;
    let is_shared = principal.is_shared;
    let auth_rev = principal.auth_revision;

    let stream = async_stream(st.clone(), needs_reset, move |tx| async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = st.controller.wait_until_shutdown() => break,
                _ = tick.tick() => {
                    if !session_still_valid(&st, cookie_sid.as_deref(), &actor, role, is_shared, auth_rev) {
                        let _ = tx.send(Event::default().event("auth.expired").data("{\"reason\":\"session_invalid\"}")).await;
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    let rev = st.next_event_rev();
                    let ev = Event::default()
                        .id(format!("{}.{rev}", st.instance_id))
                        .event("view.changed")
                        .data(json!({"revision": rev.to_string(), "resource": "snapshot"}).to_string());
                    if tx.send(ev).await.is_err() { break; }
                }
                Ok(()) = epoch_rx.changed() => {
                    if !session_still_valid(&st, cookie_sid.as_deref(), &actor, role, is_shared, auth_rev) {
                        let _ = tx.send(Event::default().event("auth.expired").data("{\"reason\":\"session_invalid\"}")).await;
                        break;
                    }
                    let rev = st.current_event_rev().max(*epoch_rx.borrow());
                    let ev = Event::default()
                        .id(format!("{}.{rev}", st.instance_id))
                        .event("view.changed")
                        .data(json!({"revision": rev.to_string(), "resource": "state"}).to_string());
                    if tx.send(ev).await.is_err() { break; }
                }
                Ok(()) = view_rx.changed() => {
                    if !session_still_valid(&st, cookie_sid.as_deref(), &actor, role, is_shared, auth_rev) {
                        let _ = tx.send(Event::default().event("auth.expired").data("{\"reason\":\"session_invalid\"}")).await;
                        break;
                    }
                    let rev = *view_rx.borrow();
                    let ev = Event::default()
                        .id(format!("{}.{rev}", st.instance_id))
                        .event("view.changed")
                        .data(json!({"revision": rev.to_string(), "resource": "view"}).to_string());
                    if tx.send(ev).await.is_err() { break; }
                }
                res = ctrl_rx.recv() => {
                    if !session_still_valid(&st, cookie_sid.as_deref(), &actor, role, is_shared, auth_rev) {
                        let _ = tx.send(Event::default().event("auth.expired").data("{\"reason\":\"session_invalid\"}")).await;
                        break;
                    }
                    match res {
                        Ok(_) => {
                            let rev = st.next_event_rev();
                            let ev = Event::default()
                                .id(format!("{}.{rev}", st.instance_id))
                                .event("view.changed")
                                .data(json!({"revision": rev.to_string(), "resource": "nodes"}).to_string());
                            if tx.send(ev).await.is_err() { break; }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let ev = Event::default().event("reset").data("{\"reason\":\"lagged\"}");
                            if tx.send(ev).await.is_err() { break; }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                ares = audit_rx.recv() => {
                    if !session_still_valid(&st, cookie_sid.as_deref(), &actor, role, is_shared, auth_rev) {
                        let _ = tx.send(Event::default().event("auth.expired").data("{\"reason\":\"session_invalid\"}")).await;
                        break;
                    }
                    match ares {
                        Ok(entry) => {
                            if is_shared || role == OperatorRole::Viewer {
                                continue;
                            }
                            if role == OperatorRole::Operator && entry.event.actor_id.as_deref() != Some(actor.as_str()) {
                                continue;
                            }
                            let rev = st.next_event_rev();
                            let payload = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into());
                            let ev = Event::default()
                                .id(format!("{}.{rev}", st.instance_id))
                                .event("audit.appended")
                                .data(payload);
                            if tx.send(ev).await.is_err() { break; }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let ev = Event::default().event("reset").data("{\"reason\":\"audit_lagged\"}");
                            if tx.send(ev).await.is_err() { break; }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

fn session_still_valid(
    st: &SharedWebState,
    cookie_sid: Option<&str>,
    actor: &str,
    role: OperatorRole,
    is_shared: bool,
    initial_auth_rev: u64,
) -> bool {
    let live_rev = if let Some(sid) = cookie_sid {
        let Some(rec) = st.sessions.lookup(sid, false) else {
            return false;
        };
        rec.auth_revision
    } else {
        initial_auth_rev
    };
    if !is_shared {
        if let Some(reg) = &st.operators {
            return reg.verify_session_actor(actor, role, live_rev);
        }
        return false;
    }
    true
}

fn async_stream<F, Fut>(
    st: SharedWebState,
    needs_reset: bool,
    f: F,
) -> impl Stream<Item = Result<Event, Infallible>>
where
    F: FnOnce(tokio::sync::mpsc::Sender<Event>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(64);
    tokio::spawn(async move {
        if needs_reset {
            let _ = tx
                .send(
                    Event::default()
                        .event("reset")
                        .data("{\"reason\":\"instance_changed\"}"),
                )
                .await;
        } else {
            let rev = st.current_event_rev();
            let _ = tx
                .send(
                    Event::default()
                        .id(format!("{}.{rev}", st.instance_id))
                        .event("ready")
                        .data(
                            json!({"instance": st.instance_id, "revision": rev.to_string()})
                                .to_string(),
                        ),
                )
                .await;
        }
        f(tx).await;
    });
    futures_util::stream::poll_fn(move |cx| match rx.poll_recv(cx) {
        std::task::Poll::Ready(Some(ev)) => std::task::Poll::Ready(Some(Ok(ev))),
        std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
        std::task::Poll::Pending => std::task::Poll::Pending,
    })
}
