use std::sync::Arc;
use std::time::Duration;

use tokio::time::sleep;
use undertow_protocol::Message;

use crate::app::ControllerInner;

pub fn spawn_heartbeat_if_enabled(inner: Arc<ControllerInner>) {
    if !inner.config.heartbeat {
        return;
    }

    tokio::spawn(async move {
        let mut shutdown_rx = inner.shutdown_rx.clone();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = sleep(Duration::from_secs(10)) => {
                    if inner.is_shutdown() {
                        break;
                    }
                    let root_uuid = inner.root_uuid.read().unwrap().clone();
                    if let Some(uuid) = root_uuid {
                        let _ = inner.send_to_node(&uuid, &Message::Heartbeat { ping: 1 }).await;
                    }
                }
            }
        }
    });
}
