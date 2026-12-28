use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

const STREAM_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(15);

/// Atomic traffic and connection statistics for an active tunnel service.
#[derive(Debug, Default)]
pub struct TunnelMetrics {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    active_conns: AtomicUsize,
    total_conns: AtomicU64,
}

impl TunnelMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record_tx(&self, n: usize) {
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn record_rx(&self, n: usize) {
        self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn on_open(&self) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        self.total_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_close(&self) {
        let mut cur = self.active_conns.load(Ordering::Relaxed);
        while cur > 0 {
            match self.active_conns.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricsSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_conns: usize,
    pub total_conns: u64,
}

#[derive(Clone)]
struct StreamSlot {
    node_uuid: String,
    tx: mpsc::Sender<Bytes>,
    close_tx: watch::Sender<bool>,
}

/// Concurrent sequence-indexed stream multiplexer without head-of-line blocking.
#[derive(Default)]
pub struct StreamMux {
    next_seq: AtomicU64,
    streams: RwLock<HashMap<u64, StreamSlot>>,
}

impl StreamMux {
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            streams: RwLock::new(HashMap::new()),
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Allocates a new `seq` ID and registers a bounded data channel for it.
    pub fn alloc_stream(
        &self,
        node_uuid: impl Into<String>,
        buffer_cap: usize,
    ) -> (u64, mpsc::Receiver<Bytes>) {
        let seq = self.next_seq();
        let rx = self.register_stream(seq, node_uuid, buffer_cap);
        (seq, rx)
    }

    /// Registers an explicit `seq` ID (used on the remote peer receiving a `Start` frame).
    pub fn register_stream(
        &self,
        seq: u64,
        node_uuid: impl Into<String>,
        buffer_cap: usize,
    ) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(buffer_cap.max(16));
        let (close_tx, _) = watch::channel(false);
        let slot = StreamSlot {
            node_uuid: node_uuid.into(),
            tx,
            close_tx,
        };
        if let Some(prev) = self.streams.write().unwrap().insert(seq, slot) {
            prev.close_tx.send_replace(true);
        }
        rx
    }

    /// Clones the sender for `seq` without holding the lock across `.await`.
    pub fn sender_for(&self, seq: u64) -> Option<mpsc::Sender<Bytes>> {
        self.streams.read().unwrap().get(&seq).map(|s| s.tx.clone())
    }

    /// Returns a watch receiver that becomes `true` when `seq` is closed or removed.
    pub fn close_watch(&self, seq: u64) -> Option<watch::Receiver<bool>> {
        self.streams
            .read()
            .unwrap()
            .get(&seq)
            .map(|s| s.close_tx.subscribe())
    }

    pub fn contains(&self, seq: u64) -> bool {
        self.streams.read().unwrap().contains_key(&seq)
    }

    /// Verifies that active stream `seq` belongs to `owner_uuid`, preventing a compromised node
    /// from injecting frames into or tearing down another node's multiplexed tunnel stream.
    pub fn is_owned_by(&self, seq: u64, owner_uuid: &str) -> bool {
        self.streams
            .read()
            .unwrap()
            .get(&seq)
            .is_some_and(|s| s.node_uuid == owner_uuid)
    }

    pub async fn deliver_from_bounded(&self, seq: u64, sender_uuid: &str, data: Bytes) -> bool {
        let tx_opt = {
            let guard = self.streams.read().unwrap();
            guard
                .get(&seq)
                .filter(|s| s.node_uuid == sender_uuid)
                .map(|s| s.tx.clone())
        };
        let Some(tx) = tx_opt else {
            return false;
        };
        match tx.try_send(data) {
            Ok(()) => true,
            Err(TrySendError::Full(pending)) => {
                match timeout(STREAM_BACKPRESSURE_TIMEOUT, tx.send(pending)).await {
                    Ok(Ok(())) => true,
                    _ => {
                        self.remove(seq);
                        false
                    }
                }
            }
            Err(TrySendError::Closed(_)) => {
                self.remove(seq);
                false
            }
        }
    }

    pub fn try_deliver_from(&self, seq: u64, sender_uuid: &str, data: Bytes) -> bool {
        let tx_opt = {
            let guard = self.streams.read().unwrap();
            guard
                .get(&seq)
                .filter(|s| s.node_uuid == sender_uuid)
                .map(|s| s.tx.clone())
        };
        let Some(tx) = tx_opt else {
            return false;
        };
        match tx.try_send(data) {
            Ok(()) => true,
            Err(_) => {
                self.remove(seq);
                false
            }
        }
    }

    /// Graceful peer-initiated half-close (`ForwardFin` / `BackwardFin` / `SocksTcpFin`):
    /// removes the stream slot and drops its `tx` WITHOUT tripping `close_tx`, allowing the local
    /// TCP writer to drain all already-queued chunks in `rx` before emitting TCP `FIN`.
    pub fn close_remote_if_owned_by(&self, seq: u64, sender_uuid: &str) -> bool {
        let mut guard = self.streams.write().unwrap();
        if guard.get(&seq).is_some_and(|s| s.node_uuid == sender_uuid) {
            guard.remove(&seq).is_some()
        } else {
            false
        }
    }

    pub fn close_remote(&self, seq: u64) -> bool {
        self.streams.write().unwrap().remove(&seq).is_some()
    }

    pub fn remove_if_owned_by(&self, seq: u64, sender_uuid: &str) -> bool {
        let removed = {
            let mut guard = self.streams.write().unwrap();
            if guard.get(&seq).is_some_and(|s| s.node_uuid == sender_uuid) {
                guard.remove(&seq)
            } else {
                None
            }
        };
        if let Some(slot) = removed {
            slot.close_tx.send_replace(true);
            true
        } else {
            false
        }
    }

    /// Delivers `data` to stream `seq`. If the stream no longer exists or its receiver closed,
    /// automatically removes the stale entry and returns `false`.
    pub async fn deliver(&self, seq: u64, data: Bytes) -> bool {
        let Some(tx) = self.sender_for(seq) else {
            return false;
        };
        if tx.send(data).await.is_err() {
            self.remove(seq);
            false
        } else {
            true
        }
    }

    /// Fast-path non-blocking delivery with bounded async backpressure fallback when full,
    /// propagating TCP/QUIC flow control on bulk streams while evicting dead `ZeroWindow` peers.
    pub async fn deliver_bounded(&self, seq: u64, data: Bytes) -> bool {
        let Some(tx) = self.sender_for(seq) else {
            return false;
        };
        match tx.try_send(data) {
            Ok(()) => true,
            Err(TrySendError::Full(pending)) => {
                match timeout(STREAM_BACKPRESSURE_TIMEOUT, tx.send(pending)).await {
                    Ok(Ok(())) => true,
                    _ => {
                        self.remove(seq);
                        false
                    }
                }
            }
            Err(TrySendError::Closed(_)) => {
                self.remove(seq);
                false
            }
        }
    }

    /// Non-blocking delivery intended for the main frame routing loop: never blocks on a
    /// slow consumer. Drops and removes the stream if its bounded buffer is full or closed.
    pub fn try_deliver(&self, seq: u64, data: Bytes) -> bool {
        let Some(tx) = self.sender_for(seq) else {
            return false;
        };
        match tx.try_send(data) {
            Ok(()) => true,
            Err(_) => {
                self.remove(seq);
                false
            }
        }
    }

    pub fn remove(&self, seq: u64) -> bool {
        if let Some(slot) = self.streams.write().unwrap().remove(&seq) {
            slot.close_tx.send_replace(true);
            true
        } else {
            false
        }
    }

    /// Closes and drops all active streams associated with `node_uuid`.
    pub fn remove_by_node(&self, node_uuid: &str) -> usize {
        let mut guard = self.streams.write().unwrap();
        let keys: Vec<u64> = guard
            .iter()
            .filter(|(_, slot)| slot.node_uuid == node_uuid)
            .map(|(k, _)| *k)
            .collect();
        for k in &keys {
            if let Some(slot) = guard.remove(k) {
                slot.close_tx.send_replace(true);
            }
        }
        keys.len()
    }

    /// Closes and drops all active streams (used on upstream link disconnect).
    pub fn clear_all(&self) -> usize {
        let mut guard = self.streams.write().unwrap();
        let count = guard.len();
        for (_, slot) in guard.drain() {
            slot.close_tx.send_replace(true);
        }
        count
    }

    pub fn active_count(&self) -> usize {
        self.streams.read().unwrap().len()
    }
}

/// Resolves only when the stream forced-close flag is explicitly set to `true` (`remove`,
/// `remove_by_node`, `clear_all`). When `close_remote` drops the slot on graceful peer `FIN`
/// without setting `true`, this parks so `mpsc::Receiver::recv()` drains all remaining chunks
/// before returning `None`.
pub async fn wait_closed(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            if *rx.borrow() {
                return;
            }
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stream_mux_alloc_deliver_and_node_cleanup() {
        let mux = StreamMux::new();
        let (s1, mut rx1) = mux.alloc_stream("node_aaaa0", 8);
        let (s2, mut rx2) = mux.alloc_stream("node_bbbb1", 8);

        assert!(mux.deliver(s1, Bytes::from_static(b"hello")).await);
        assert_eq!(rx1.recv().await.unwrap(), Bytes::from_static(b"hello"));

        assert_eq!(mux.remove_by_node("node_aaaa0"), 1);
        assert!(rx1.recv().await.is_none());
        assert!(!mux.deliver(s1, Bytes::from_static(b"gone")).await);

        assert!(mux.deliver(s2, Bytes::from_static(b"still-up")).await);
        assert_eq!(rx2.recv().await.unwrap(), Bytes::from_static(b"still-up"));

        assert_eq!(mux.clear_all(), 1);
        assert_eq!(mux.active_count(), 0);
    }

    #[tokio::test]
    async fn close_watch_signals_on_remove_and_clear() {
        let mux = StreamMux::new();
        let (s1, _rx1) = mux.alloc_stream("n1", 4);
        let (s2, _rx2) = mux.alloc_stream("n2", 4);
        let mut w1 = mux.close_watch(s1).unwrap();
        let mut w2 = mux.close_watch(s2).unwrap();
        assert!(!*w1.borrow());
        assert!(mux.remove(s1));
        w1.changed().await.unwrap();
        assert!(*w1.borrow_and_update());
        assert!(!*w2.borrow());
        mux.clear_all();
        w2.changed().await.unwrap();
        assert!(*w2.borrow_and_update());
    }

    #[tokio::test]
    async fn close_remote_preserves_buffered_tail_and_deliver_bounded_applies_backpressure() {
        let mux = Arc::new(StreamMux::new());
        let (seq, mut rx) = mux.alloc_stream("node_tail", 16);
        let close_rx = mux.close_watch(seq).unwrap();

        // Fill more than 16 chunks concurrently while consumer drains slowly, then issue graceful
        // remote FIN (`close_remote`) and verify all 40 chunks arrive intact without early abort.
        let producer_mux = mux.clone();
        let prod = tokio::spawn(async move {
            for i in 0..40u32 {
                assert!(
                    producer_mux
                        .deliver_from_bounded(
                            seq,
                            "node_tail",
                            Bytes::copy_from_slice(&i.to_le_bytes())
                        )
                        .await
                );
            }
            assert!(producer_mux.close_remote_if_owned_by(seq, "node_tail"));
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut received = Vec::new();
        while let Some(chunk) = rx.recv().await {
            let mut arr = [0u8; 4];
            arr.copy_from_slice(&chunk);
            received.push(u32::from_le_bytes(arr));
        }
        prod.await.unwrap();
        assert_eq!(received, (0..40u32).collect::<Vec<_>>());
        assert!(
            !*close_rx.borrow(),
            "graceful close_remote must not trip forced abort close_watch before rx drains"
        );
    }
}
