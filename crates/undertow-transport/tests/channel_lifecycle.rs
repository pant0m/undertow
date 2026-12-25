use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_protocol::{msg_type, Header, InboundFrame, Message, CONTROLLER_UUID, TEMP_ROUTE};
use undertow_transport::channel::spawn_frame_channel;

fn hdr() -> Header {
    Header::new(
        CONTROLLER_UUID,
        "0123456789",
        msg_type::HEARTBEAT,
        TEMP_ROUTE,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_sender_delivers_every_enqueued_frame() {
    for _ in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let (mut peer_reader, _peer_tx, peer_task) =
            spawn_frame_channel(server, CONTROLLER_UUID, "chan-secret", 32);
        let (_local_reader, sender, writer_task) =
            spawn_frame_channel(client, "0123456789", "chan-secret", 8);

        let total = 200u64;
        for i in 0..total {
            sender
                .send_message(hdr(), &Message::Heartbeat { ping: i as u16 })
                .await
                .unwrap();
        }
        // Drop every sender handle without calling flush: writer must drain all 200 frames then FIN.
        drop(sender);
        drop(_local_reader);

        for i in 0..total {
            let frame = timeout(Duration::from_secs(5), peer_reader.read_frame())
                .await
                .expect("frame receive timed out")
                .unwrap();
            match frame {
                InboundFrame::Local { message, .. } => {
                    assert_eq!(message, Message::Heartbeat { ping: i as u16 });
                }
                InboundFrame::Forward { .. } => panic!("expected local"),
            }
        }
        // Next read must hit clean EOF after drain (not hang).
        assert!(timeout(Duration::from_secs(3), peer_reader.read_frame())
            .await
            .is_ok());
        peer_task.abort();
        writer_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_writer_sends_fin_promptly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();

    let (mut peer_reader, _peer_tx, peer_task) =
        spawn_frame_channel(server, CONTROLLER_UUID, "abort-secret", 64);
    let (_local_reader, sender, writer_task) =
        spawn_frame_channel(client, "0123456789", "abort-secret", 64);

    sender.abort_writer();
    // Even though local `reader` (_local_reader) is still alive, shutdown() on write half sends TCP FIN.
    let eof = timeout(Duration::from_secs(3), peer_reader.read_frame()).await;
    assert!(
        eof.is_ok(),
        "peer should observe EOF promptly after abort_writer"
    );
    assert!(eof.unwrap().is_err());

    peer_task.abort();
    writer_task.abort();
}
