//! A netstack knows what time it is when a packet comes in, however long it waited for that.
#![cfg(feature = "tokio")]

use core::{net::SocketAddr, time::Duration};
use std::sync::OnceLock;

use smoltcp::{phy::Medium, time::Instant};
use tokio::{sync::mpsc, time};
use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev, WakingPipeReceiver, WakingPipeSender,
    netcore::{HasChannel, NetstackControl},
    netsock::CreateSocket,
};

const ONE_WAY: Duration = Duration::from_millis(25);

const SIZE: usize = 8_000_000;

/// The time of the runtime, which only goes on when nothing is left to do.
fn clock() -> Instant {
    static START: OnceLock<time::Instant> = OnceLock::new();
    let start = START.get_or_init(time::Instant::now);
    Instant::from_micros(start.elapsed().as_micros() as i64)
}

fn stack() -> (Netstack<WakingPipeDev>, WakingPipe) {
    let (near, far) = WakingPipe::unbounded();
    let dev = WakingPipeDev::new(near, Medium::Ip, 1280);
    let stack = Netstack::with_clock(dev, Default::default(), &clock);
    (stack, far)
}

/// Passes on what a netstack sends, [`ONE_WAY`] later.
fn pass_on(mut from: WakingPipeReceiver, to: WakingPipeSender) {
    let (send, mut under_way) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(packet) = from.recv_async().await {
            send.send((time::Instant::now() + ONE_WAY, packet)).unwrap();
        }
    });
    tokio::spawn(async move {
        while let Some((arrives, packet)) = under_way.recv().await {
            time::sleep_until(arrives).await;
            to.send_packet_async(packet).await;
        }
    });
}

/// The buffers grow with what fits a round trip. If the time spent waiting for its end is missing, they hardly do, and the
/// peer looks like one that is near.
#[tokio::test(start_paused = true)]
async fn a_long_round_trip_is_measured_in_full() {
    let (client_at, server_at): (SocketAddr, SocketAddr) = (
        "100.64.0.2:32768".parse().unwrap(),
        "100.64.0.1:80".parse().unwrap(),
    );
    let ((client, client_end), (server, server_end)) = (stack(), stack());
    let (client_channel, server_channel) = (client.command_channel(), server.command_channel());
    pass_on(client_end.rx, server_end.tx);
    pass_on(server_end.rx, client_end.tx);
    client.spawn_tokio();
    server.spawn_tokio();
    client_channel.set_ips([client_at.ip()]).await.unwrap();
    server_channel.set_ips([server_at.ip()]).await.unwrap();

    let listener = server_channel.tcp_listen(server_at).await.unwrap();
    let (client, server) = tokio::join!(
        client_channel.tcp_connect(client_at, server_at),
        listener.accept()
    );
    let (client, server) = (client.unwrap(), server.unwrap());

    let start = time::Instant::now();
    let send = async {
        let data = vec![7; SIZE];
        let mut sent = 0;
        while sent < SIZE {
            sent += client.send(&data[sent..]).await.unwrap();
        }
    };
    let receive = async {
        let mut received = 0;
        while received < SIZE {
            received += server.recv_bytes().await.unwrap().len();
        }
    };
    tokio::join!(send, receive);
    // With a window of 64 KiB it takes 122 round trips. One that grows needs about 10.
    let round_trips = start.elapsed().as_secs_f64() / (2.0 * ONE_WAY.as_secs_f64());
    assert!(round_trips < 25.0, "{round_trips} round trips");
}
