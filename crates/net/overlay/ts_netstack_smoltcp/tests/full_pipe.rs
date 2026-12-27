//! A netstack whose pipe is full waits for room, rather than ask for it again and again.
#![cfg(feature = "tokio")]

use core::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use std::sync::OnceLock;

use smoltcp::{phy::Medium, time::Instant};
use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev,
    netcore::{HasChannel, NetstackControl},
    netsock::{CreateSocket, TcpStream},
};

/// Fewer than the segments that a connection begins with.
const LIMIT: usize = 4;

/// Far more than fits the pipe, and less than the send buffer.
const SIZE: usize = 40_000;

/// How often the client's stack looked at the clock, which it does at least once a round.
static ROUNDS: AtomicUsize = AtomicUsize::new(0);

fn clock() -> Instant {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    Instant::from_micros(
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_micros() as i64,
    )
}

/// Waits for `it`, which should be done soon.
async fn soon<T>(what: &str, it: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(Duration::from_secs(5), it).await;
    done.unwrap_or_else(|_| panic!("{what} takes too long"))
}

async fn receive(stream: &TcpStream, size: usize) {
    let mut received = 0;
    while received < size {
        received += stream.recv_bytes().await.unwrap().len();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_pipe_does_not_keep_the_stack_busy() {
    fill_a_pipe(|stack| drop(stack.spawn_tokio())).await;
    // This one looks at the device every 100 ms.
    fill_a_pipe(|stack| drop(stack.spawn_threaded(Duration::from_millis(100)))).await;
}

async fn fill_a_pipe(spawn: fn(Netstack<WakingPipeDev>)) {
    let (client_at, server_at): (SocketAddr, SocketAddr) = (
        "100.64.0.2:32768".parse().unwrap(),
        "100.64.0.1:80".parse().unwrap(),
    );
    let (near, mut from_client) = WakingPipe::bounded(LIMIT);
    let (far, from_server) = WakingPipe::bounded(100);
    let dev = |pipe| WakingPipeDev::new(pipe, Medium::Ip, 1280);
    let client = Netstack::with_clock(dev(near), Default::default(), &|| {
        ROUNDS.fetch_add(1, Ordering::Relaxed);
        clock()
    });
    let server = Netstack::with_clock(dev(far), Default::default(), &clock);
    let (client_channel, server_channel) = (client.command_channel(), server.command_channel());
    spawn(client);
    server.spawn_tokio();
    client_channel.set_ips([client_at.ip()]).await.unwrap();
    server_channel.set_ips([server_at.ip()]).await.unwrap();

    let (to_server, mut from_server) = (from_server.tx, from_server.rx);
    let to_client = from_client.tx;
    tokio::spawn(async move {
        while let Some(packet) = from_server.recv_async().await {
            to_client.send_packet_async(packet).await;
        }
    });
    let listener = server_channel.tcp_listen(server_at).await.unwrap();
    let connect = async {
        tokio::join!(
            client_channel.tcp_connect(client_at, server_at),
            listener.accept()
        )
    };
    let carry = async {
        while let Some(packet) = from_client.rx.recv_async().await {
            to_server.send_packet_async(packet).await;
        }
        unreachable!("the client's stack is still there")
    };
    let (client, server) = tokio::select! {
        streams = soon("connecting", connect) => streams,
        () = carry => unreachable!(),
    };
    let (client, server) = (client.unwrap(), server.unwrap());

    // Nobody takes what it sends now.
    assert_eq!(client.send(&vec![7; SIZE]).await.unwrap(), SIZE);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(from_client.rx.len(), LIMIT);
    let before = ROUNDS.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let rounds = ROUNDS.load(Ordering::Relaxed) - before;
    assert!(rounds < 20, "{rounds} rounds in a second, for nothing");

    // It still takes commands.
    soon("a command", client_channel.set_ips([client_at.ip()]))
        .await
        .unwrap();

    // Once there is room it goes on, and what came for it meanwhile gets its answer.
    let send_back = async { assert_eq!(server.send(&vec![7; SIZE]).await.unwrap(), SIZE) };
    soon("sending back", send_back).await;
    tokio::spawn(async move {
        while let Some(packet) = from_client.rx.recv_async().await {
            to_server.send_packet_async(packet).await;
        }
    });
    let both = async { tokio::join!(receive(&server, SIZE), receive(&client, SIZE)) };
    soon("the data", both).await;
}
