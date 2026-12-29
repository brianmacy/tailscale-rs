//! What happens when the memory that all TCP connections share is used up.
#![cfg(feature = "tokio")]

use core::{net::SocketAddr, time::Duration};

use tokio::time::timeout;
use ts_netstack_smoltcp::{
    netcore::{Config, HasChannel, NetstackControl},
    netsock::CreateSocket,
    piped,
};

const COUNT: u16 = 40;

/// A write waits while other connections have all of the memory, and goes on once they are read, on stacks that run by
/// themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_goes_on_when_others_give_memory_back() {
    let mut config = Config::default();
    let (client, mut client_end) = piped(config.clone());
    // Too little for the smallest buffer of each connection.
    config.tcp.buffer_memory = 256 * 1024;
    let (server, mut server_end) = piped(config);
    let (client_channel, server_channel) = (client.command_channel(), server.command_channel());
    let _stacks = (client.spawn_tokio(), server.spawn_tokio());
    tokio::spawn(async move {
        // A packet that finds no room is lost, and sent again.
        let there = async {
            while let Some(packet) = client_end.rx.recv_async().await {
                server_end.tx.try_send(&packet);
            }
        };
        let back = async {
            while let Some(packet) = server_end.rx.recv_async().await {
                client_end.tx.try_send(&packet);
            }
        };
        tokio::join!(there, back)
    });
    let from: SocketAddr = ([100, 64, 0, 2], 2000).into();
    let to: SocketAddr = ([100, 64, 0, 1], 80).into();
    client_channel.set_ips([from.ip()]).await.unwrap();
    server_channel.set_ips([to.ip()]).await.unwrap();

    let listener = server_channel.tcp_listen(to).await.unwrap();
    let (mut accepted, mut connected) = (vec![], vec![]);
    for i in 0..=COUNT {
        let from = SocketAddr::new(from.ip(), from.port() + i);
        let (to, from) = tokio::join!(listener.accept(), client_channel.tcp_connect(from, to));
        accepted.push(to.unwrap());
        connected.push(from.unwrap());
    }
    let (writer, reader) = (accepted.pop().unwrap(), connected.pop().unwrap());
    tokio::spawn(async move { while reader.recv_bytes().await.is_ok() {} });
    for stream in connected {
        tokio::spawn(async move { while stream.send(&[1; 16 * 1024]).await.is_ok() {} });
    }
    // How long it takes until the others have it all differs from run to run. What they leave is too little for one of
    // their packets, but a few octets would fit. So this writes as much as the smallest buffer holds.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let write = loop {
        let mut write = Box::pin(writer.send(&[2; 4096]));
        let written = timeout(Duration::from_millis(300), &mut write).await;
        if written.is_err() {
            break write;
        }
        let memory = server_channel.tcp_memory().await.unwrap();
        assert!(
            tokio::time::Instant::now() < deadline,
            "there is always memory: {memory:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    for stream in accepted {
        tokio::spawn(async move { while stream.recv_bytes().await.is_ok() {} });
    }
    let written = timeout(Duration::from_secs(5), write).await;
    let memory = server_channel.tcp_memory().await.unwrap();
    let written = written.unwrap_or_else(|_| panic!("it still waits: {memory:?}"));
    assert_eq!(written.unwrap(), 4096);
}
