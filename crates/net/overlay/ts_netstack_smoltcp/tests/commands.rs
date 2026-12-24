//! Requests that wait for a place in a netstack's command queue.

use std::{thread, time::Duration};

use futures_util::FutureExt;
use smoltcp::time::Instant;
use ts_netstack_smoltcp::netcore::{Config, HasChannel, Netstack, NetstackControl};

/// A netstack with room for one command.
fn stack() -> Netstack {
    let config = Config {
        command_channel_capacity: Some(1),
        ..Default::default()
    };
    Netstack::new(config, Instant::ZERO)
}

/// A place that a request got just before it was given up goes to the next one.
#[test]
fn a_request_that_is_given_up_leaves_its_place() {
    let mut stack = stack();
    let channel = stack.command_channel();
    let count = || Box::pin(channel.socket_count());

    let mut first = count();
    assert!((&mut first).now_or_never().is_none());
    let (mut second, mut third) = (count(), count());
    assert!((&mut second).now_or_never().is_none());
    assert!((&mut third).now_or_never().is_none());
    stack.process_cmds();
    assert_eq!(first.now_or_never().expect("it is answered"), Ok(0));

    drop(second);
    assert!((&mut third).now_or_never().is_none());
    stack.process_cmds();
    assert_eq!(third.now_or_never().expect("it got the place"), Ok(0));
}

/// So does one that a blocked thread waits for.
#[test]
fn a_blocked_thread_gets_the_place_of_a_request_that_is_given_up() {
    let mut stack = stack();
    let channel = stack.command_channel();
    let mut first = Box::pin(channel.socket_count());
    assert!((&mut first).now_or_never().is_none());
    let mut second = Box::pin(channel.socket_count());
    assert!((&mut second).now_or_never().is_none());

    let blocked = channel.clone();
    let blocked = thread::spawn(move || blocked.socket_count_blocking());
    thread::sleep(Duration::from_millis(50));
    stack.process_cmds();
    drop(second);

    for _ in 0..500 {
        if blocked.is_finished() {
            assert_eq!(blocked.join().unwrap(), Ok(0));
            return;
        }
        stack.process_cmds();
        thread::sleep(Duration::from_millis(10));
    }
    panic!("it still waits");
}

/// Nobody waits for a place in the queue of a netstack that is gone.
#[test]
fn waiting_ends_with_the_netstack() {
    let stack = stack();
    let channel = stack.command_channel();
    let mut requests: Vec<_> = (0..3).map(|_| Box::pin(channel.socket_count())).collect();
    for request in &mut requests {
        assert!(request.now_or_never().is_none());
    }
    let blocked = channel.clone();
    let blocked = thread::spawn(move || blocked.socket_count_blocking());
    thread::sleep(Duration::from_millis(50));

    drop(stack);
    for request in requests {
        assert!(request.now_or_never().expect("it ends").is_err());
    }
    for _ in 0..500 {
        if blocked.is_finished() {
            assert!(blocked.join().unwrap().is_err());
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("it still waits");
}
