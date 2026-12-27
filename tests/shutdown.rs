//! A device that is shut down leaves no tasks or sockets behind, so that an application can stop one device and
//! start another in the same process. Needs no tailnet: the control server it is given doesn't answer.

use std::time::Duration;

use tailscale::{Config, Device, ShutdownStatus};

const ROUNDS: usize = 20;
const LIMIT: Duration = Duration::from_secs(5);

/// The tasks alive in this runtime.
fn tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// The file descriptors open in this process: sockets among them.
fn descriptors() -> usize {
    std::fs::read_dir("/dev/fd").unwrap().count()
}

async fn start_and_stop() {
    let config = Config {
        // Nothing listens there: the device goes on trying, with its tasks and sockets.
        control_server_url: "http://127.0.0.1:9".parse().unwrap(),
        ..Default::default()
    };
    let device = Device::new(&config, None).await.unwrap();
    // Let everything start that starts after a while.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(device.shutdown(Some(LIMIT)).await, ShutdownStatus::Success);
}

/// Waits briefly for what ends on its own after a shutdown, such as a task that is being cancelled.
async fn settle(tasks_before: usize) {
    for _ in 0..50 {
        if tasks() <= tasks_before {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_is_shut_down_leaves_nothing_running() {
    // Once, for what is made once per process.
    start_and_stop().await;
    let (tasks_before, descriptors_before) = (tasks(), descriptors());

    for _ in 0..ROUNDS {
        start_and_stop().await;
    }
    settle(tasks_before).await;

    let (tasks_after, descriptors_after) = (tasks(), descriptors());
    assert!(
        tasks_after <= tasks_before,
        "{} tasks left after {ROUNDS} devices",
        tasks_after - tasks_before
    );
    assert!(
        descriptors_after <= descriptors_before,
        "{} descriptors left after {ROUNDS} devices",
        descriptors_after - descriptors_before
    );
}
