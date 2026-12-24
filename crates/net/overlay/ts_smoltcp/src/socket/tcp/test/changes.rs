//! Tests of what this copy does otherwise than the original.

use super::*;

const MSS: usize = 100;

/// An established socket that has `len` octets to send, to a remote with a large window.
fn sending(len: usize) -> TestSocket {
    let mut s = socket_established_with_buffer_sizes(len, 64);
    s.remote_mss = MSS;
    s.remote_win_len = 60_000;
    s.set_nagle_enabled(false);
    s.send_slice(&vec![0; len]).unwrap();
    s
}

/// The segments that `s` sends at `time`, as the number of the first one in them and how many they are.
fn sent(s: &mut TestSocket, time: i64) -> Vec<(usize, f32)> {
    s.cx.set_now(Instant::from_millis(time));
    let mut segments = vec![];
    loop {
        let before = segments.len();
        s.socket
            .dispatch(&mut s.cx, |_, _, (_, repr)| {
                let first = (repr.seq_number - (LOCAL_SEQ + 1)) / MSS;
                segments.push((first, repr.payload.len() as f32 / MSS as f32));
                Ok::<_, ()>(())
            })
            .unwrap();
        if segments.len() == before {
            return segments;
        }
    }
}

/// Only the first segments' numbers, if all are whole.
fn sent_whole(s: &mut TestSocket, time: i64) -> Vec<usize> {
    let whole = |(first, len)| {
        assert_eq!(len, 1.0);
        first
    };
    sent(s, time).into_iter().map(whole).collect()
}

/// Ten segments may go before the first ACK (RFC 6928).
#[test]
fn a_connection_begins_with_ten_segments() {
    for mss in [100, 1240, 1460] {
        let mut s = sending(20 * MSS);
        s.set_congestion_control(CongestionControl::Cubic);
        s.congestion_controller.inner_mut().set_mss(mss);
        assert_eq!(s.congestion_controller.inner().window(), 10 * mss);
    }
    let mut s = sending(20 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
}
