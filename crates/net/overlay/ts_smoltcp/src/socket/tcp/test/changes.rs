//! Tests of what this copy does otherwise than the original.

use super::*;

const MSS: usize = 100;

/// An established socket that has `len` octets to send, to a remote with selective ACK and a large window.
fn sending(len: usize) -> TestSocket {
    let mut s = socket_established_with_buffer_sizes(len, 64);
    s.remote_has_sack = true;
    s.remote_mss = MSS;
    s.remote_win_len = 60_000;
    s.set_nagle_enabled(false);
    // A round trip of 100 ms.
    s.rtte.sample(100);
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

/// Has the remote tell that it has all segments before `next`, and those in `ranges`.
fn ack(s: &mut TestSocket, time: i64, next: usize, ranges: &[(usize, usize)]) {
    let seq = |segment: usize| LOCAL_SEQ + 1 + segment * MSS;
    let mut sack_ranges = [None; 3];
    for (range, (start, end)) in sack_ranges.iter_mut().zip(ranges) {
        *range = Some((seq(*start).0 as u32, seq(*end).0 as u32));
    }
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(seq(next)),
        window_len: 60_000,
        sack_ranges,
        ..SEND_TEMPL
    };
    assert_eq!(send(s, Instant::from_millis(time), &repr), None);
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

/// Only what the remote lacks is sent again, all of it within a round trip.
#[test]
fn all_that_is_missing_is_sent_again_at_once() {
    let mut s = sending(20 * MSS);
    s.set_congestion_control(CongestionControl::None);
    assert_eq!(sent_whole(&mut s, 0), (0..20).collect::<Vec<_>>());

    ack(&mut s, 100, 2, &[(3, 5)]);
    assert_eq!(sent(&mut s, 100), [], "two segments after it: it may be late");
    ack(&mut s, 100, 2, &[(9, 20), (6, 8), (3, 5)]);
    assert_eq!(sent_whole(&mut s, 101), [2, 5, 8]);
    ack(&mut s, 200, 5, &[(9, 20), (6, 8)]);
    assert_eq!(sent(&mut s, 200), []);
    ack(&mut s, 201, 20, &[]);
    assert!(s.recovery.is_none());
}

/// A segment that is lost once more is sent a third time, without waiting for the timer.
#[test]
fn a_segment_lost_twice_is_sent_again() {
    let mut s = sending(30 * MSS);
    s.remote_win_len = 10 * MSS;
    s.set_congestion_control(CongestionControl::None);
    assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
    ack(&mut s, 100, 0, &[(1, 10)]);
    // With it goes as much as has arrived, not the whole window.
    assert_eq!(sent_whole(&mut s, 100), [0, 10, 11, 12, 13, 14, 15, 16, 17, 18]);
    ack(&mut s, 199, 0, &[(1, 12)]);
    assert!(!sent_whole(&mut s, 199).contains(&0));
    ack(&mut s, 200, 0, &[(1, 13)]);
    assert_eq!(sent_whole(&mut s, 200)[0], 0);
}

/// If several are lost once more, all go again within a round trip, whether later ones or new data tell of it.
#[test]
fn several_segments_lost_twice_are_sent_again_at_once() {
    let mut s = sending(60 * MSS);
    s.remote_win_len = 20 * MSS;
    s.set_congestion_control(CongestionControl::None);
    assert_eq!(sent_whole(&mut s, 0), (0..20).collect::<Vec<_>>());
    ack(&mut s, 100, 0, &[(8, 20)]);
    // Only the old ones, not the new data that goes with them.
    let old = |s: &mut TestSocket, time| {
        let mut segments = sent_whole(s, time);
        segments.retain(|&it| it < 20);
        segments
    };
    assert_eq!(old(&mut s, 100), (0..8).collect::<Vec<_>>());

    ack(&mut s, 200, 0, &[(6, 20)]);
    assert_eq!(old(&mut s, 200), [], "two later ones have arrived: the others may be late");
    let newest = (s.remote_last_seq - (LOCAL_SEQ + 1)) / MSS;
    let mut third = vec![];
    for (time, start, end) in [(201, 5, 20), (202, 4, 20), (203, 4, 21), (204, 4, 22)] {
        ack(&mut s, time, 0, &[(start, end)]);
        third.extend(old(&mut s, time));
    }
    assert_eq!(third, [0, 1, 2, 3]);

    // What was sent after them arrives, but none of them.
    ack(&mut s, 210, 0, &[(4, newest)]);
    assert_eq!(old(&mut s, 210), []);
    ack(&mut s, 303, 0, &[(4, newest + 2)]);
    assert_eq!(old(&mut s, 303), []);
    ack(&mut s, 304, 0, &[(4, newest + 7)]);
    assert_eq!(old(&mut s, 304), [0, 1, 2, 3]);
    ack(&mut s, 404, newest + 7, &[]);
    assert!(old(&mut s, 404).is_empty());
}

/// After a timeout, what the remote has reported isn't sent again. It begins with one segment.
#[test]
fn a_timeout_spares_what_arrived() {
    let mut s = sending(8 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    assert_eq!(sent_whole(&mut s, 0), (0..8).collect::<Vec<_>>());
    ack(&mut s, 100, 0, &[(4, 6)]);
    assert_eq!(sent(&mut s, 100), []);

    assert_eq!(sent_whole(&mut s, 500), [0]);
    ack(&mut s, 600, 1, &[(4, 6)]);
    assert_eq!(sent_whole(&mut s, 600), [1, 2]);
    ack(&mut s, 700, 3, &[(4, 6)]);
    assert_eq!(sent_whole(&mut s, 700), [3, 6, 7]);
    ack(&mut s, 800, 8, &[]);
    assert!(s.tx_buffer.is_empty() && s.recovery.is_none());
}

/// A remote may drop what it had reported (RFC 2018). It gets that again then.
#[test]
fn what_the_remote_dropped_is_sent_again() {
    let mut s = sending(8 * MSS);
    s.set_congestion_control(CongestionControl::None);
    assert_eq!(sent_whole(&mut s, 0), (0..8).collect::<Vec<_>>());
    ack(&mut s, 100, 0, &[(2, 8)]);
    assert_eq!(sent_whole(&mut s, 100), [0, 1]);
    ack(&mut s, 200, 2, &[]);
    assert_eq!(sent(&mut s, 200), []);
    assert_eq!(sent_whole(&mut s, 2000), (2..8).collect::<Vec<_>>());
}

/// Once segments were only late, a missing one gets a quarter of a round trip before it's sent again. The congestion
/// window is as if nothing had happened.
#[test]
fn late_segments_do_not_count_as_lost() {
    let mut s = sending(40 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    let window = |s: &TestSocket| s.congestion_controller.inner().window();
    assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());

    ack(&mut s, 100, 0, &[(1, 4)]);
    assert_eq!(sent_whole(&mut s, 100)[0], 0);
    assert!(window(&s) < 11 * MSS);
    ack(&mut s, 103, 4, &[]);
    assert!(window(&s) >= 13 * MSS, "{}", window(&s));
    sent(&mut s, 103);

    ack(&mut s, 110, 4, &[(5, 8)]);
    assert!(!sent_whole(&mut s, 110).contains(&4));
    ack(&mut s, 113, 8, &[]);
    assert!(s.recovery.is_none() && s.late.is_none());
    sent(&mut s, 113);

    // But one that doesn't come is sent again, also if nothing else arrives.
    ack(&mut s, 120, 8, &[(9, 12)]);
    assert!(!sent_whole(&mut s, 120).contains(&8));
    let Some((_, lost_at)) = s.late else {
        panic!("it waits")
    };
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Time(lost_at));
    assert!(lost_at <= Instant::from_millis(150));
    assert_eq!(sent_whole(&mut s, lost_at.total_millis())[0], 8);
}

/// When the congestion window leaves room for part of a segment only, that waits.
#[test]
fn no_small_segments_within_a_larger_send() {
    let mut s = sending(10 * MSS + 30);
    s.remote_win_len = 5 * MSS + 50;
    assert_eq!(sent_whole(&mut s, 0), [0, 1, 2, 3, 4]);
    ack(&mut s, 100, 5, &[]);
    assert_eq!(sent(&mut s, 100), [(5, 1.0), (6, 1.0), (7, 1.0), (8, 1.0), (9, 1.0), (10, 0.3)]);
}

/// An ACK tells of up to three ranges, beginning with the newest.
#[test]
fn acks_tell_of_several_ranges() {
    let mut s = socket_established();
    s.remote_has_sack = true;
    let at = |offset: usize| REMOTE_SEQ + 1 + offset;
    let mut ranges = [None; 3];
    for offset in [10, 20, 30, 40] {
        let reply = send(
            &mut s,
            Instant::ZERO,
            &TcpRepr {
                seq_number: at(offset),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: b"12345",
                ..SEND_TEMPL
            },
        );
        ranges = reply.expect("a gap is ACKed at once").sack_ranges;
    }
    let range = |offset| Some((at(offset).0 as u32, at(offset + 5).0 as u32));
    assert_eq!(ranges, [range(40), range(30), range(20)]);
}

/// What is left after an advance is counted from there, whether it ends in a hole, in data or after all of it.
#[test]
fn an_assembler_advances() {
    for (size, left) in [
        (0, &[(10, 20), (30, 35)][..]),
        (4, &[(6, 16), (26, 31)]),
        (13, &[(0, 7), (17, 22)]),
        (20, &[(10, 15)]),
        (32, &[(0, 3)]),
        (50, &[]),
    ] {
        let mut assembler = Assembler::new();
        assembler.add(10, 10).unwrap();
        assembler.add(30, 5).unwrap();
        assembler.advance(size);
        assert_eq!(assembler.iter_data().collect::<Vec<_>>(), left, "{size}");
    }
}

/// A socket whose handshake took `timeouts` retransmissions, and that has data to send now, to a remote that takes 100
/// octets at once. It connects or listens. Returns when it got the last packet of the handshake.
fn established_after(timeouts: u32, connects: bool) -> (TestSocket, i64) {
    let mut s = socket_with_buffer_sizes(40 * MSS, 64);
    s.set_congestion_control(CongestionControl::Cubic);
    let syn = TcpRepr {
        control: TcpControl::Syn,
        seq_number: REMOTE_SEQ,
        ack_number: None,
        max_seg_size: Some(MSS as u16),
        window_len: 60_000,
        sack_permitted: true,
        ..SEND_TEMPL
    };
    if connects {
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
    } else {
        s.listen(LISTEN_END).unwrap();
        send(&mut s, Instant::ZERO, &syn);
    }

    let mut time = 0;
    assert_eq!(control_sent(&mut s, time), 1);
    for timeout in 0..timeouts {
        time += 1000 << timeout;
        assert_eq!(control_sent(&mut s, time - 1), 0);
        assert_eq!(control_sent(&mut s, time), 1);
    }
    time += 100;
    let ack_number = Some(s.local_seq_no + 1);
    let last = if connects {
        TcpRepr { ack_number, ..syn }
    } else {
        TcpRepr {
            control: TcpControl::None,
            seq_number: REMOTE_SEQ + 1,
            ack_number,
            window_len: 60_000,
            ..SEND_TEMPL
        }
    };
    send(&mut s, Instant::from_millis(time), &last);
    assert_eq!(s.state, State::Established);
    s.send_slice(&[0; 40 * MSS]).unwrap();
    (s, time)
}

/// Has the remote tell that it has the first `segments` of the data.
fn ack_from(s: &mut TestSocket, time: i64, first: TcpSeqNumber, segments: usize) {
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(first + segments * MSS),
        window_len: 60_000,
        ..SEND_TEMPL
    };
    assert_eq!(send(s, Instant::from_millis(time), &repr), None);
}

/// How many packets `s` sends at `time`.
fn control_sent(s: &mut TestSocket, time: i64) -> usize {
    s.cx.set_now(Instant::from_millis(time));
    let mut count = 0;
    loop {
        let before = count;
        s.socket
            .dispatch(&mut s.cx, |_, _, _| {
                count += 1;
                Ok::<_, ()>(())
            })
            .unwrap();
        if count == before {
            return count;
        }
    }
}

/// On a path whose round trip is longer than the first timeout, the handshake is sent again although nothing was lost.
/// The connection begins as fast as any other then (RFC 6928 section 2).
#[test]
fn a_late_answer_to_the_handshake_is_no_loss() {
    for connects in [true, false] {
        let (mut s, time) = established_after(1, connects);
        let first = s.local_seq_no;
        assert_eq!(control_sent(&mut s, time), 10, "connects: {connects}");
        assert_eq!(s.congestion_controller.inner().window(), 10 * MSS);
        ack_from(&mut s, time + 1100, first, 10);
        assert_eq!(control_sent(&mut s, time + 1100), 20, "slow start goes on");
    }
}

/// The first data has 3 s to be acknowledged then, as the round trip isn't known yet (RFC 6298 section 5.7).
#[test]
fn after_a_late_answer_the_first_data_has_more_time() {
    let (mut s, time) = established_after(1, true);
    assert_eq!(control_sent(&mut s, time), 10);
    assert_eq!(control_sent(&mut s, time + 2999), 0);
    assert_eq!(control_sent(&mut s, time + 3000), 1);
}

/// If it is lost more than once, the path may be full. The connection begins with one segment, in slow start.
#[test]
fn a_handshake_that_is_lost_twice_makes_it_careful() {
    for connects in [true, false] {
        let (mut s, time) = established_after(2, connects);
        let first = s.local_seq_no;
        assert_eq!(control_sent(&mut s, time), 1, "connects: {connects}");
        for (round, acked) in [(1, 1), (2, 3), (3, 7)] {
            let now = time + round * 100;
            ack_from(&mut s, now, first, acked);
            assert_eq!(control_sent(&mut s, now), 1 << round);
        }
    }
}

/// A listener that goes on after a handshake that failed doesn't hold that against the next connection.
#[test]
fn a_failed_handshake_does_not_slow_the_next() {
    let mut s = socket_with_buffer_sizes(40 * MSS, 64);
    s.listen(LISTEN_END).unwrap();
    let syn = TcpRepr {
        control: TcpControl::Syn,
        seq_number: REMOTE_SEQ,
        ack_number: None,
        ..SEND_TEMPL
    };
    send(&mut s, Instant::ZERO, &syn);
    assert_eq!(control_sent(&mut s, 0), 1);
    assert_eq!(control_sent(&mut s, 1000), 1);
    let rst = TcpRepr {
        control: TcpControl::Rst,
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(s.local_seq_no + 1),
        ..SEND_TEMPL
    };
    send(&mut s, Instant::from_millis(1100), &rst);
    assert_eq!(s.state, State::Listen);

    send(&mut s, Instant::from_millis(2000), &syn);
    assert_eq!(control_sent(&mut s, 2000), 1);
    assert_eq!(control_sent(&mut s, 3000), 1);
}
