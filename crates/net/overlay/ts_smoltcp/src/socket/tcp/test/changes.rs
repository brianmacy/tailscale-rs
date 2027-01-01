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
    assert_eq!(
        sent(&mut s, 100),
        [],
        "two segments after it: it may be late"
    );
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
    assert_eq!(
        sent_whole(&mut s, 100),
        [0, 10, 11, 12, 13, 14, 15, 16, 17, 18]
    );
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
    assert_eq!(
        old(&mut s, 200),
        [],
        "two later ones have arrived: the others may be late"
    );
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
    for time in 121..lost_at.total_millis() {
        assert!(!sent_whole(&mut s, time).contains(&8));
    }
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
    assert_eq!(
        sent(&mut s, 100),
        [(5, 1.0), (6, 1.0), (7, 1.0), (8, 1.0), (9, 1.0), (10, 0.3)]
    );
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

/// However many gaps a remote tells of, nothing that it has is sent again.
#[test]
fn many_gaps_are_remembered() {
    const SEGMENTS: usize = 400;
    let mut s = sending(SEGMENTS * MSS);
    s.remote_win_len = SEGMENTS * MSS;
    s.remote_mss = MSS;
    s.set_congestion_control(CongestionControl::None);
    // The limit is for segments of 536 octets at least.
    s.tx_buffer = SocketBuffer::new(vec![0; 1 << 20]);
    s.send_slice(&vec![0; SEGMENTS * MSS]).unwrap();
    assert_eq!(sent_whole(&mut s, 0), (0..SEGMENTS).collect::<Vec<_>>());
    // Every other one is lost.
    let mut again = vec![];
    for segment in (1..SEGMENTS).step_by(2) {
        ack(&mut s, 100, 0, &[(segment, segment + 1)]);
        again.extend(sent_whole(&mut s, 100));
    }
    for time in 101..200 {
        again.extend(sent_whole(&mut s, time));
    }
    // The last ones may only be late.
    let lost = (0..SEGMENTS - 4).step_by(2).collect::<Vec<_>>();
    assert_eq!(again, lost);
}

/// A remote that sends tiny pieces with gaps between them gets only so many ranges, all of them count as memory, and
/// that is given back once the gaps are filled.
#[test]
fn tiny_pieces_take_little_memory() {
    const WINDOW: usize = 1 << 20;
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(WINDOW, WINDOW, &memory);
    let limit = Ranges::limit(WINDOW, DEFAULT_MSS);
    for i in 0..2 * limit {
        arrive(&mut s, 0, 2 * i + 1, 1);
    }
    assert_eq!(s.assembler.count(), limit);
    let ranges = memory.used() - s.rx_buffer.capacity();
    assert!(
        (limit - 2 * ranges::LEAST..=2 * limit).contains(&(ranges / ranges::RANGE_SIZE)),
        "{ranges} octets for {limit} ranges"
    );

    // What comes next in order is taken all the same.
    arrive(&mut s, 0, 0, 1);
    assert_eq!(s.recv_queue(), 2);
    arrive(&mut s, 0, 2, 2 * limit);
    assert!(s.assembler.is_empty());
    assert_eq!(memory.used(), s.rx_buffer.capacity());
}

/// If there is no memory for more ranges, there are no more, but the first ones always have some.
#[test]
fn ranges_need_memory() {
    let memory = BufferMemory::new(1 << 16);
    let mut s = growing(1 << 20, 1 << 20, &memory);
    for i in 0..1000 {
        arrive(&mut s, 0, 2 * i + 1, 1);
    }
    let count = s.assembler.count();
    assert!((2 * ranges::LEAST..1000).contains(&count), "{count}");
    assert!(memory.used() <= memory.limit());
    drop(s);
    assert_eq!(memory.used(), 0);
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
        let sent: usize = (1100..1800).map(|ms| control_sent(&mut s, time + ms)).sum();
        assert_eq!(sent, 20, "slow start goes on");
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

/// The answer to the handshake's second packet says nothing about the data, so that isn't sent again for it.
#[test]
fn a_second_answer_to_the_handshake_does_not_draw_resends() {
    let (mut s, time) = established_after(1, true);
    assert_eq!(control_sent(&mut s, time), 10);
    heard_from(&mut s, time + 1000, b"");
    assert_eq!(control_sent(&mut s, time + 1000), 0);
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

/// An established connection whose buffers grow from `first` to `max` octets, to a remote with a large window.
fn growing(first: usize, max: usize, memory: &BufferMemory) -> TestSocket {
    let mut s = socket_established_with_buffer_sizes(0, 0);
    s.state = State::Closed;
    s.set_buffer_growth(first, max, max, memory.clone());
    s.state = State::Established;
    s.remote_has_sack = true;
    s.remote_mss = MSS;
    s.remote_win_len = 1 << 20;
    s.remote_win_scale = Some(0);
    s.window_end = Some(REMOTE_SEQ + 1 + first);
    // A round trip of 100 ms.
    s.rtte.sample(100);
    s
}

/// Has the remote send `len` octets that begin `offset` octets into its data. Returns the answer, if there is one.
fn arrive(s: &mut TestSocket, time: i64, offset: usize, len: usize) -> Option<TcpRepr<'static>> {
    s.rtte.measured_at = Some(Instant::from_millis(time));
    let payload = vec![7; len];
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1 + offset,
        ack_number: Some(s.local_seq_no),
        payload: &payload,
        ..SEND_TEMPL
    };
    send(s, Instant::from_millis(time), &repr)
}

/// Has the application read all that is there.
fn read_all(s: &mut TestSocket) -> usize {
    let mut len = 0;
    while s.can_recv() {
        len += s.recv(|data| (data.len(), data.len())).unwrap();
    }
    len
}

/// Sends what is due, and returns the end of the window that the remote was offered.
fn offered(s: &mut TestSocket, time: i64) -> usize {
    sent(s, time);
    s.window_end.unwrap() - (REMOTE_SEQ + 1)
}

/// The window grows with what the application reads in a round trip, up to the limit of a connection.
#[test]
fn the_receive_buffer_grows_with_what_is_read() {
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(10_000, 50_000, &memory);
    let mut at = 0;
    let mut windows = vec![];
    for round in 0..12 {
        let window = offered(&mut s, round * 100) - at;
        windows.push(window);
        for part in 0..10 {
            arrive(&mut s, round * 100 + part, at, window / 10);
            at += window / 10;
            read_all(&mut s);
        }
    }
    assert_eq!(windows[0], 10_000);
    assert!(windows[4] > 40_000, "{windows:?}");
    assert!((49_000..=50_000).contains(&windows[11]), "{windows:?}");
}

/// It does not if the remote sends less than fits, nor if the application doesn't read.
#[test]
fn the_receive_buffer_does_not_grow_without_need() {
    let memory = BufferMemory::new(1 << 24);
    let mut slow = growing(10_000, 50_000, &memory);
    for round in 0..50 {
        arrive(&mut slow, round * 100, round as usize * 1000, 1000);
        sent(&mut slow, round * 100 + 50);
        assert_eq!(read_all(&mut slow), 1000);
    }
    assert_eq!(slow.recv_capacity(), 10_000);

    let mut unread = growing(10_000, 50_000, &memory);
    for round in 0..50 {
        arrive(&mut unread, round * 100, round as usize * 1000, 1000);
    }
    assert_eq!(
        (unread.recv_capacity(), unread.recv_queue()),
        (10_000, 10_000)
    );
}

/// The transmit buffer has room for twice the congestion window, between the first limit and the largest.
#[test]
fn the_transmit_buffer_grows_with_the_congestion_window() {
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(10_000, 50_000, &memory);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    s.congestion_controller
        .inner_mut()
        .set_remote_window(1 << 20);
    let data = vec![0; 100_000];
    assert_eq!(s.send_slice(&data).unwrap(), 10_000);
    assert_eq!(s.send_slice(&data).unwrap(), 0);
    let mut acked = 0;
    for round in 1..12 {
        let times = round * 100..round * 100 + 99;
        let segments: Vec<_> = times.flat_map(|time| sent_whole(&mut s, time)).collect();
        acked += segments.len();
        for next in segments {
            ack(&mut s, round * 100 + 99, next + 1, &[]);
        }
        s.send_slice(&data).unwrap();
        let window = s.congestion_controller.inner().window();
        assert_eq!(s.send_queue(), (2 * window).clamp(10_000, 50_000));
    }
    assert!(acked > 500);
    assert_eq!(s.send_queue(), 50_000);
}

/// Whatever connections do, their buffers don't take more than they may together. One more still gets some.
#[test]
fn all_buffers_share_one_limit() {
    let memory = BufferMemory::new(1_000_000);
    let mut connections: Vec<_> = (0..40).map(|_| growing(64_000, 500_000, &memory)).collect();
    assert_eq!(memory.used(), 0, "a connection without data takes nothing");
    let data = vec![0; 100_000];
    for (i, s) in connections.iter_mut().enumerate() {
        if i % 2 == 0 {
            // The remote doesn't read.
            s.send_slice(&data).unwrap();
        } else {
            // The application doesn't.
            for part in 0..64 {
                arrive(s, part, part as usize * 1000, 1000);
            }
        }
        assert!(memory.used() <= memory.limit());
    }
    assert!(memory.used() > 800_000);
    assert!(memory.dropped() > 0);

    let mut new = growing(64_000, 500_000, &memory);
    arrive(&mut new, 0, 0, 1000);
    assert_eq!(read_all(&mut new), 1000);

    drop(connections);
    drop(new);
    assert_eq!(memory.used(), 0);
}

/// A peer with many connections that nobody reads from gets half of the memory. The rest is for others.
#[test]
fn one_peer_does_not_take_the_memory_of_others() {
    let peer = |last| IpAddress::v4(100, 64, 0, last);
    for len in [1000, 60_000] {
        let memory = BufferMemory::new(1 << 20);
        let mut unread: Vec<_> = (0..400).map(|_| growing(65_536, 65_536, &memory)).collect();
        for s in &mut unread {
            s.set_peer(peer(1));
            arrive(s, 0, 0, len);
        }
        assert!(memory.dropped() > 0);
        assert!(memory.used() > memory.limit() / 4, "{}", memory.used());
        assert!(memory.used() <= memory.limit() / 2, "{}", memory.used());

        let dropped = memory.dropped();
        let mut other = growing(65_536, 65_536, &memory);
        other.set_peer(peer(2));
        arrive(&mut other, 0, 0, 60_000);
        assert_eq!((other.recv_queue(), memory.dropped()), (60_000, dropped));

        // What a peer gives back, it may have again, and so may another.
        drop((unread, other));
        assert_eq!(memory.used(), 0);
        let mut again = growing(65_536, 65_536, &memory);
        again.set_peer(peer(1));
        arrive(&mut again, 0, 0, 60_000);
        again.set_peer(peer(2));
        assert_eq!((again.recv_queue(), memory.dropped()), (60_000, dropped));
    }
}

/// What finds no memory isn't acknowledged, but counted. It is taken when it comes again.
#[test]
fn data_without_memory_is_dropped_and_comes_again() {
    let memory = BufferMemory::new(20_000);
    let mut other = growing(8192, 8192, &memory);
    let mut s = growing(16_000, 16_000, &memory);
    other.send_slice(&[0; 8192]).unwrap();
    for part in 0..8 {
        arrive(&mut s, 0, part * 1000, 1000);
    }
    let (taken, dropped) = (s.recv_queue(), memory.dropped());
    assert!((1000..8000).contains(&taken), "{taken}");
    assert_eq!(dropped, 8 - taken / 1000);
    sent(&mut s, 50);
    assert_eq!(s.remote_last_ack, Some(REMOTE_SEQ + 1 + taken));

    drop(other);
    assert_eq!(memory.used(), s.rx_buffer.capacity());
    for at in (taken..8000).step_by(1000) {
        arrive(&mut s, 100, at, 1000);
    }
    assert_eq!((s.recv_queue(), memory.dropped()), (8000, dropped));
}

/// A write that found no memory says so, and the memory tells when it's worth trying again.
#[test]
fn a_write_without_memory_goes_on_once_some_is_back() {
    let memory = BufferMemory::new(6000);
    let mut other = growing(4096, 4096, &memory);
    let mut s = growing(4096, 4096, &memory);
    arrive(&mut other, 0, 0, 1000);
    assert!(!s.waits_for_memory());
    assert_eq!(s.send_slice(&[0; 3000]).unwrap(), 0);
    let returns = memory.returns();
    sent(&mut s, 0);
    assert!(s.waits_for_memory());
    assert_eq!(memory.returns(), returns);

    drop(other);
    assert_ne!(memory.returns(), returns);
    assert_eq!(s.send_slice(&[0; 3000]).unwrap(), 3000);
    assert!(!s.waits_for_memory());
}

/// If memory is scarce, a buffer gives back what it has as soon as it's empty, so that others needn't wait for it.
#[test]
fn an_empty_buffer_makes_way_for_others() {
    let memory = BufferMemory::new(1 << 20);
    let mut unread = growing(65_536, 65_536, &memory);
    arrive(&mut unread, 0, 0, 60_000);
    let mut connections: Vec<_> = (0..40).map(|_| growing(65_536, 65_536, &memory)).collect();
    for s in &mut connections {
        arrive(s, 0, 0, 60_000);
        assert_eq!(read_all(s), 60_000, "{} octets are taken", memory.used());
        sent(s, 1);
    }
    assert_eq!(memory.dropped(), 0);
    sent(&mut unread, 1);
    assert_eq!(read_all(&mut unread), 60_000);
}

/// A connection that is idle keeps no memory, whatever it had, and works on after that.
#[test]
fn an_idle_connection_gives_its_memory_back() {
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(10_000, 100_000, &memory);
    let mut at = 0;
    for round in 0..10 {
        let window = offered(&mut s, round * 100) - at;
        arrive(&mut s, round * 100, at, window);
        at += read_all(&mut s);
    }
    assert!(memory.used() > 60_000);
    let end = offered(&mut s, 1000);

    let mut time = 1000;
    let mut reviews = 0;
    while let PollAt::Time(due) = s.socket.poll_at(&mut s.cx) {
        time = due.total_millis();
        assert!(offered(&mut s, time) >= end);
        reviews += 1;
        assert!(reviews < 10, "it never rests");
    }
    assert_eq!(memory.used(), 0);
    assert!(time <= 31_000, "{time}");

    // The remote may still send all that it was offered, although the window would be smaller now.
    assert_eq!(s.recv_capacity(), 10_000);
    assert!(end - at > 60_000);
    let last = arrive(&mut s, time + 1000, end - 1000, 1000).unwrap();
    assert_eq!(last.ack_number, Some(REMOTE_SEQ + 1 + at));
    arrive(&mut s, time + 1000, at, end - at - 1000);
    assert_eq!(read_all(&mut s), end - at);
    assert!(offered(&mut s, time + 1001) >= end);
}

/// Nor does one that has ended, although the application still holds it. What it hasn't read yet stays.
#[test]
fn an_ended_connection_gives_its_memory_back() {
    let memory = BufferMemory::new(1 << 24);
    let rst = TcpRepr {
        control: TcpControl::Rst,
        seq_number: REMOTE_SEQ + 1 + 5000,
        ack_number: Some(LOCAL_SEQ + 1),
        ..SEND_TEMPL
    };
    for is_aborted in [true, false] {
        let mut s = growing(100_000, 100_000, &memory);
        arrive(&mut s, 0, 0, 5000);
        s.send_slice(&[0; 90_000]).unwrap();
        assert!(memory.used() > 95_000);
        if is_aborted {
            s.abort();
            assert_eq!(control_sent(&mut s, 1), 1);
        } else {
            send(&mut s, Instant::from_millis(1), &rst);
        }
        assert_eq!(s.state, State::Closed);
        assert!((5000..10_000).contains(&memory.used()), "{}", memory.used());
        assert_eq!(read_all(&mut s), 5000);
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
        assert_eq!(memory.used(), 0);
    }
}

/// If the limit is lower than before, the window's end stays until the limit reaches further.
#[test]
fn an_offered_window_is_never_taken_back() {
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(10_000, 100_000, &memory);
    s.window_end = Some(REMOTE_SEQ + 1 + 40_000);
    let mut last = 0;
    for part in 0..60 {
        arrive(&mut s, part * 1000, part as usize * 1000, 1000);
        assert_eq!(read_all(&mut s), 1000);
        let end = offered(&mut s, part * 1000 + 500);
        assert!(end >= last.max(40_000), "{end} after {last}");
        last = end;
    }
    assert!((69_000..71_000).contains(&last), "{last}");
}

/// The header holds the window in steps, so a later ACK can name a slightly earlier end than one before it. The remote
/// may still send up to the first, also while the ACK for that waits.
#[test]
fn a_window_is_filled_to_its_first_end() {
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(65_536, 1 << 23, &memory);
    s.set_ack_delay(Some(Duration::from_millis(10)));
    assert_eq!(s.remote_win_shift, 8);
    arrive(&mut s, 0, 0, 64_500);
    assert_eq!(offered(&mut s, 50), 65_536);
    let named = 64_500 + ((s.remote_last_win as usize) << s.remote_win_shift);
    assert_eq!(named, 65_524);

    arrive(&mut s, 100, 64_500, 1036);
    assert_eq!(s.recv_queue(), 65_536);
    sent(&mut s, 100);
    assert_eq!(s.remote_last_ack, Some(REMOTE_SEQ + 1 + 64_500));
    sent(&mut s, 150);
    assert_eq!(s.remote_last_ack, Some(REMOTE_SEQ + 1 + 65_536));
    assert_eq!(s.remote_last_win, 0);
}

/// The limit of a connection that nobody reads from goes back to its first one, also while something still arrives.
#[test]
fn an_unread_connection_does_not_keep_its_limit() {
    const FIRST: usize = 10_000;
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(FIRST, 100_000, &memory);
    let mut at = 0;
    for round in 1..=5 {
        let end = offered(&mut s, round * 100);
        while at < end {
            let len = (end - at).min(1000);
            arrive(&mut s, round * 100, at, len);
            at += len;
            read_all(&mut s);
        }
    }
    assert!(s.recv_capacity() > 5 * FIRST);
    sent(&mut s, 600);

    for time in (1..=30).map(|second| second * 1000) {
        arrive(&mut s, time, at, 1);
        at += 1;
        sent(&mut s, time);
    }
    assert_eq!((s.recv_capacity(), s.recv_queue()), (FIRST, 30));
}

/// A listener's window for the next connection has nothing to do with that of a failed one.
#[test]
fn a_new_handshake_begins_a_new_window() {
    let memory = BufferMemory::new(1 << 20);
    let mut s = socket_with_buffer_sizes(0, 0);
    s.set_buffer_growth(10_000, 100_000, 100_000, memory);
    s.listen(LISTEN_END).unwrap();
    for first in [REMOTE_SEQ, REMOTE_SEQ + 1_000_000_000, REMOTE_SEQ] {
        let syn = TcpRepr {
            control: TcpControl::Syn,
            seq_number: first,
            ack_number: None,
            window_scale: Some(0),
            ..SEND_TEMPL
        };
        send(&mut s, Instant::from_millis(0), &syn);
        assert_eq!(control_sent(&mut s, 0), 1);
        assert_eq!(s.window_end, Some(first + 1 + 10_000));
        let rst = TcpRepr {
            control: TcpControl::Rst,
            seq_number: first + 1,
            ack_number: Some(s.local_seq_no + 1),
            ..SEND_TEMPL
        };
        send(&mut s, Instant::from_millis(1), &rst);
        assert_eq!(s.state, State::Listen);
    }
}

/// A socket with a congestion window of `window` segments, at a round trip of `rtt` ms, and more than that to send.
fn with_window(window: usize, rtt: u32) -> TestSocket {
    let mut s = sending(20 * window * MSS);
    s.rtte = RttEstimator::default();
    s.rtte.sample(rtt);
    s.set_congestion_control(CongestionControl::Cubic);
    let controller = s.congestion_controller.inner_mut();
    controller.set_mss(MSS);
    controller.set_remote_window(window * MSS);
    let estimator = RttEstimator::default();
    controller.on_ack(Instant::ZERO, (window - 10) * MSS, window * MSS, &estimator);
    assert_eq!(controller.window(), window * MSS);
    s.remote_win_len = 2 * window * MSS;
    s
}

/// On a fast network, many ACKs are taken before the socket may send again, or one for just as much, and a timer is
/// exact to 1 ms. What they let go doesn't wait for that, however much it is.
#[test]
fn a_batch_of_acks_does_not_wait_for_a_timer() {
    const WINDOW: usize = 4000;
    const BATCH: usize = 1024;
    for acks in [32, 1] {
        let mut s = with_window(WINDOW, 5);
        s.remote_win_scale = Some(4);
        let sent: usize = (0..10).map(|time| sent_whole(&mut s, time).len()).sum();
        assert_eq!(sent, WINDOW);
        for (time, acked) in (10..13).zip((0..).step_by(BATCH)) {
            for i in 1..=acks {
                ack(&mut s, time, acked + i * BATCH / acks, &[]);
            }
            let sent = sent_whole(&mut s, time).len();
            assert!(sent >= BATCH, "{acks} ACKs let {sent} go at {time} ms");
        }
    }
}

/// An ACK that opens much of a large window lets a small burst go. The rest follows within the round trip.
#[test]
fn one_ack_does_not_let_a_whole_window_go() {
    const WINDOW: usize = 500;
    let mut s = with_window(WINDOW, 100);

    let mut count = 0;
    let mut time = 0;
    while time < 100 {
        let burst = sent_whole(&mut s, time).len();
        assert!(burst <= 10, "{burst} segments at {time} ms");
        count += burst;
        time += 1;
    }
    assert_eq!(count, WINDOW, "a round trip is enough for all");

    // It says when it goes on.
    ack(&mut s, 100, WINDOW, &[]);
    sent(&mut s, 100);
    let PollAt::Time(at) = s.socket.poll_at(&mut s.cx) else {
        panic!("it waits for a time")
    };
    assert!(
        Instant::from_millis(100) < at && at < Instant::from_millis(103),
        "{at}"
    );
}

/// While much of a large window is sent again, and when that ends, no ACK lets more go than fits in 1 ms at the pace
/// (#51). The remote is 50 ms away and ACKs every segment. Of the first window, one segment in ten is lost, also when
/// it is sent again. So an ACK for one that was missing for long can open much of the window.
#[test]
fn the_pace_holds_for_an_ack_that_ends_a_long_gap() {
    use rand::{RngExt, SeedableRng};
    use std::collections::VecDeque;

    /// 8 MiB in segments of 1240 octets.
    const WINDOW: usize = 6765;
    const SEGMENTS: usize = 3 * WINDOW;
    const ONE_WAY: i64 = 50;
    // Twice the window in a round trip of 100 ms, and the segment that is more than was left.
    let limit = 2 * WINDOW / 100 + 1;

    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let mut s = with_window(WINDOW, 100);
    s.remote_win_scale = Some(8);
    let mut arrived = vec![false; 20 * WINDOW];
    let mut next = 0;
    // One segment of each range that the remote told of last, the newest first.
    let mut told: Vec<usize> = vec![];
    // What arrives when: segments at the remote, and ACKs here.
    let mut segments: VecDeque<(i64, usize)> = VecDeque::new();
    let mut acks: VecDeque<(i64, usize, Vec<(usize, usize)>)> = VecDeque::new();
    let (mut most, mut lost, mut again, mut newest) = (0, 0, 0, 0);
    let mut time = 0;
    while next < SEGMENTS {
        assert!(time < 20_000, "{next} of {SEGMENTS} segments after 20 s");
        let mut went = sent_whole(&mut s, time);
        while acks.front().is_some_and(|(at, ..)| *at <= time) {
            let (_, next, ranges) = acks.pop_front().unwrap();
            ack(&mut s, time, next, &ranges);
            let burst = sent_whole(&mut s, time);
            most = most.max(burst.len());
            went.extend(burst);
        }
        for segment in went {
            again += usize::from(segment < newest);
            newest = newest.max(segment + 1);
            if segment < WINDOW && rng.random_bool(0.1) {
                lost += 1;
            } else {
                segments.push_back((time + ONE_WAY, segment));
            }
        }
        while segments.front().is_some_and(|(at, _)| *at <= time) {
            let (_, segment) = segments.pop_front().unwrap();
            arrived[segment] = true;
            while arrived[next] {
                next += 1;
            }
            told.insert(0, segment);
            let mut ranges: Vec<(usize, usize)> = vec![];
            told.retain(|&it| {
                let is_new = it > next && !ranges.iter().any(|(a, b)| (*a..*b).contains(&it));
                if is_new && ranges.len() < 3 {
                    let start = (next..it).rev().find(|&i| !arrived[i]).unwrap() + 1;
                    let end = (it..).find(|&i| !arrived[i]).unwrap();
                    ranges.push((start, end));
                    return true;
                }
                false
            });
            acks.push_back((time + ONE_WAY, next, ranges));
        }
        time += 1;
    }
    std::eprintln!("{most} segments at most for one ACK, {lost} lost, {again} sent again, {time} ms");
    assert!(lost > WINDOW / 20 && again >= lost, "there was a recovery");
    assert!(most <= limit, "one ACK let {most} segments go, at most {limit}");
}

/// Has the remote send a segment with data of its own, which ACKs nothing new.
fn heard_from(s: &mut TestSocket, time: i64, data: &'static [u8]) {
    let repr = TcpRepr {
        seq_number: s.remote_seq_no + s.rx_buffer.len(),
        ack_number: Some(s.local_seq_no),
        window_len: 60_000,
        payload: data,
        ..SEND_TEMPL
    };
    send(s, Instant::from_millis(time), &repr);
}

/// While the remote is away, the timer waits longer and longer, up to a minute. When the remote is heard from again,
/// what is outstanding goes at once, also what is written then.
#[test]
fn a_remote_that_comes_back_gets_at_once_what_it_missed() {
    for selective in [true, false] {
        for away in (60..=300).step_by(15) {
            let mut s = sending(20 * MSS);
            s.remote_has_sack = selective;
            s.set_congestion_control(CongestionControl::Cubic);
            s.congestion_controller.inner_mut().set_mss(MSS);
            assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
            let back = away * 1000;
            for time in (0..back).step_by(100) {
                sent(&mut s, time);
            }

            heard_from(&mut s, back, b"x");
            assert_eq!(
                sent_whole(&mut s, back),
                [0],
                "selective: {selective}, away for {away} s"
            );
            // If that is lost as well, it doesn't take long to send it again.
            assert_eq!(sent(&mut s, back + 100), []);
            assert_eq!(sent_whole(&mut s, back + 1000), [0]);
        }
    }
}

/// A remote that goes on sending while it ACKs nothing doesn't get the same again and again.
#[test]
fn a_remote_that_only_sends_does_not_draw_resends() {
    let mut s = sending(5 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    assert_eq!(sent_whole(&mut s, 0), (0..5).collect::<Vec<_>>());
    let mut count = 0;
    for time in (10..10_000).step_by(10) {
        count += sent(&mut s, time).iter().filter(|it| it.1 > 0.0).count();
        heard_from(&mut s, time, b"");
    }
    assert!(count <= 6, "{count} resends in 10 s");
}

/// Sends five segments at 0 ms, of which the remote has three at 100 ms. The probe for the others goes at 310 ms.
fn probed() -> TestSocket {
    let mut s = sending(5 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    assert_eq!(sent_whole(&mut s, 0), [0, 1, 2, 3, 4]);
    ack(&mut s, 100, 3, &[]);
    assert_eq!(sent(&mut s, 309), []);
    s
}

/// Where the retransmission timer is sooner than two round trips, the probe goes in its place, and the timer starts
/// again.
#[test]
fn a_probe_goes_no_later_than_the_timeout() {
    let mut s = sending(MSS);
    for _ in 0..50 {
        s.rtte.sample(150);
    }
    let rto = s.rtte.retransmission_timeout().total_millis() as i64;
    assert!(rto < 2 * 150);
    assert_eq!(sent_whole(&mut s, 0), [0]);
    assert_eq!(sent(&mut s, rto - 1), []);
    assert_eq!(sent_whole(&mut s, rto), [0]);
    assert!(s.recovery.is_none());
    assert_eq!(sent(&mut s, 2 * rto - 1), []);
    assert_eq!(sent_whole(&mut s, 2 * rto), [0]);
    assert!(s.recovery.is_some());
}

fn window(s: &TestSocket) -> usize {
    s.congestion_controller.inner().window()
}

/// Nothing follows the last segments, so the remote can't tell that they are lost. The last one goes again after two
/// round trips, and the answer to it tells of the others (RFC 8985 section 7). The window isn't begun anew.
#[test]
fn a_lost_end_is_found_before_the_timeout() {
    let mut s = probed();
    let before = window(&s);
    let due = PollAt::Time(Instant::from_millis(310));
    assert_eq!(s.socket.poll_at(&mut s.cx), due);
    assert_eq!(sent_whole(&mut s, 310), [4]);
    ack(&mut s, 410, 3, &[(4, 5)]);
    assert_eq!(sent_whole(&mut s, 410), [3]);
    assert!(window(&s) < before);
    ack(&mut s, 510, 5, &[]);
    assert!(s.timer.is_idle());
}

/// If nothing answers, the retransmission timer goes on from the probe, and there is no second one.
#[test]
fn there_is_one_probe_before_the_timeout() {
    let mut s = probed();
    let rto = s.rtte.retransmission_timeout().total_millis() as i64;
    assert_eq!(sent_whole(&mut s, 310), [4]);
    assert_eq!(sent(&mut s, 310 + rto - 1), []);
    assert_eq!(sent_whole(&mut s, 310 + rto)[0], 3);
}

/// Sends another segment and has it ACKed, so that it is clear what became of the probe.
fn one_more(s: &mut TestSocket, time: i64) {
    s.send_slice(&[0; MSS]).unwrap();
    assert_eq!(sent_whole(s, time), [5]);
    ack(s, time + 100, 6, &[]);
}

/// If the probe itself filled the gap, there was a loss all the same, and the window shrinks once.
#[test]
fn a_loss_that_the_probe_repaired_counts() {
    let mut s = probed();
    let before = window(&s);
    assert_eq!(sent_whole(&mut s, 310), [4]);
    ack(&mut s, 410, 5, &[]);
    assert!(window(&s) >= before);
    one_more(&mut s, 500);
    assert!(window(&s) < before);
    let after = window(&s);
    s.send_slice(&[0; MSS]).unwrap();
    assert_eq!(sent_whole(&mut s, 700), [6]);
    ack(&mut s, 800, 7, &[]);
    assert!(window(&s) >= after);
}

/// If the remote says that it got the last segment twice, nothing was lost.
#[test]
fn a_needless_probe_does_not_count_as_loss() {
    for ranges in [&[][..], &[(4, 5)]] {
        let mut s = probed();
        let before = window(&s);
        assert_eq!(sent_whole(&mut s, 310), [4]);
        // The answer to the first ones, late, and to the probe.
        ack(&mut s, 320, 5, &[]);
        ack(&mut s, 410, 5, ranges);
        one_more(&mut s, 500);
        assert!(window(&s) >= before);
    }
}

/// If fewer than three segments arrive after a missing one, it may only be late. It gets a quarter of a round trip, as
/// with RACK (RFC 8985), and not until the retransmission timer expires.
#[test]
fn a_gap_near_the_end_is_filled_soon() {
    for (gap, ranges) in [(&[3][..], [(4, 5)]), (&[2], [(3, 5)]), (&[2, 3], [(4, 5)])] {
        let mut s = sending(5 * MSS);
        assert_eq!(sent_whole(&mut s, 0), [0, 1, 2, 3, 4]);
        ack(&mut s, 100, gap[0], &ranges);
        assert_eq!(sent(&mut s, 100), []);
        // Another ACK doesn't put it off.
        ack(&mut s, 110, gap[0], &ranges);
        let due = PollAt::Time(Instant::from_millis(125));
        assert_eq!(s.socket.poll_at(&mut s.cx), due);
        assert_eq!(sent_whole(&mut s, 125), gap);
        ack(&mut s, 225, 5, &[]);
        assert!(s.timer.is_idle());
    }
}

/// Where segments arrive out of order, a lost one is only known a quarter of a round trip after others arrived. What the
/// window let go for those doesn't go a second time then.
#[test]
fn a_recovery_that_waited_does_not_begin_with_a_burst() {
    let mut s = sending(100 * MSS);
    s.set_congestion_control(CongestionControl::Cubic);
    s.congestion_controller.inner_mut().set_mss(MSS);
    s.reorders = true;
    let first = sent_whole(&mut s, 0).len();
    for i in 1..first {
        ack(&mut s, 100 + i as i64, 0, &[(1, i + 1)]);
        sent(&mut s, 100 + i as i64);
    }
    assert_eq!(sent_whole(&mut s, 126), [0]);
}

/// A segment with the last data and a FIN that finds no memory changes nothing but what its ACK tells. When it comes
/// again, the data is there and the connection ends.
#[test]
fn a_fin_whose_data_finds_no_memory_comes_again() {
    // The state, whether the segment acknowledges a FIN, and the states after it and after its repeat.
    for (state, acks_fin, dropped, taken) in [
        (
            State::SynReceived,
            false,
            State::Established,
            State::CloseWait,
        ),
        (
            State::Established,
            false,
            State::Established,
            State::CloseWait,
        ),
        (State::FinWait1, false, State::FinWait1, State::Closing),
        (State::FinWait1, true, State::FinWait2, State::TimeWait),
        (State::FinWait2, false, State::FinWait2, State::TimeWait),
    ] {
        let memory = BufferMemory::new(8192);
        let mut s = growing(4096, 4096, &memory);
        let mut ack_number = LOCAL_SEQ + 1;
        s.state = state;
        match state {
            State::SynReceived => {
                s.local_seq_no = LOCAL_SEQ;
                s.remote_last_seq = LOCAL_SEQ + 1;
            }
            State::Established | State::FinWait1 => {
                s.state = State::Established;
                s.send_slice(&[0; MSS]).unwrap();
                if state == State::FinWait1 {
                    s.close();
                }
                assert_eq!(control_sent(&mut s, 0), 1);
                ack_number = ack_number + MSS + usize::from(acks_fin);
            }
            _ => {}
        }
        assert_eq!(s.state, state);
        let mut others: Vec<_> = (0..2).map(|_| growing(4096, 4096, &memory)).collect();
        for other in &mut others {
            other.send_slice(&[0; 4096]).unwrap();
        }

        let last = TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(ack_number),
            payload: &[7; 1000],
            ..SEND_TEMPL
        };
        send(&mut s, Instant::from_millis(1), &last);
        assert_eq!((s.state, memory.dropped()), (dropped, 1), "{state}");
        assert_eq!(s.send_queue(), 0, "{state}: the ACK counts");
        control_sent(&mut s, 50);
        assert_eq!(s.remote_last_ack, Some(REMOTE_SEQ + 1), "{state}");

        drop(others);
        send(&mut s, Instant::from_millis(300), &last);
        assert_eq!((s.state, memory.dropped()), (taken, 1), "{state}");
        assert_eq!(s.recv_queue(), 1000, "{state}");
        control_sent(&mut s, 350);
        assert_eq!(s.remote_last_ack, Some(REMOTE_SEQ + 1 + 1001), "{state}");
        assert_eq!(s.recv(|data| (1000, data.len())), Ok(1000), "{state}");
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished), "{state}");
    }
}

/// Nor does a FIN count if the window ends before it, as the data between isn't taken.
#[test]
fn a_fin_beyond_the_window_comes_again() {
    let memory = BufferMemory::new(1 << 20);
    let mut s = growing(4096, 4096, &memory);
    let data = [7; 5000];
    let last = |start: usize| TcpRepr {
        control: TcpControl::Fin,
        seq_number: REMOTE_SEQ + 1 + start,
        ack_number: Some(LOCAL_SEQ + 1),
        payload: &data[start..],
        ..SEND_TEMPL
    };
    send(&mut s, Instant::from_millis(0), &last(0));
    assert_eq!((s.state, read_all(&mut s)), (State::Established, 4096));
    sent(&mut s, 50);
    send(&mut s, Instant::from_millis(100), &last(4096));
    assert_eq!((s.state, read_all(&mut s)), (State::CloseWait, 904));
}

/// All connections with a remote that is near keep their buffers small, until its round trip has been long for a while.
#[test]
fn buffers_do_not_grow_for_a_near_remote() {
    let memory = BufferMemory::new(1 << 20);
    let connection = || {
        let mut s = growing(10_000, 100_000, &memory);
        s.set_peer(REMOTE_END.addr);
        s
    };
    let (mut first, second) = (connection(), connection());
    let limits = |s: &TestSocket| s.buffers.as_ref().unwrap().tx_limit(50_000);
    let mut round_trip = |millis, micros| {
        let buffers = first.buffers.as_mut().unwrap();
        buffers.on_round_trip(Instant::from_millis(millis), Duration::from_micros(micros));
        (limits(&first), limits(&second))
    };
    assert_eq!(round_trip(0, 5_000), (100_000, 100_000));
    // One short round trip could be an odd one; four in a row on one connection aren't.
    for _ in 0..3 {
        assert_eq!(round_trip(1, 500), (100_000, 100_000));
    }
    assert_eq!(round_trip(1, 500), (10_000, 10_000));
    // Its queues may be full for a while.
    assert_eq!(round_trip(10, 20_000), (10_000, 10_000));
    assert_eq!(round_trip(9_000, 5_000), (10_000, 10_000));
    assert_eq!(round_trip(9_100, 20_000), (10_000, 10_000));
    assert_eq!(round_trip(19_000, 20_000), (10_000, 10_000));
    assert_eq!(round_trip(19_100, 20_000), (100_000, 100_000));
}

/// Much of a window can be under way already when it is looked at, and arrive at once. That doesn't make a remote near:
/// only what comes after the end of a window took a round trip.
#[test]
fn a_window_that_arrives_at_once_does_not_make_a_remote_near() {
    let memory = BufferMemory::new(1 << 20);
    let mut s = growing(10_000, 100_000, &memory);
    s.set_peer(REMOTE_END.addr);
    // Without a round trip of its own, as if it only receives.
    s.rtte = RttEstimator::default();
    let mut at = 0;
    for round in 0..10 {
        let end = offered(&mut s, round * 100);
        while at < end {
            let len = (end - at).min(1000);
            arrive(&mut s, round * 100 + 50, at, len);
            at += len;
        }
        read_all(&mut s);
    }
    let buffers = s.buffers.as_ref().unwrap();
    assert_eq!(buffers.tx_limit(50_000), 100_000, "it counts as near");
    assert!(s.recv_capacity() > 50_000, "{}", s.recv_capacity());
}

/// The remote has the first five of ten segments and no more room. The others are lost, as they are if they come while
/// there is no room for them.
fn with_a_full_remote(selective: bool) -> TestSocket {
    let mut s = sending(10 * MSS);
    s.remote_has_sack = selective;
    assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
    ack_with_window(&mut s, 100, 5, 0);
    s
}

/// Has the remote tell that it has all segments before `next`, and room for `window` octets more.
fn ack_with_window(s: &mut TestSocket, time: i64, next: usize, window: u16) {
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1 + next * MSS),
        window_len: window,
        ..SEND_TEMPL
    };
    send(s, Instant::from_millis(time), &repr);
}

/// What is lost while the remote has no room is sent again once it has, also if there is nothing else to send.
#[test]
fn what_was_lost_at_a_full_remote_is_sent_again() {
    for selective in [true, false] {
        let mut s = with_a_full_remote(selective);
        ack_with_window(&mut s, 200, 5, 60_000);
        assert_ne!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Ingress,
            "selective: {selective}, no timer"
        );
        let again: Vec<_> = (200..5_000)
            .step_by(100)
            .flat_map(|time| sent(&mut s, time))
            .collect();
        assert!(
            again.contains(&(5, 1.0)),
            "selective: {selective}, {again:?}"
        );
    }
}

/// A remote without room is asked again and again with data, which it has to answer, also if all was sent before. So it
/// doesn't matter if its word that it has room again is lost.
#[test]
fn a_full_remote_is_asked_with_data() {
    for selective in [true, false] {
        let mut s = with_a_full_remote(selective);
        let asked: Vec<_> = (200..5_000)
            .step_by(100)
            .flat_map(|time| sent(&mut s, time))
            .collect();
        assert!(asked.len() > 1, "selective: {selective}, {asked:?}");
        assert!(
            asked.iter().all(|(_, len)| *len > 0.0),
            "selective: {selective}, {asked:?}"
        );
    }
}

/// As above, if the remote has no room for any of it, so that the retransmission timer expires first.
#[test]
fn a_full_remote_is_asked_after_a_timeout() {
    for selective in [true, false] {
        let mut s = sending(10 * MSS);
        s.remote_has_sack = selective;
        assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
        ack_with_window(&mut s, 100, 0, 0);
        let asked: Vec<_> = (200..10_000)
            .step_by(100)
            .flat_map(|time| sent(&mut s, time))
            .collect();
        assert!(asked.len() > 2, "selective: {selective}, {asked:?}");
        assert!(
            asked.iter().all(|(_, len)| *len > 0.0),
            "selective: {selective}, {asked:?}"
        );
    }
}

/// An ACK of nothing new, with one range as it comes from the wire.
fn ack_with_range(s: &mut TestSocket, time: i64, start: u32, end: u32) {
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(s.local_seq_no),
        window_len: 60_000,
        sack_ranges: [Some((start, end)), None, None],
        ..SEND_TEMPL
    };
    send(s, Instant::from_millis(time), &repr);
}

/// The numbers of the socket's first octet to try: its usual one, and those shortly before a comparison of sequence
/// numbers turns.
const FIRST_NUMBERS: [u32; 3] = [LOCAL_SEQ.0 as u32 + 1, (1 << 31) - 500, u32::MAX - 500];

/// As [`sending`], but its first octet has the number `first`.
fn sending_from(first: u32, len: usize) -> TestSocket {
    let mut s = sending(len);
    s.local_seq_no = TcpSeqNumber(first as i32);
    s.remote_last_seq = s.local_seq_no;
    s
}

/// Sends what the socket has to send at `time`, whatever that is.
fn send_all(s: &mut TestSocket, time: i64) {
    s.cx.set_now(Instant::from_millis(time));
    let mut is_sent = true;
    while is_sent {
        is_sent = false;
        s.socket
            .dispatch(&mut s.cx, |_, _, _| {
                is_sent = true;
                Ok::<_, ()>(())
            })
            .unwrap();
    }
}

/// A range that goes around all sequence numbers, or begins half of them away, as a hostile remote can send, says
/// nothing, also while nothing is on its way (#72, #75).
#[test]
fn a_range_around_the_sequence_numbers_is_ignored() {
    for first in FIRST_NUMBERS {
        for sent_len in [0, 10 * MSS as u32] {
            let half = 0x7fff_ffff_u32;
            for end in [u32::MAX - 1, half + 2, half.wrapping_add(sent_len + 2)] {
                let mut s = sending_from(first, 10 * MSS);
                if sent_len > 0 {
                    send_all(&mut s, 0);
                }
                let after = |offset: u32| first.wrapping_add(offset);
                ack_with_range(&mut s, 10, after(half), after(end));
                assert!(s.remote_sacked.is_empty(), "{first} {sent_len} {end}");
                assert!(s.recovery.is_none(), "{first} {sent_len} {end}");
            }
        }
    }
}

/// Whatever ranges the remote sends, at worst with numbers at which a comparison turns, only what was sent counts as
/// received, before a loss is seen and after.
#[test]
fn ranges_from_the_remote_never_reach_beyond_what_was_sent() {
    use rand::{RngExt, SeedableRng};

    let turns = [0, 10 * MSS as u32, 1 << 31, u32::MAX];
    for seed in 0..300 {
        // Shown only if it fails.
        println!("seed {seed}");
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let mut number = |ack: u32| {
            let near = turns[rng.random_range(0..turns.len())];
            let off = rng.random_range(0..20 * MSS as u32);
            match rng.random_range(0..3) {
                0 => ack.wrapping_add(near).wrapping_add(off),
                1 => ack.wrapping_add(near).wrapping_sub(off),
                _ => rng.random(),
            }
        };
        let first = FIRST_NUMBERS[seed as usize % FIRST_NUMBERS.len()];
        let mut s = sending_from(first, 10 * MSS);
        send_all(&mut s, 0);
        for time in 1..100 {
            let ack = s.local_seq_no.0 as u32;
            ack_with_range(&mut s, time, number(ack), number(ack));
            assert!(s.remote_sacked.end() <= 10 * MSS);
            send_all(&mut s, time);
        }
    }
}

/// Once three pieces after it have arrived, a segment is lost, however small they are (RFC 6675 section 4).
#[test]
fn three_small_pieces_show_a_loss() {
    let mut s = sending(10 * MSS);
    assert_eq!(sent_whole(&mut s, 0), (0..10).collect::<Vec<_>>());
    let first = s.local_seq_no.0 as u32;
    for (piece, again) in [(1, &[][..]), (2, &[]), (3, &[0])] {
        let start = first + (2 * piece * MSS) as u32;
        ack_with_range(&mut s, 100, start, start + 1);
        let sent: Vec<_> = sent(&mut s, 100).iter().map(|it| it.0).collect();
        assert_eq!(sent, again, "piece {piece}");
    }
}

/// A remote with tiny segments that reports only the last ones, and goes on doing so, has us send all others again, but
/// what is remembered of them is bounded and counts as memory, which is given back in the end (#74).
#[test]
fn what_is_sent_again_takes_little_memory() {
    const WINDOW: usize = 1 << 20;
    const TINY: usize = 48;
    const SEGMENTS: usize = WINDOW / TINY;
    let memory = BufferMemory::new(1 << 24);
    let mut s = growing(WINDOW, WINDOW, &memory);
    s.set_congestion_control(CongestionControl::None);
    s.set_nagle_enabled(false);
    s.remote_mss = TINY;
    assert_eq!(s.send_slice(&vec![0; SEGMENTS * TINY]), Ok(SEGMENTS * TINY));
    let segments = |s: &mut TestSocket, time| {
        let octets = |len: f32| (len * MSS as f32).round() as usize;
        sent(s, time).iter().map(|it| octets(it.1)).sum::<usize>() / TINY
    };
    assert_eq!(segments(&mut s, 0), SEGMENTS);
    let buffers = memory.used();

    let first = s.local_seq_no;
    let place = |segment: usize| (first + segment * TINY).0 as u32;
    let (mut again, mut most) = (0, 0);
    for _ in 0..SEGMENTS {
        ack_with_range(&mut s, 100, place(SEGMENTS - 3), place(SEGMENTS));
        again += segments(&mut s, 100);
        let count = s.recovery.as_ref().unwrap().resends.count();
        most = most.max(count);
        let paid = memory.used() - buffers;
        let needed = count.saturating_sub(ranges::LEAST) * resends::SEGMENT_SIZE;
        assert!(paid >= needed, "{paid} octets for {count} segments");
    }
    assert_eq!(again, SEGMENTS - 3);
    assert_eq!(most, WINDOW / DEFAULT_MSS + ranges::LEAST);

    // A timeout ends the notes, and gives their memory back, also if no ACK ever comes.
    assert!(memory.used() > buffers);
    s.resend_all();
    assert_eq!(s.recovery.as_ref().unwrap().resends.count(), 0);
    assert_eq!(memory.used(), buffers);

    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(first + SEGMENTS * TINY),
        window_len: 60_000,
        ..SEND_TEMPL
    };
    send(&mut s, Instant::from_millis(200), &repr);
    assert!(s.recovery.is_none());
    assert_eq!(memory.used(), buffers);
}

/// All of a large window of full segments can be sent again, and again, with a note on each: every time, what the remote
/// has shows what is lost, without the retransmission timer. Also if the remote takes larger segments than we send. (#74)
#[test]
fn a_large_window_lost_again_and_again_is_found_each_time() {
    // The test's device has an MTU of 1500.
    for (remote_mss, full) in [(1240, 1240), (8960, 1460)] {
        lose_a_large_window(remote_mss, full);
    }
}

fn lose_a_large_window(remote_mss: usize, full: usize) {
    const WINDOW: usize = 4 << 20;
    let segments = WINDOW / full;
    let memory = BufferMemory::new(1 << 25);
    let mut s = growing(WINDOW, WINDOW, &memory);
    s.set_congestion_control(CongestionControl::None);
    s.set_nagle_enabled(false);
    s.remote_mss = remote_mss;
    s.remote_win_len = WINDOW;
    let data = vec![0; segments * full];
    assert_eq!(s.send_slice(&data), Ok(data.len()));
    let octets = |s: &mut TestSocket, time| {
        let len = |it: &(usize, f32)| (it.1 * MSS as f32).round() as usize;
        sent(s, time).iter().map(len).sum::<usize>()
    };
    assert_eq!(octets(&mut s, 0), data.len());

    let first = s.local_seq_no;
    let place = |segment: usize| (first + segment * full).0 as u32;
    let mut lost = segments;
    for time in [100, 200, 300, 400] {
        // Of what was sent last, only the last ones arrive that show the others to be lost.
        let arrive = (LOST_AFTER * remote_mss).div_ceil(full);
        lost -= arrive;
        let mut again = 0;
        for _ in 0..segments {
            ack_with_range(&mut s, time, place(lost), place(lost + arrive));
            again += octets(&mut s, time);
            if again == lost * full {
                break;
            }
        }
        assert_eq!(again, lost * full, "at {time} ms, {remote_mss}");
        let recovery = s.recovery.as_ref().unwrap();
        assert!(!recovery.timeout);
        assert!(recovery.resends.count() >= lost, "at {time} ms, {remote_mss}");
    }
}

/// What is ACKed of a segment that was lost once more isn't noted: nothing would ever take the note away.
#[test]
fn the_acked_part_of_a_segment_lost_again_is_not_sent_for_ever() {
    let mut s = sending(12 * MSS);
    s.set_congestion_control(CongestionControl::None);
    assert_eq!(sent_whole(&mut s, 0), (0..12).collect::<Vec<_>>());
    ack(&mut s, 100, 0, &[(1, 2), (3, 4), (5, 6)]);
    assert_eq!(sent_whole(&mut s, 100), [0]);
    ack(&mut s, 110, 0, &[(7, 12)]);
    assert_eq!(sent_whole(&mut s, 110), [2, 4, 6]);

    // Half of segment 0 is ACKed; 2, 4 and 6 arrived, so what was sent again of 0 is lost once more.
    let seq = |octets: usize| (LOCAL_SEQ + 1 + octets).0 as u32;
    let range = |segment: usize| Some((seq(segment * MSS), seq((segment + 1) * MSS)));
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1 + MSS / 2),
        window_len: 60_000,
        sack_ranges: [range(2), range(4), range(6)],
        ..SEND_TEMPL
    };
    send(&mut s, Instant::from_millis(200), &repr);

    // Its other half goes once more, and then the socket waits.
    s.cx.set_now(Instant::from_millis(200));
    let mut emitted = vec![];
    for _ in 0..10 {
        s.socket
            .dispatch(&mut s.cx, |_, _, (_, repr)| {
                emitted.push(repr.payload.len());
                Ok::<_, ()>(())
            })
            .unwrap();
    }
    assert_eq!(emitted, [MSS / 2]);
    assert!(!matches!(s.socket.poll_at(&mut s.cx), PollAt::Now));
}

/// The remote can ACK only what was sent: an ACK of more gets a challenge ACK and changes nothing (RFC 5961, 5.2).
#[test]
fn an_ack_of_data_not_sent_yet_changes_nothing() {
    let mut s = sending(10 * MSS);
    s.remote_win_len = 2 * MSS;
    assert_eq!(sent_whole(&mut s, 0), [0, 1]);
    let repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1 + 5 * MSS),
        window_len: 60_000,
        ..SEND_TEMPL
    };
    let reply = send(&mut s, Instant::from_millis(10), &repr);
    assert_eq!(reply.map(|reply| reply.ack_number), Some(Some(REMOTE_SEQ + 1)));
    assert_eq!(s.tx_buffer.len(), 10 * MSS);
}

/// What was sent before the retransmission timer sent all again from the first can still be ACKed.
#[test]
fn an_ack_of_what_was_sent_before_a_timeout_is_taken() {
    let mut s = sending(4 * MSS);
    s.remote_has_sack = false;
    assert_eq!(sent_whole(&mut s, 0), [0, 1, 2, 3]);
    assert_eq!(sent_whole(&mut s, 5_000).first(), Some(&0));
    ack(&mut s, 5_010, 4, &[]);
    assert_eq!(s.tx_buffer.len(), 0);
}

/// Has the remote of `s` send `len` octets from `offset`, and returns the SACK blocks of the answer, as offsets.
fn sacked_after(s: &mut TestSocket, offset: usize, len: usize) -> Vec<(usize, usize)> {
    let at = |offset: usize| REMOTE_SEQ + 1 + offset;
    let payload = vec![7; len];
    let repr = TcpRepr {
        seq_number: at(offset),
        ack_number: Some(LOCAL_SEQ + 1),
        payload: &payload,
        ..SEND_TEMPL
    };
    let Some(reply) = send(s, Instant::ZERO, &repr) else {
        return vec![];
    };
    let offset = |number: u32| TcpSeqNumber(number as i32) - at(0);
    let ranges = reply.sack_ranges.into_iter().flatten();
    ranges.map(|(start, end)| (offset(start), offset(end))).collect()
}

/// A segment that was here already is reported first in the ACK (D-SACK, RFC 2883), what came before the ACK as well as
/// what waits after a gap.
#[test]
fn what_arrives_twice_is_reported() {
    let mut s = socket_established();
    s.remote_has_sack = true;
    sacked_after(&mut s, 0, 10);
    assert_eq!(sacked_after(&mut s, 0, 10), [(0, 10)], "before the ACK");
    assert_eq!(sacked_after(&mut s, 5, 10), [(5, 10)], "partly before it");
    assert_eq!(sacked_after(&mut s, 20, 5), [(20, 25)]);
    assert_eq!(sacked_after(&mut s, 20, 5), [(20, 25), (20, 25)], "after a gap");
    assert_eq!(sacked_after(&mut s, 22, 8), [(22, 25), (20, 30)], "partly after it");
    // The option has room for three blocks: the oldest range is left out.
    sacked_after(&mut s, 40, 5);
    assert_eq!(sacked_after(&mut s, 40, 5), [(40, 45), (40, 45), (20, 30)]);
    // Without SACK, there's none.
    s.remote_has_sack = false;
    assert_eq!(sacked_after(&mut s, 0, 5), []);
}

/// A keep-alive with an octet from before the window and a probe of a closed window aren't data sent twice.
#[test]
fn probes_are_not_reported_as_duplicates() {
    let mut s = socket_established();
    s.remote_has_sack = true;
    sacked_after(&mut s, 0, 10);
    assert_eq!(sacked_after(&mut s, 9, 1), []);
    assert_eq!(sacked_after(&mut s, 10, 0), []);
    // All 64 octets of the buffer are full.
    sacked_after(&mut s, 10, 54);
    assert_eq!(s.rx_buffer.window(), 0);
    assert_eq!(sacked_after(&mut s, 64, 1), []);
    // But a segment sent twice is, also into a closed window.
    assert_eq!(sacked_after(&mut s, 60, 4), [(60, 64)]);
}

/// A sender takes a block before the ACK as no news: what it does next is the same as without it.
#[test]
fn a_block_before_the_ack_changes_nothing_for_the_sender() {
    let sends = |ranges: &[(usize, usize)]| {
        let mut s = sending(10 * MSS);
        assert_eq!(sent_whole(&mut s, 0).len(), 10);
        ack(&mut s, 100, 5, ranges);
        let window = s.congestion_controller.inner().window();
        (sent(&mut s, 100), sent(&mut s, 400), window, s.remote_sacked.len())
    };
    assert_eq!(sends(&[(2, 3), (7, 8)]), sends(&[(7, 8)]));
    assert_eq!(sends(&[(0, 5), (7, 8), (9, 10)]), sends(&[(7, 8), (9, 10)]));
}
