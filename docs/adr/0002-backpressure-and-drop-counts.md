# ADR 0002: the dataplane waits for the sockets, and counts what it drops

Status: accepted, December 2026. Follows [ADR 0001](0001-batched-udp.md); part of brianmacy/taillightd#17.

## Context

In ADR 0001's benchmark, a UDP flood from one node's packet tunnel to another's lost about 76 % of its
packets on macOS. The kernel was not at fault: during a run, "dropped due to full socket buffers" rose by
a handful, while about 710,000 datagrams went through. The packets never reached the sending node's
socket.

The dataplane's queues have a byte limit. A packet tunnel or netstack that hands packets to the dataplane
waits when its queue is full. But the dataplane never waited for the queue to an underlay (the direct UDP
socket or DERP), because the underlay may in turn wait for the dataplane with packets it received. So when
the UDP socket was slower than encryption, the dataplane encrypted packets and then dropped them. Nobody
upstream ever had to wait. The only trace was a warning in the log, once every 10 s.

Two more kinds of drop had no count at all: packets for a peer without a WireGuard session, beyond the 32
that wait for its handshake, and those 32 when the handshake failed.

## Decision

- **Backpressure:** the dataplane takes packets from overlays only while every underlay that is waited for
  has room for more than a batch (`ROOM`, 512 KiB). Packets from underlays are still taken meanwhile, so the
  two can't wait for each other. It checks every millisecond (`RECHECK`) and isn't woken by the underlay. A
  wake-up made Tokio run the dataplane on the underlay's thread, taking turns with it, and cost 19 % on macOS.
- **Which underlays are waited for:** each says so when it is made (`Backpressure`). The direct UDP path is
  waited for. DERP isn't: what doesn't fit into its queue is dropped and counted, as Go drops what doesn't
  fit into its DERP write queue. The dataplane can't tell where a packet goes before it has taken it, so
  waiting for every underlay would let one slow DERP server hold up the direct path to every other peer.
  In `a_slow_underlay_that_drops_holds_up_nothing`, a slow underlay that has room for 10 ms in every 50 holds
  up 20 batches, 5 ms apart, for 346 ms in all while it is waited for, and for none once it isn't.
- **How long packets wait for DERP:** traffic at most 100 ms, and then the oldest goes, not the newest
  (`multiderp/send_queue.rs`). The dataplane's limit is in bytes, and 4 MiB take 7 s at 5 Mbit/s. Disco messages,
  handshakes and keep-alives pass the traffic, since without them there is no way to a peer. While there is no
  connection, the newest 32 packets wait, for up to 5 s. The system would hold hundreds of kilobytes more, so
  `ts_derp` gives it only 16 KiB beyond what is in flight (`TCP_NOTSENT_LOWAT`). In
  `a_slow_relay_holds_nothing_up_for_long`, a 5 Mbit/s relay that is sent 20 Mbit/s delivers traffic within 140 ms
  instead of 3.8 s and growing, handshakes within 42 ms, and still has 97 % of its rate used.
- **A stuck underlay:** one without room that has taken nothing for 50 ms (`STALLED`), such as a socket on an
  interface that is gone, is passed over until it takes something or has room again. Its packets are dropped
  and counted, as before. When it last took something is kept across the dataplane's steps, so packets that
  keep arriving from the network don't start the 50 ms anew each time, which would have let it hold up
  everything for good. At first, one that had had no room for 50 ms was passed over: then one short hiccup
  during a flood was lasting loss, as the flood kept it from ever having the room asked for again, though it
  took packets all along. A quarter of a flood was lost so on a small macOS runner.
- **Waits on the way out:** sending one batch on the direct path may take 1 s (`SEND_TIMEOUT`), and writing
  one to a DERP server 5 s (`WRITE_TIMEOUT`, after which it reconnects). Before, a socket that the system
  never let us write to again would have held up the direct path's actor, and with it its other work, for
  good. What is given up counts as `to_underlay`.
- **Counts:** `ts_runtime::dataplane::DroppedPackets` (forwarded by `Runtime`) gives the packets dropped
  since the node started for each reason: `to_underlay`, `to_overlay`, `from_underlay`, `disco`, `stun`
  `without_session` and, on Linux, `in_socket`: what the system dropped in a direct socket's receive buffer, read
  with `SO_MEMINFO` after a batch that waited for the dataplane and otherwise at most every 100 ms (#46).
  `from_underlay` counts what the direct path received and couldn't hand to the
  dataplane within 1 s, so that a dataplane that takes nothing doesn't stop it from sending. All queues of one kind share one count, so transports that come and go don't lose
  theirs. The warning in the log stays.

## Measurements

The UDP flood and a TCP stream between the two nodes' netstacks (`tcp_throughput`), both in
`ts_runtime/src/throughput_test.rs`, each for 5 s on one machine, with the versions taking turns:

```sh
cargo test --release -p ts_runtime --lib throughput -- --ignored --nocapture
```

"Before" is `feeb319` with `tcp_throughput` added; "after" is `4906d2c`, this change with the 256 KiB
receive batches and the error fix after it. Medians of 5 rounds, the range in brackets, each run alone on
the machine (the shared `turn.py bench`), with the load when it began.

| Platform | UDP flood, before | UDP flood, after | TCP, before | TCP, after |
|---|---|---|---|---|
| macOS 27, Apple M1 Max, natively; load 3.3 (UDP), 8.8 (TCP) | 1.46 Gbit/s (1.46–1.48), 78 % lost | 1.50 (1.46–1.53), 0 % lost | 0.75 (0.74–0.77) | 0.74 (0.73–0.75) |
| Linux arm64, Apple `container` VM; load 0.0 | 5.46 (5.38–5.53), 0.0–0.4 % lost | 5.48 (5.46–5.55), 0.0–0.1 % lost | 1.53 (1.51–1.55) | 1.50 (1.49–1.51) |
| Linux amd64 under Rosetta, the earlier version (`a3a4677`), 3 rounds | 3.16, 0.0–0.1 % lost | 3.21, 0.0–0.1 % lost | 1.00 | 1.00 |

The wait costs netstack TCP about 2–3 % on both macOS and Linux, in every round: the price of not dropping
what was already encrypted. Sending the netstack's packets in batches (a later change) more than makes up
for it. The amd64 numbers are emulated and from before the final version: they show the change, not what a
real x86_64 machine does. On Linux, the socket kept up with encryption before, so nothing was dropped there.
The small rest is the receiving socket's buffer, which Linux caps at `net.core.rmem_max` (208 KiB by
default).

The netstack's TCP lost nothing before either: its window stays below what the socket can send. A faster sender,
such as the system's TCP stack behind a packet tunnel, would have hit the same drops.

While measuring, some Linux runs lost 35–40 % with no dataplane drop counted. The flood had started before
the WireGuard handshake was done, so the tunnel dropped all but 32 packets until it was. The benchmark now
waits until a packet gets through, and these drops are counted as `without_session`.

## Tests

- `a_flood_waits_rather_than_being_dropped` (ts_runtime): a 1 s flood may lose at most 1 %. It lost about
  three in four before.
- `a_stuck_underlay_is_passed_over` (ts_dataplane): with a full underlay that takes nothing, packets from an
  overlay wait 50 ms once, and then not at all.
- `arrivals_do_not_restart_the_wait` (ts_dataplane): the same while a packet arrives from the network every
  10 ms. When the 50 ms started anew in each step, nothing was taken in 10 s.
- `a_slow_underlay_that_drops_holds_up_nothing` (ts_dataplane): the head-of-line measurement above.
- `stall.rs` (ts_dataplane): an underlay whose reader stops for 80 ms and then takes packets more slowly than
  they come is waited for again: nothing is dropped after it goes on. It dropped about 240,000 packets in the
  second after when only having no room counted.
- `queues_share_their_count` (ts_dataplane) and `what_is_dropped_counts` (ts_tunnel): the counts.
- `what_has_no_session_yet_is_counted` (ts_runtime): a burst before the handshake counts at least 32.
