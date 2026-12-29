# ADR 0005: the way in waits for a packet tunnel, back to the socket

## Context

An exit node with four clients that upload at once, measured against Go on Linux arm64 (taillightd on 53e35d9,
3 rounds): about as fast as Go, but we dropped 47,637 to 73,627 packets per run ourselves, up to 77,085 with
upload and download at once, and Go none. TCP resent 40,963 to 68,328 segments there, Go 0, and some pings were
lost. The drops were in two queues in a row: the dataplane's queue to the packet tunnel (`to_overlay`, 9,772 to
31,810 on upload), and taillightd's own queue in front of each TUN queue's writer (15,827 to 51,627).

Both dropped by design: the dataplane never waited for an overlay, and taillightd's dispatcher dropped what its
writers had no room for. A TUN device is local: it is only ever behind for lack of CPU, never stuck on one
client's slow path. So holding the receiving side back costs no fairness that dropping gives, and Go does so:
its socket reader waits on a full decryption queue, its workers on a full per-peer queue, and that peer's
receiver on the TUN.

## Decision

- **Several receivers, by flow.** `Device::packet_tunnel_queues(n)` (`ts_runtime::NewPacketTunnelQueues`,
  `DataPlane::new_overlay_queues`) gives a packet tunnel `n` receivers, one for each reader, such as each queue
  of a multi-queue TUN device. Each packet goes to one of them by its addresses, protocol and ports (a fragment by
  its addresses and protocol, so that all its fragments go the same way), so that a flow keeps its order. The
  hash is SipHash keyed with `RandomState` once per process, so that a sender can't choose flows that all land in
  one receiver and leave the others idle. This takes the place of taillightd's dispatcher task and its queues:
  one hop, one wake-up and one lock per batch less, and no queue that drops between the dataplane and the TUN.
- **The dataplane waits for a packet tunnel.** Every packet tunnel is made with `Backpressure::Wait`. Before each
  step takes from the peers' lanes, the inbound task looks at the room in each of the tunnel's queues: with less
  than `OVERLAY_ROOM` (256 KiB) in one of them, it takes nothing from the lanes until one of them frees room,
  which wakes it (`queue::RoomFreed`, which costs the readers nothing while nobody waits), or until one would be
  passed over; otherwise it takes no more than the least room any of them
  has, checking each chunk's size before taking it, so that nothing taken is dropped for lack of room. What a
  lane counts (the sealed packets, with 128 bytes each) is more than what they open to.
- **Back to the socket.** The direct UDP path's reader hands its batches over with `Arrivals::receive_waiting`:
  handshakes, disco and STUN go to their queues first, and data waits while its peer's lane is full. A lane then holds
  2.25 MiB (`WAITING_LANE`), not 4 MiB; see "The room of a reader that waits" below. The reader waits as long as room
  is freed at least every 50 ms (`HELD_WAIT`); only after a wait that long without any is the rest of the batch
  dropped and counted (`from_underlay`). Meanwhile the system's socket buffer takes what comes, as in Go. DERP and the
  netstack drop as before: a relay's task also sends, and must not wait on the way in.
- **A receiver that is never read, or is gone.** One that takes nothing for `STALLED` (50 ms) is passed over
  until it takes again, as a stuck underlay is: what is for it is dropped and counted in `to_overlay`, and the
  others go on. One that is dropped is skipped at once, and what is for it counted there too. So neither can hold
  up the device for good; a stuck one holds up the others once, for 50 ms.
- **Handshakes and sending go on.** The inbound task goes on taking handshakes and disco from its own queue while
  the lanes wait, and the outbound task never waits for the inbound one. Behind a batch that waits in the
  socket's reader, a handshake waits too, as in Go; it is never dropped for it.
- **The queue's size.** A packet tunnel's queue holds 1 MiB (`WAITED_OVERLAY_LIMIT`) instead of 4 MiB, the
  netstack's still 4 MiB. Measured with `throughput_test` (release, macOS 27, Apple M1 Max, 3 rounds taking
  turns, alone on the machine), the UDP flood through a packet tunnel and netstack TCP:

  | Queue | UDP flood, rounds 2 and 3 | TCP, rounds 2 and 3 |
  |---|---|---|
  | 53e35d9 (4 MiB, drops) | 1.42, 1.43 Gbit/s | 0.94, 0.94 |
  | 256 KiB | 1.44, 1.44 | 0.93, 0.93 |
  | 1 MiB | 1.44, 1.45 | 0.97, 0.96 |
  | 4 MiB | 1.45, 1.43 | 0.91, 0.96 |

  The first round ran while the machine was loaded by others and is left out: there the 256 KiB queue lost
  30 % of the flood with no drop counted by us, in the receiving socket's buffer while its reader waited. So a
  queue too short for a hiccup moves the loss where it isn't counted. 1 MiB is 4 ms at 2 Gbit/s.

- **The room of a reader that waits.** At first a lane held 512 KiB for it, as what waits there is ping. But what has no
  room there waits in the socket's buffer instead, which is no shorter way, and one large read is 2 MiB with GRO: the
  reader stood with the rest of it in hand while the socket overflowed. Measured with taillightd as the exit node, one
  client sending UDP with GSO, on Linux arm64 with the flood's sender on the exit node's four cores, 3 rounds taking
  turns:

  | Room | Passed on, Gbit/s | Lost in the socket |
  |---|---|---|
  | 512 KiB | 9.32, 8.84, 9.19 | 17.9, 17.6, 17.2 % |
  | 2.25 MiB, one large read | 11.05, 11.05, 11.32 | 0 |
  | 4 MiB | 11.07, 10.94, 11.27 | 0 |
  | 4 MiB after a full batch, else 512 KiB | 11.08, 10.89, 10.92 | 0 |
  | 4 MiB while the socket's buffer is half full, else 512 KiB | 11.06, 11.13, 11.02 | 0 |

  So it is 2.25 MiB, without a look at the socket. All lanes together still take at most 16 MiB (`LANES_LIMIT`)
  beyond the 128 KiB (`LANE_BASE`) that each peer always has, however many peers flood. Apart from that, a socket's
  reader has at most one read in hand, and a socket receives into at most 4 slabs of 2 MiB; while all of them are held
  by what waits, it copies. With 8 slabs, processor time per byte was the same within about 1 %, so it is still 4.
- **The others, when many flood.** With 2.25 MiB, 7 flooding peers fill the 16 MiB; with 512 KiB, it took 32. A peer
  still has its 128 KiB, about 100 packets, but it shares the socket with the flood, and what overflows there may be
  its own. While the node keeps up with 16 floods, that costs nobody anything: with a socket buffer of 208 KiB on
  Linux, all of 80 new peers connected with their first handshake. A faster flood costs some of them a second one. For
  a peer with a session, it was measured on macOS (release, Apple M1 Max): 16 peers flood, and another sends a packet
  every 10 ms, 400 in a run. While the tunnel keeps up, all arrive, half of them within 0.1 ms, whatever the room.
  With a tunnel that pauses for 500 µs after each batch:

  | Room | Runs | Lost of the calm peer's | Its median delay, by run |
  |---|---|---|---|
  | drops while the socket's buffer is half full, up to 4 MiB | 5 | 0 | 1.1 to 1.8 s |
  | 512 KiB | 10 | 3 % (one run of ten) | 8 to 680 ms |
  | 1 MiB | 5 | 7 % | 8 ms to 2.1 s |
  | 2.25 MiB | 10 | 10 % (0 to 28 %) | 7 to 8 ms |
  | 2.25 MiB, all lanes together 48 MiB | 5 | 31 % | 10 ms to 1.4 s |
  | 4 MiB while the socket's buffer is half full, else 512 KiB | 5 | 69 % | 7 to 8 ms in three runs, 2.4 s in one |

  So a calm peer loses some there, but what arrives comes soon, and neither a smaller room nor a higher limit is better
  in both.
- **Woken, not polled.** At first the held inbound task looked again every 1 ms (`RECHECK`, as the outbound task
  does for underlays; 1 to 2 ms with Tokio's timer). A queue is held from 768 KiB on, which a TUN device's writer
  takes in 1.5 ms at 4 Gbit/s, and in 0.6 ms at 10: it ran dry meanwhile. Measured with
  `a_paced_reader_is_kept_busy` (ts_dataplane, release, Linux arm64 in an Apple `container` VM with 7 cores,
  3 rounds taking turns): readers on threads of their own, paced as a TUN device's writer is, with four flows
  each, while B sends more than they take. The share of time that a reader on time found nothing:

  | Queues and pace | Polled every 1 ms | Woken |
  |---|---|---|
  | 1 at 2 Gbit/s | 1.2–1.4 % | 0.8 % |
  | 1 at 4 Gbit/s | 15.2–15.7 % | 0.8 % |
  | 4 at 2 Gbit/s (0.5 each) | 0.2 % | 0.5 % |

  Faster paces are beyond what the dataplane opens on that machine (4.8 Gbit/s for one queue, 3.9 for four, the
  readers' threads included), so the readers wait for the dataplane there, both ways alike. The few hundred
  packets that the measurement counts as dropped for the tunnel are those after its readers stop.

## Consequences

- What isn't taken now waits in the system's socket buffer, and if that overflows, the system drops it, and
  `DroppedPackets` doesn't see it. On Linux, `SO_RXQ_OVFL` would count it; not done yet.
- One peer that sends more than the cores open holds up the others behind it in the same socket, as in Go,
  where before its lane dropped its excess and the others' packets went on. How much, see "The others, when many
  flood" above.
- The netstack doesn't wait: smoltcp's queues are its own, and a slow application shouldn't hold up a packet
  tunnel's traffic.

## Tests

- `a_tunnel_that_is_behind_loses_nothing` (ts_dataplane): 10,000 packets, about 12 MB, to a tunnel read slowly:
  with `Wait`, all arrive in order and nothing is dropped anywhere; with `Drop`, as before, packets are dropped.
- `a_queue_that_is_never_read_is_passed_over`: once the unread one has taken nothing for 50 ms, all of the read
  queue's flow arrives, and what is for the unread one is counted.
- `a_queue_that_is_gone_holds_up_nothing`: what is for a dropped receiver is counted exactly, and the other's
  flow all arrives.
- `handshakes_and_sending_go_on_while_a_tunnel_is_behind`: while a tunnel is read once every 20 ms under a flood,
  a new peer's handshake through the same socket gets through, and A sends to both peers.
- `freed_room_wakes_the_way_in`: on a paused clock, once a held tunnel's queue is emptied, the next packets
  come with no time passed. They came 1 ms later while the inbound task was polled.
- `a_flow_keeps_its_queue_and_flows_are_spread` and `the_key_decides` (ts_dataplane, `flow_queue`), and
  `each_flow_comes_to_one_queue` (ts_runtime): the spreading.
