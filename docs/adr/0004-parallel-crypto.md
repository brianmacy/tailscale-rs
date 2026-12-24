# ADR 0004: crypto outside the dataplane's lock, on several cores, in order

Status: accepted, December 2026. Follows [ADR 0002](0002-backpressure-and-drop-counts.md); part of
brianmacy/tailscale-rs#34. This is the first of four steps: the others (the two directions as tasks of
their own, one copy each way, fewer kernel calls and wake-ups) get their own sections here as they land.

## Context

The dataplane is one Tokio task, `DataPlane::step`, that takes one batch per wake-up. It held the state's
lock for all of a batch, sealing or opening every packet inline, so all of a node's traffic in both
directions was encrypted on one core, and nothing else could touch the state meanwhile: not the other
direction, not a timer, not a change of peers. ChaCha20-Poly1305 is most of the work per packet. Go's
dataplane (wireguard-go) seals and opens on as many workers as there are cores and keeps the order per
peer, and was ahead of ours in both directions through an exit node, with less ping under load (1.9 ms
against 3.1).

The direct UDP path's actor also handled every batch sent and received as a message, by turns with its
control work (disco, rebinding, port mapping), so a slow control step held up packets.

## Decision

### The direct path's packets leave its actor

`DirectActor` keeps the control work. One task sends and one receives per socket, each with a snapshot of
the sockets (`Paths`) that the actor publishes whenever it opens, closes or replaces one. A rebind
publishes the paths without the old socket before it opens the new one, so neither task keeps it. What is
sent to an address that is being repaired, and what a socket refused, still goes through the actor,
packet by packet, as before. `packets_are_received_while_the_actor_is_busy` failed before: it timed out
after 5 s.

### Crypto in jobs

`ts_tunnel` splits each step that touches packets in two:

- **Sending:** `Endpoint::send_later` does everything that needs the state: sessions, handshakes, the
  queue of packets that wait for one, keepalives. For data on a live session it reserves a run of nonces
  and hands back a `SealJob`: the cipher (shared, not copied), the receiver's id, the first nonce and the
  packets. `SealJob::seal` needs nothing else. A job can be split into parts with consecutive nonces.
- **Receiving:** `Endpoint::recv_later` sorts the packets and runs handshake and cookie messages, which
  stay serial. Data for a live session comes back as an `OpenJob`, after a cheap replay check that does
  not set the window. `OpenJob::open` checks the tags. `Endpoint::commit` then takes the opened packets
  in the order the batches arrived: the session must still exist with the same keys, and each counter is
  checked against the window and set, then come the session's confirmation and rotation, keepalive and
  roaming. Only then do the packets reach the filters, flows and routes. A packet whose tag is wrong
  changes nothing: `an_unauthentic_packet_changes_nothing`.

`Endpoint::send` and `Endpoint::recv` do both halves inline, as before.

### Who does the work

The dataplane takes the lock to decide what to do with a batch, lets go of it for the crypto, and takes
it again to pass on what is done. A job of up to 32 packets (`work::CHUNK`, about 30 µs of sealing on a
laptop core) is done on the spot, as is every job on a machine with two cores or fewer. A larger one is
cut into chunks of 32; all but the last go to Tokio's other workers (`tokio::spawn`), and the dataplane
does the last itself meanwhile. One fast peer is the usual case, so one peer's chunks run at once.

### Order

Chunks wait in two queues in the dataplane, one per direction, in nonce order and arrival order. Each
step passes on the chunks at the front that are done, and `step` also wakes when the first one is done.
A chunk that failed (its task panicked) is dropped in its place, and the rest go on. Received batches are
committed in the order that they came, so the replay window sees them as a single thread would.
`a_large_batch_arrives_whole_and_in_order` sends 20 batches of 300 packets through two dataplanes on four
workers. `batches_sealed_out_of_order_use_each_nonce_once` and
`a_replay_opened_at_the_same_time_gets_in_once` test the tunnel's half.

### Limits

What is being sealed or opened counts toward a limit of 512 KiB per direction (`IN_FLIGHT_LIMIT`, the
same as `ROOM`, a dozen chunks). An underlay that is waited for (ADR 0002) needs room for all that is
being sealed as well as `ROOM` before the dataplane takes more from overlays, as it all may be for that
underlay. A first version let 3.5 MiB be in flight. Once a stuck underlay had been passed over, it could
come back only with an empty queue, which never happened while packets kept coming, and
`a_flood_waits_rather_than_being_dropped` lost up to 29 % of its packets in one run of five.

## The budget, after step one

Per batch of n packets, on the direct path. Read from the code; Go's from wireguard-go (`device/send.go`,
`device/receive.go`, `conn/bind_std.go`).

### Sending

| Stage | Task or thread | Copies | Allocations | Kernel calls | Locks | Wake-ups | Queue (limit) |
|---|---|---|---|---|---|---|---|
| Packet tunnel to the dataplane (`queue::Tx::send`) | embedder | 1 per packet, into a `PacketMut` | 1 per packet, 1 `Vec` | 0 | 0 | 1 | from overlay (4 MiB) |
| Flows, filter, routes, nonces (`process_outbound_later`) | dataplane | 0 | flow table on a new flow | 0 | state, nonces | 0 | |
| Seal (`work::start`) | dataplane, and n/32 − 1 workers | 0 to seal, in place; but the header was put in front by moving the packet, and the tag's `extend_from_slice` could regrow the buffer: 1 copy per packet (until step two) | 1 task per chunk past the first | 0 | 0 | 1 per chunk past the first | in flight (512 KiB) |
| Pass on in order (`write_to_underlay`) | dataplane | 0 | 1 `Vec` | 0 | state | 1 | to underlay (4 MiB) |
| Send (`direct::send`, `udp::Batch`) | send task | 1 per packet, joined for GSO | 1 buffer per batch | Linux 1 per 64 KiB (GSO); macOS 1 per 32 (`sendmsg_x`) | 0 | | socket |
| Go | TUN reader, encryption workers, sender per peer | 0 | 0, pooled | Linux GSO; macOS 1 per packet | 1 per element | 1 per element | 1024 elements |

### Receiving

| Stage | Task or thread | Copies | Allocations | Kernel calls | Locks | Wake-ups | Queue (limit) |
|---|---|---|---|---|---|---|---|
| Receive (`direct::receive`) | receive task | 0 | 1 per packet (GRO split) | Linux 1 per 32 (`recvmmsg`, GRO); macOS 1 per packet | 0 | 1 | from underlay (4 MiB) |
| Sort, replay check (`process_inbound_later`) | dataplane | 0 | 1 `Vec` | 0 | state | 0 | |
| Open (`work::start`) | dataplane, and n/32 − 1 workers | 0, in place | 1 task per chunk past the first | 0 | 0 | 1 per chunk past the first | in flight (512 KiB) |
| Commit, filters, flows, routes (`finish_inbound`) | dataplane | 0 | 1 `Vec` | 0 | state | 0 | |
| To the packet tunnel (`write_to_overlay`) | dataplane | 0 | 0 | 0 | 0 | 1 | to overlay (4 MiB) |
| Go | receiver per socket, decryption workers, sequential receiver per peer | 0 (1 to coalesce for the TUN's GRO) | 0, pooled | Linux `recvmmsg`, GRO | 1 per element | 1 per element | 1024 elements |

Where ours is higher: one copy each way and an allocation per packet (step three), the per-packet kernel
calls on macOS that have no private batching (step four), and wake-ups per batch across four tasks rather
than across workers (steps two and four).

## Step two: no copy and no allocation per packet

Status: done on `review-1221-b`, December 2026, in six commits: room in front of a packet (`ts_packet`),
owned batches through the packet tunnel, the tunnel's grouping, GSO trains sent as iovecs, received
packets as slices of slabs, packets to send cut from slabs, the dataplane's grouping, and the netstack's
pipe carrying packets. No benchmark ran for this step: the counts below are what it is held to.

- A packet is made with room in front for WireGuard's header (`HEAD_ROOM`, 64) and behind for the
  padding and tag (`TAIL_ROOM`, 32), so it is sealed and opened where it is.
- Packets are cut from slabs (`ts_packet::Slabs`): 256 KiB for packets to send, 2 MiB (one `recvmmsg`
  with GRO) for those received. A slab is used again once none of its packets is left; four are kept, and
  more are made, and counted, while all are in use. A packet's capacity ends where it does, and its room in
  front is zeroed before it becomes part of it, so a packet never shows what an earlier one, perhaps
  another peer's, left in the slab.
- Received datagrams are not copied out of the buffer they came in. The one move left is deliberate: a
  datagram that came alone, in less than 16 KiB of its 64 KiB slot, is moved next to the one before, so
  that a few small packets don't keep a 2 MiB slab each.
- Ownership crosses every boundary inside the fork: `PacketSender::send_packets`,
  `PacketReceiver::recv_packets`, the netstack's pipe, the dataplane's queues. The APIs that take `&[u8]`
  (`PacketSender::send`, `batch`) copy once, into a slab.

### Memory that packets hold

A packet that is held keeps its whole slab, however small it is. Read from the code:

- A socket receives into at most 4 slabs of 2 MiB (`udp::SLABS`, `SLAB`): 8 MiB. A receive asks only
  for as many 64 KiB slots as are left in its slab, and starts a slab again from the front once none of
  its packets is left, so small datagrams that arrive a few at a time share a slab. While every slab has a
  packet in it, each datagram is copied into a buffer of its own (`udp::RECEIVED_COPIED`), which holds
  only its own bytes. So per socket: at most 8 MiB of slabs, plus the copies, which the queues bound.
- Packets for the tunnel (`for_tunnel`, `PacketSender::buffer`) and the netstack's come from at most 4
  slabs of 256 KiB per thread, 1 MiB; past that, a packet has a buffer of its own.
- The worst case per queued byte: a 60-byte packet that keeps a 2 MiB slab, 35,000 times its size. That
  can happen to no more than 4 slabs per socket; after that, datagrams are copied. The queues count packet bytes: 4 MiB from
  the underlay, 4 MiB to the overlay, and the netstack's pipe 1,024 packets (`PIPE_LIMIT`, up to 1.5 MB
  at an MTU of 1500). In all, a slow reader can keep about 8 MiB of slabs per socket, 1 MiB per thread
  that cuts packets, and the queues' own bytes, not more.

### Sending, now (read from code; counts marked M are measured by the tests below)

Bulk UDP through an exit node on Linux; per packet unless marked `/b` (per batch of up to 64).

| Stage (file) | Task | Copies | Allocations | Crossings | Other work per packet | Locks | Wake-ups | Queue (limit) |
|---|---|---|---|---|---|---|---|---|
| Embedder, `PacketSender::buffer` and `send_packets` (`src/packet_tunnel.rs`) | embedder | 0 (1 through `send`) | 0 warm (slab), 1/b `Vec` | 1 handoff | | 0 | 1/b | from overlay (4 MiB) |
| Netstack instead, `TxToken::consume` (`ts_netstack_smoltcp/src/pipe.rs`) | netstack | 0 | 0 warm (slab) | 1 handoff to the uplink task, 1 to the dataplane | | 0 | 1 per packet into the pipe | pipe (1024 packets), then from overlay |
| Flows, filter, routes, nonces (`process_outbound_later`) | dataplane | 0 | M 9 to 10 /b with sealing | | flow update, header parse; route once per destination | state | | |
| Pad and seal (`pad_packets`, `work::start`) | dataplane, and workers | 0, in place, in the tail room | 1 task per chunk of 32 past the first | | ChaCha20-Poly1305 | 0 | 1 per chunk past the first | in flight (512 KiB) |
| To the underlay (`write_to_underlay`) | dataplane | 0 | | 1 handoff | | state | 1/b | to underlay (4 MiB) |
| Send (`udp::Batch::send`) | send task | 0, iovecs | M 0 | 1 `sendmsg` per GSO train of up to 64; `sendmmsg` for the rest. macOS: 1 `sendmsg_x` per 32 with `apple-private-batching`, else 1 per packet | | 0 | | socket send buffer |

Totals: 0 copies (1 through the APIs that borrow), 0 allocations per packet, about 10 per batch; 1 kernel
call per 64 packets; 2 task handoffs (3 through the netstack). Queues in series: 4 MiB + 512 KiB + 4 MiB
+ the socket's, about 8.5 MiB, which is 68 ms at 1 Gbit/s. Shared by both directions: the dataplane's
task and its state.

### Receiving, now

| Stage (file) | Task | Copies | Allocations | Crossings | Other work per packet | Locks | Wake-ups | Queue (limit) |
|---|---|---|---|---|---|---|---|---|
| Receive (`udp::linux::try_recv`) | receive task | 0; a lone datagram under 16 KiB is moved within the slab | M 0 warm | 1 `recvmmsg` per 32 datagrams, each up to 64 KiB with GRO. macOS: 1 per datagram | | 0 | 1/b | socket receive buffer |
| Group by sender (`direct::receive_batch`) | receive task | 0 | 1 to 2 /b | 1 handoff | | 0 | 1/b | from underlay (4 MiB) |
| Sort, replay window (`process_inbound_later`) | dataplane | 0 | M 10 to 11 /b with opening | | packet type | state | | |
| Open (`work::start`) | dataplane, and workers | 0, in place | 1 task per chunk past the first | | ChaCha20-Poly1305 | 0 | 1 per chunk past the first | in flight (512 KiB) |
| Commit, filters, flows, routes (`finish_inbound`) | dataplane | 0 | in the above | | source filter, rules, flow lookup and update; route once per destination | state | | |
| To the packet tunnel or netstack (`write_to_overlay`, `recv_packets`, `send_packet_async`) | dataplane, then embedder or the netstack's downlink | 0 | 0 | 1 handoff, 2 to the netstack | | 0 | 1/b; the netstack 1 per packet | to overlay (4 MiB); pipe |

Totals: 0 copies but the deliberate move, 0 allocations per packet, about 13 per batch; 1 kernel call per
32 datagrams; 2 handoffs (3 to the netstack). Queues in series: about 8.5 MiB and the socket's.

Go (wireguard-go `device/`, `conn/bind_std.go`), for both directions: 0 copies, 0 allocations (pools),
the same kernel calls on Linux and 1 per packet on macOS, a queue of 1024 elements per stage, and a lock
and wake-up per element. Ours is now level on copies, allocations and kernel calls; wake-ups were not compared.
What is higher: the queues (about 8.5 MiB in series where 1.25 MB is 10 Gbit/s × 1 ms), and the one task
that both directions share.

### The design, for step three

| | Now | Design |
|---|---|---|
| Copies per packet | 0 | 0 |
| Allocations | 0 per packet; about 10 /b each way | 0 per packet; fewer per batch, at most the counts below |
| Tasks | one dataplane task for both directions | one per direction, crypto on workers as now |
| Locks | the whole state, per batch, each direction | each direction its own state; peers and tables swapped in whole (#36) |
| Waiting for an underlay | `send_within` and a recheck every 1 ms | woken when there is room |
| Queues in series | about 8.5 MiB each way | sized in bytes for a stated rate × round trip, settled by measuring ping under load |
| Full queue | backpressure, or a counted drop | the same; receive stops reading the socket rather than drop |
| Per-packet work | flow LRU touched per packet; a span per batch | the LRU once per flow per batch; no span per batch on the hot path |
| Kernel drops | not counted | `SO_RXQ_OVFL` on Linux, its macOS equivalent where there is one |

### Held by tests

These fail when a batch costs more; their limits are the CI limits.

| Test | Holds |
|---|---|
| `ts_tunnel/tests/budget.rs` | sealing 2 and opening 6 allocations a batch, for 16 to 250 packets; sealed and opened in place |
| `ts_dataplane/tests/budget.rs` | 10 allocations a batch out, 11 in, for 16 to 1000 packets; no packet moves between two dataplanes |
| `udp::tests::sent_and_received` | 0 allocations to send, GSO and not |
| `udp::tests::received_packets_are_slices_of_one_slab` | 0 allocations to receive once a slab is there; packets side by side in it |
| `udp::tests::a_slab_is_used_again_and_shows_nothing_of_before`, `ts_packet` `slabs` tests | slabs used again; no packet shows another's bytes |
| `ts_netstack_smoltcp` `pipe` tests, `packet_tunnel` tests | the netstack's and an embedder's packets pass without a copy |

### Not shown by the tables

- The dataplane's lock is also taken by its timers (handshakes, keepalives), peer changes and the GC of
  idle peers. How long a change of peers holds it at a realistic size is not measured.
- Per-packet work doesn't grow with idle peers: the maps are hashed by peer and the routes are tables.
- Idle, the sockets and queues wait for readiness; only an underlay that is waited for is rechecked
  every 1 ms.
- Read once: whether a socket can do GSO (turned off for good on its first refusal, and counted), and the
  socket buffers' sizes.

## Step three: parallel paths

### Order per peer

- Chunks in flight wait in a queue per peer, not one for everyone: a peer whose chunk isn't done holds up only
  its own. Each peer's chunks go on in the order of their nonces, and those opened are committed in the
  order they came. Replay is checked in the session at commit, after authentication, as before.
- A worker that finishes a chunk sends it on a oneshot channel and wakes the dataplane. The sender is dropped
  before the wake-up, so a chunk that panicked is found failed and its packets dropped, not waited for.
- Handshakes, disco and STUN in a received batch go on at once; only its data waits to be opened.
- A peer removed or given a new key while its data is being sealed: the sealed data is dropped at the end,
  as the key it was sealed for is not the peer's any more. Its nonces were used up, so none is used twice.
  Data opened for a session that is gone meanwhile is dropped at commit, which checks the session and its
  cipher.
- Tests: `per_peer_tests::one_peer_waits_alone`, `in_flight.rs`, and as before
  `a_large_batch_arrives_whole_and_in_order` and the tunnel's nonce and replay tests.

### A task for each direction

- `run` takes packets from overlays and runs the timers on its own task, and those from underlays on a second
  task, which it starts and stops with itself; a panic in either ends both. Each holds only its own state while
  it waits, so a large batch being sealed in line, as on two cores, no longer holds up what is received, nor
  the other way round. They share the lock on the routes and sessions, held only to decide and to pass on.
- The outbound task waits for the next timer. A received batch that sets a sooner one wakes it; most don't, so
  receiving costs it no wake-up.
- Test: `packets_from_underlays_do_not_wait_for_those_from_overlays`. It holds the outbound state and shows
  that received packets go on; that the two run on different threads is read from the code, not tested.
- Done chunks go on together: those for the same underlay address in one batch, a GSO train, and those from
  the same one in one batch to each overlay, a write to the TUN in which TCP segments can be joined. Nothing
  waits for chunks that aren't done. Test: `a_batch_in_chunks_goes_on_whole`.
- What the outbound task sleeps until is kept under the lock, and whoever changes the timers with it held,
  the inbound task or `inner()`, compares with that and wakes it if sooner. Test:
  `a_sooner_timer_wakes_the_outbound_task`.

### Receiving without the lock

- The receive task sorts each batch by session from a table that the dataplane publishes when sessions begin
  or end, reserves the place in that peer's lane and hands the chunks to the workers. It takes no shared lock,
  runs no filters or routes, and waits for nobody; the dataplane's lock is taken only to commit what was
  opened and to handle what isn't data. A stale table is harmless: commit checks the session and its cipher.
  The tunnel keeps a version of its sessions, so the table is made again only when that changed, also when a
  session just expired, and not on every use of `inner()`.
- Each peer's lane holds up to 4 MiB, one large read (up to 2 MiB from one sender on Linux) and what comes
  while that is opened, and all lanes together up to 16 MiB. Of a batch, what fits goes in, in order, and only
  the rest is dropped and counted in `from_underlay`; the other peers go on. So a slow peer or a full TUN fills
  only its own share, and a short delay of the inbound task is a wait, not loss. Each lane may always have
  128 KiB, whatever the others have, so that a few peers that are slow or send too much on purpose can't take
  the room of all the others. What the inbound task took from a lane counts in it until it is passed on, and
  is freed also if the round is cut off, as when the task is stopped.
- Disco and STUN go to their own queues, and handshakes and data for sessions not yet in the table to the
  dataplane's; each drops what doesn't fit, so a stranger's flood crowds out none of the others.
- The inbound task opens a chunk itself only if no other waits for it; when several do, in one lane or several,
  they go to other workers. Sealing likewise: a batch with a little for each of many peers is spread as a large
  one is, with only its last chunk sealed on the outbound task.
- It takes at most 8 chunks from a lane in a round, passes on what it opened, and goes on with the next round
  at once: a lane refilled as fast as it is opened keeps neither the other lanes nor its own packets waiting.
- Handing over never waits, so the socket's reader takes some of its task's budget for each batch, and under a
  flood lets the other tasks on its thread run.
- Receive slabs are reused once their packets are gone; past four, a datagram is copied into its own buffer,
  so nothing is made or zeroed between reads in steady state (`udp::tests`).
- Tests: `lanes.rs` (one peer held up while the socket goes on being read and another's packets arrive; a large
  read taken as far as it fits; a refilled lane; the keys of expired sessions; four flooding peers and a fifth
  that still gets its packets through), `arrivals::tests` (taken bytes freed when a round is cut off),
  `spread.rs` (8 peers with 16 packets each, opened and sealed on several workers), the tunnel's
  `sessions_version_changes_as_sessions_begin_and_end`, and `flood_test`. The expiry is tested through
  `inner()`, as the async dataplane's clock can't be moved on.
- Checked once, not measured: TCP and UDP through two nodes on this machine drop nothing `from_underlay`.

### Sending without the lock

- The outbound task reads the routes, the queues to the underlays and the peers from a snapshot (`departures`),
  which the dataplane publishes under its lock: the peers when the tunnel's version of its sessions changes or
  the first peer's time in it is up by either clock, and all of it after every use of `inner()` and when an
  underlay is added. A peer is in it only while its time is still to come, so a session due for a new one
  doesn't have the table made again on every batch.
  The tunnel's version now also changes when a handshake starts or stops waiting for the next data.
- A peer that has a live session, not due for a new one, and no handshake waiting for the next data is sent
  to with nothing but the session's nonces, which the snapshot's sender shares with the session. Its time is
  checked once per batch by the monotonic clock and by the wall clock: the first stands still while the
  system sleeps, and after a sleep a session past its lifetime goes the slow way, which starts a handshake,
  as before. What else
  sending does (the timer that waits for an answer, from the first data sent after the last answer; the
  handshakes that are due; the active peers) follows
  under the lock: at once if the lock is free, otherwise within 20 ms. The rest goes the slow way, under the
  lock, as before: data for a peer without a session, for this node itself, and timer events. The flows have
  a lock of their own, so both tasks note them without the dataplane's.
- A peer goes one way or the other for a whole batch, and batches go in turn on one task into the same queue
  per peer, so each peer's nonces stay in the order its data is sent, whichever way each batch went.
- What was sealed goes out only if the latest snapshot still has its peer with the key it was sealed for, and
  it is passed on without the lock. Each step takes the latest snapshot after its wait, so a peer that is
  removed or has a new key gets nothing more from then on.
- The timer that the outbound task waits for is the one it read when it last held the lock; whoever sets a
  sooner one wakes it, as before.
- Tests: `departures.rs` (batches by turns with and without the lock while others are still being sealed,
  all in order; a removed peer gets nothing more), `departures::tests` (sealed data checked against the latest
  snapshot after a new key and a removal; a sender past its time by the wall clock alone; the table made
  once beside a session due for a new one), and the tunnel's `a_sender_shares_the_sessions_nonces`,
  `a_sender_only_while_sending_takes_nothing_else` and `sent_later_waits_for_an_answer`.

## Measurements

Two nodes in one process (`throughput_test`, release, four Tokio workers between them), Gbit/s received,
the mean of 4 interleaved rounds, twice. macOS Apple Silicon at a load of 5 to 9 (a shared machine), so
only the differences count; Linux arm64 in a container at a load of 0 to 1.

| | before | actor split | split and parallel crypto | the same, chunks of 64 |
|---|---|---|---|---|
| macOS UDP | 1.51 | 1.59, 1.57 | 1.52, 1.54 | 1.56 |
| macOS TCP | 0.87 | 0.96, 0.96 | 0.95, 0.96 | 0.95 |
| macOS UDP, `apple-private-batching` | 1.77 | 1.80, 1.77 | 1.79, 1.79 | 1.80 |
| macOS TCP, `apple-private-batching` | 1.03 | 1.02, 1.05 | 1.01, 1.04 | 1.04 |
| Linux UDP | 5.34 | 5.42, 5.36 | 7.09, 7.05 | 5.31 |
| Linux TCP | 1.65 | 1.65, 1.65 | 1.62, 1.63 | 1.65 |

- On Linux a UDP flood is 31 % faster. Its batches are 64 packets, so chunks of 64 never leave the
  dataplane's thread and gain nothing, which is why a chunk is 32. 4.4 % of what is sent is now lost, all
  of it in the receiver's socket buffer (`RcvbufErrors` rose by about 5,000 GRO datagrams of 32 packets
  per run, against 50 before, and the dataplane dropped none): the sender now outruns the receiver, and
  the system drops what does not fit, as ADR 0002 intends.
- On macOS, the sockets are the limit (ADR 0003), so more cores for crypto change nothing; without the
  private batching, the flood is 3 % slower than with the split alone, about the noise between rounds.
- Netstack TCP is 1 to 2 % slower on Linux and unchanged on macOS: a single stream's batches are small and
  sealed inline, so this is the cost of taking the lock twice per batch.
- Pending: ping under load, and the exit-node benchmark against Go (brianmacy/taillightd), which has the
  many-core traffic this is for.
