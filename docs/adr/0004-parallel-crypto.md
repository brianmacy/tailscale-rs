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

## The budget, after this step

Per batch of n packets, on the direct path. Read from the code; Go's from wireguard-go (`device/send.go`,
`device/receive.go`, `conn/bind_std.go`).

### Sending

| Stage | Task or thread | Copies | Allocations | Kernel calls | Locks | Wake-ups | Queue (limit) |
|---|---|---|---|---|---|---|---|
| Packet tunnel to the dataplane (`queue::Tx::send`) | embedder | 1 per packet, into a `PacketMut` | 1 per packet, 1 `Vec` | 0 | 0 | 1 | from overlay (4 MiB) |
| Flows, filter, routes, nonces (`process_outbound_later`) | dataplane | 0 | flow table on a new flow | 0 | state, nonces | 0 | |
| Seal (`work::start`) | dataplane, and n/32 − 1 workers | 0, in place | 1 task per chunk past the first | 0 | 0 | 1 per chunk past the first | in flight (512 KiB) |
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
