# ts_smoltcp

A copy of [smoltcp] 0.14.0 with changes to its TCP, its buffers for packets and its set of sockets, for `ts_netstack_smoltcp`. It is in the workspace because
`[patch.crates-io]` doesn't reach the applications that depend on us.

- `src/` was copied whole, also what we don't use. It is left out of `rustfmt` and `clippy`, so everything that differs is
  a change of ours: `diff -r src ~/.cargo/registry/src/*/smoltcp-0.14.0/src`.
- The features are those that the netstack uses. The sizes that the original takes from features and environment
  variables are in `config` in `src/lib.rs`, which replaces its build script.
- Licensed as the original, under `LICENSE-0BSD.txt`, our changes included.

What the changes to TCP do (their tests are in `src/socket/tcp/test/changes.rs`, or beside the code where it has a file
of its own):

- A connection begins with 10 segments under way (RFC 6928).
- What the remote lacks by its selective ACKs is sent again (RFC 6675), spread over the round trip (RFC 6937), also if
  it's lost once more, however many are in one round trip. That goes on until everything that was under way has arrived, and counts as one loss. An ACK we
  send names up to 3 ranges. A remote without selective ACK is treated as before.
- On both sides, enough ranges are remembered for a window in which every other segment is lost, instead of 4: one for
  each two full segments of the largest buffer, and 32 at least (`src/socket/tcp/ranges.rs`). Beyond 32 for each side,
  they count as memory of the buffers.
- If segments turn out to arrive out of order on a path, a missing one gets a quarter of a round trip before it counts as
  lost, and the cut of the window that was made for nothing is taken back.
- The retransmission timer waits for 200 ms at least instead of 1 s, and doesn't send again what has arrived.
- One timeout in the handshake doesn't count as a loss, as the round trip may just be longer than the first timeout. The
  first data gets 3 s then (RFC 6298 section 5.7). After more than one, a connection begins with one segment (RFC 6928
  section 2).
- Slow start ends before it overflows a queue, by both signs that HyStart (RFC 9406) knows: ACKs that come without a
  pause for half a round trip, and a longer round trip.
- CUBIC's window grows by all that an ACK tells of, and only while it is used.
- A window that leaves room for part of a segment only isn't used for that (RFC 1122 section 4.2.3.4). Tiny segments
  would go out between the full ones.
- One ACK that opens much of the window lets only as much go as fits in 1 ms, or 10 segments if that is more. The rest
  follows at twice the window per round trip, in bursts of at most 64 KiB. What ACKs let go within that 1 ms doesn't
  wait for a timer, as on a fast network many are taken at a time and timers are no more exact than that
  (`src/socket/tcp/pacer.rs`).
- A FIN counts only if all data before it is taken. The original takes it although the window cut off the data before it.
- When a remote is heard from again after a silence longer than the retransmission timer first waited, what it hasn't
  acknowledged goes again at once, and the timer isn't doubled any more.
- If nothing answers for two round trips, the last segment is sent again as a probe, and a segment that is missing before
  one or two others counts as lost after a quarter of a round trip (RFC 8985, `src/socket/tcp/probe.rs`).
- With `set_buffer_growth`, the buffers grow with what the application reads in a round trip and with the congestion
  window, up to a limit for each connection. Their memory comes from a `BufferMemory` that all sockets share, is taken
  only when data comes, and goes back when a connection is idle or has ended. The window that the remote was offered is
  never taken back.

What the changes to the interface and its set of sockets do (`src/iface/socket_set.rs`, with tests in
`src/iface/interface/tests/sleeping.rs`):

- Only sockets that may have something to do are asked for packets and for their next timer: those that someone got
  mutable access to, those that got a packet, and those whose time has come. All are asked after the interface's
  addresses or routes have changed. So a socket's `poll_at` has to tell of everything that its `dispatch` would do. In
  builds with debug assertions, each poll checks that no socket was left alone that has something to do.
- When the memory that TCP buffers share gets scarcer, all are asked once (`SocketSet::on_memory_use`), so that idle ones
  give back what they don't use.
- A packet is shown only to sockets of its protocol, and one of a TCP connection first to the socket that took the last.

What the changes to UDP and raw sockets do:

- They count the packets that they drop because their buffer is full (`dropped`).
- A `PacketBuffer` can grow with what waits in it (`growing`), so that a socket with room for many packets takes no
  memory for them while it is idle.

To take a newer smoltcp, apply that difference to its `src/`.

[smoltcp]: https://github.com/smoltcp-rs/smoltcp
