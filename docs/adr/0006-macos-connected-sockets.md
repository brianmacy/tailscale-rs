# ADR 0006: on macOS, a busy peer gets a connected socket

## Context

On macOS all peers shared one unconnected UDP socket per address family. XNU handles such a socket more slowly
than one connected to a single address. Its `sendmsg_x` passes a whole list of datagrams to `sosend_list` only
if the socket is connected; otherwise it loops over `sendit`, one datagram at a time. A small C program measured
the CPU time per datagram on loopback (#41): 4.2 µs to send 32 per call unconnected, 3.0 µs connected; 1.7 µs to
receive one per call unconnected, 1.0 µs connected.

`udp::connect_from` already opened such sockets, on the shared port, for addresses that macOS blocks for the
shared socket (ADR 0003's repairs). The actor sent to those, one packet at a time.

## Decision

An address to which the sending task sends 1 MiB within a second (`BUSY_BYTES`, `BUSY_WINDOW`), or from which
the shared socket's receiving task gets as much, gets a socket of its own, connected to it, on the shared port, at
most 16 (`MAX_BUSY`). The receiving side matters as much: once a busy peer sends us from a socket of its own, it
sends faster, and on the shared socket its flood filled the buffer where everyone else's packets come, so that the
system dropped another peer's pings there (`crowded_socket_test`). Only on macOS: Linux has GSO and
shares a port between sockets in another way.

- The sending task sends from every open socket of an address's own, busy or repaired, in batches
  (`udp::Batch::send_connected`): with `apple-private-batching`, `sendmsg_x` without an address, which XNU then
  sends as one list; without it, as in the App Store build, one `send` per datagram, still connected. Only a
  repaired address whose socket isn't open still goes through the actor.
- A socket is closed when it went unused since the last look (every 10 s), when its receiver has stopped, on a
  rebind of its family, on a network change, on stop, before a repair of the same address, and on any send
  error. The rest of that batch then goes through the actor from the shared socket. `Socket::stop` cancels the
  socket's token, so that a send under way lets go of it and its port is free.
- Receiving stays one datagram per call. `recvmsg_x` on these sockets was no faster (below).
- What comes to the shared socket is counted before anyone knows who sent it, so each task counts at most 256
  addresses per second (`MAX_COUNTED`). An address that is busy only with what it sends us gets a socket of its own
  only while one is free; one that we send much to takes the place of such an address when all 16 are taken,
  unless we have sent to that one since.
- A socket counts as used if it sent or received since the last look: a peer that only sends us, with a
  keepalive every 10 s, keeps it.
- Two send errors concern a datagram or the moment, not the socket, and keep it (`udp::GivenUp`): `EMSGSIZE` drops
  the datagram that is too long and sends the rest; `ENOBUFS`, the interface's queue full, drops the rest of the
  batch, as the system drops UDP at a full queue from any socket, which never waits for room there. Both are counted
  as unsent. Any other error closes the socket as before. The `EMSGSIZE` case is tested on the loopback; a full
  interface queue can't be made there, so the `ENOBUFS` case is reasoned from XNU's UDP output, not measured.

## Measurements

macOS 27, Apple M1 Max, natively, on a shared, busy machine. `throughput_test` in release with
`apple-private-batching`, ef8ccdfe against this change, taking turns, 4 rounds of 5 s each. CPU is the user and
system time of the whole test process.

| | Before | After |
|---|---|---|
| TCP through the tunnel | 0.88–1.01 Gbit/s, 15.8–18.1 s CPU | 1.28–1.67 Gbit/s, 10.7–15.5 s CPU |
| UDP flood, received | 1.38–1.79 Gbit/s, none lost | 2.49–4.01 Gbit/s, none lost, 13.7–15.7 s CPU (11.4–12.3 before) |

In each round TCP was 1.4 to 1.8 times as fast and the flood 1.8 to 2.2 times, with less CPU per byte. The machine
was busier in rounds 2 to 4, on both sides.

Two earlier versions, measured the same way:

- Sockets of their own only for addresses we send much: TCP as above, but the flood lost 30 to 40 %. No counter of
  ours showed the loss, nor the system's count of datagrams dropped at a full socket buffer; where it went was not
  found. Giving the senders of a flood a socket of their own, too, ended it.
- Also receiving with `recvmsg_x` on these sockets: no faster (2.66–2.85 Gbit/s, 36–39 % lost; TCP 1.46–1.49
  Gbit/s), so it isn't used.

Not measured: a real network interface, and an exit node with many busy clients on macOS.
