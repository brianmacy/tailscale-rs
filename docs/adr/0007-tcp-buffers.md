# ADR 0007: the netstack's TCP buffers grow with need, within one limit

Status: accepted, December 2026.

## Context

The buffers of a netstack's TCP connection had a fixed size, 64 KiB each. No more than that can be under way, so a
connection got 25 Mbit/s at a round trip of 20 ms and 10 Mbit/s at 50 ms, however fast the link. A thousand
connections took 128 MiB at each end, also if they did nothing. Go's netstack lets its buffers grow to 8 MiB for
receiving and 6 MiB for sending, without a limit for all of them together.

Larger buffers alone don't help: with 4 MiB from the start, a connection filled the queue of the slowest router on its
way, which costs either packets or ping.

## Decision

- **How much a buffer may hold and how much memory it has are two things.** The first is its limit, which decides the
  window that the remote is offered. Memory is taken when data comes that needs it.
- **Receiving:** the limit is twice what the application read in the last round trip and 16 segments, and more while
  it reads faster and faster. An application that doesn't read, or a remote that sends little, doesn't raise it.
- **Sending:** the limit is twice the congestion window.
- **For a remote that is near, buffers stay at their starting size.** With a round trip below 1 ms, that already carries
  hundreds of Mbit/s. More mostly waited in queues on both machines, and everything else that goes there with it: at the
  same speed, between two nodes on one machine, the slowest 1 % of the pings took 2 to 5 times as long. All connections
  with a remote share what one of them found out, as one that begins while the queues are full can't tell. When a
  connection's round trips are 10 ms or more for 10 s, the path is another one, and the buffers grow again.
- **The starting size is 80 KiB on Linux and 64 KiB elsewhere** (`Config::tcp_buffer_size`). To a remote that is near,
  64 KiB cost 8 % of the speed on Linux against 0.8.0+brianmacy.36, and 24 % with one connection each way; 80 KiB make
  it 14 % faster, with a somewhat longer ping. On macOS, 72 and 80 KiB made nothing faster and only the ping longer. The
  measurements are in [ADR 0008](0008-little-waits-in-the-node.md).
- **It ends at 4 MiB for one buffer** (`TcpOptions::receive_buffer_max`
  and `send_buffer_max`), a window that carries 670 Mbit/s at 50 ms. Go lets one grow to 8 MiB for receiving and 6 MiB
  for sending, but without a limit for all. With 4 MiB, a few connections can have it at the same time.
- **All connections of a netstack share `TcpOptions::buffer_memory`,** 32 MiB. A buffer only gets a new size if as
  much again and an eighth of all memory stay free; for one below 128 KiB less than an eighth, down to half of that. So
  the more is taken, the less one connection gets, and a new one still gets a useful buffer after others have taken what
  they can, or 4 KiB at the very least. Data that finds no memory is dropped and counted
  (`Netstack::tcp_memory`), and comes again.
- **One peer gets at most half,** or as much as is still free if others have some. A peer is an address. Without that,
  one with many connections that nobody reads from left nothing for the others: even the smallest buffers can fill the
  memory together. The second address to do so gets half of what is left, and so on, so a node that uses both its IPv4
  and its IPv6 address still leaves a quarter.
- **Memory goes back** at once when a connection ends, every 10 s as far as it wasn't needed, and as soon as a buffer
  is empty if less than a quarter is free. Without the last, finished connections kept the memory from the others: a
  thousand that carried 100 KB one after another took 20.7 s instead of 2.9 s.
- **The limit for receiving goes back to its start** when the application has read nothing for 10 to 20 s, also if
  something still arrives. What has arrived and was acknowledged stays, as the remote won't send it again.
- **An offered window is never taken back.** What the remote was offered is accepted, also after the limit has gone
  down. The header holds the window in steps of 256 octets, so an ACK can name an end up to 255 octets before
  that of an earlier one; the higher one counts.
- **Enough gaps are remembered for the window** (`ts_smoltcp`'s `socket/tcp/ranges.rs`). What arrives out of order is kept
  as ranges: one for each two full segments of the largest buffer, about 1,700 at 4 MiB, and 32 at least. That is enough
  if every other segment is lost. With 32, a receiver threw away what came after the 32nd gap: 642 segments lost of a
  window of 8 MiB had 6,519 sent again. A range takes at most about 48 octets, so 80 KiB each way at 4 MiB. Beyond the
  first 32 of each side they count as memory of the buffers, and it goes back once no gap is left. A remote that sends
  tiny pieces gets no more of them, as segments count as 536 octets at least.
- **Slow start ends before a queue overflows** (`congestion/hystart.rs`). With larger windows, doubling until packets
  are lost drops up to half a window. ACKs that come without a pause for half a round trip slow the growth down, and a
  longer round trip as well ends it. HyStart++ (RFC 9406) goes by the round trip alone, which was only long enough once
  the queue was already full.

## Measurements

One connection over a simulated link, in simulated time, so the numbers don't depend on the machine. Go is its netstack
over the same link. Mbit/s, before and after, all from a start of 64 KiB, also below:

| Link | Round trip | Before | After | Go |
|---|---|---|---|---|
| 100 Mbit/s, no loss | 20 ms | 25.6 | 91.7 | 90.5 |
| 100 Mbit/s, no loss | 50 ms | 10.3 | 81.8 | 80.6 |
| 100 Mbit/s, 0.1 % loss | 20 ms | 17.4 | 45.5 | 36.2 |
| 100 Mbit/s, 0.1 % loss | 100 ms | 3.8 | 22.7 | 22.7 |
| 100 Mbit/s, 1 % loss | 20 ms | 6.9 | 10.5 | 6.7 |
| 100 Mbit/s, 1 % loss | 100 ms | 1.5 | 2.9 | 1.4 |
| 10 Mbit/s, queues of 10 to 50 KB | 40 ms | 6.5 to 9.6 | 8.5 to 9.6 | 8.2 to 9.4 |
| 10 Mbit/s, no loss | 2 s | 0.23 | 0.52 | 0.53 |

One connection at a round trip of 50 ms, as a transfer of 100 MB (10 MB before; 400 MB at 1 Gbit/s), and beside it one
question of 64 bytes after the other on another connection, as a ping. "Before" is 0.8.0+brianmacy.36:

| Link | Queue | Mbit/s before | After | Ping before | After: median | After: slowest 1 % |
|---|---|---|---|---|---|---|
| 100 Mbit/s | 625 KB (50 ms) | 10.4 | 94.2 | 50 ms | 95 ms | 100 ms |
| 100 Mbit/s | 2,500 KB (200 ms) | 10.4 | 94.2 | 50 ms | 97 ms | 114 ms |
| 100 Mbit/s, 0.01 % loss | 625 KB | 10.3 | 36.0 | 50 ms | 50 ms | 50 ms |
| 1 Gbit/s | 6,250 KB (50 ms) | 10.4 | 620 | 50 ms | 50 ms | 50 ms |

A connection that fills a link also fills part of its queue, which is what the ping shows. At 1 Gbit/s the 4 MiB are the
limit; with 8 MiB it was 877 Mbit/s.

Between two real nodes on one machine (macOS, release build), whose datagrams are held back so that a round trip takes 50 ms,
64 MiB take 1.3 s, 50 MB/s. The window reaches 4 MB after 12 to 13 round trips.

Connections that were busy and that nobody reads from now, on a link of 100 Mbit/s and 50 ms, and what a new one of the
same peer gets that sends 5 MB, with the time to connect: 53 Mbit/s beside none or 4 of them, 34 beside 8, 18 beside 16,
and 10 beside 31. Without the bound for a peer it was 53 beside 8, 43 beside 16 and 18 beside 31, but another peer could
get nothing: beside 100 unread connections that shared 256 KiB, its transfer hadn't ended after 60 s. With the bound it
gets 41 Mbit/s there, on a link of 100 Mbit/s and 10 ms.

From a round trip of 1 s on it is 1 to 2 % behind Go: the first retransmission timeout is 1 s, so the handshake is
repeated, and the round trip can't be measured by it.

Memory of both ends together, in MiB, for connections that carried 100 KB each, measured with 64 MiB for each end:

| Connections | Before, always | After: open | After: 100 KB carried | After: idle for 25 s |
|---|---|---|---|---|
| 1 | 0.8 to 1.0 | 0.5 | 0.8 | 0.7 |
| 100 | 26 | 1.1 | 14 | 1.7 |
| 1,000 | 255 | 5.9 | 103 | 7.0 |
