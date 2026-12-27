# ADR 0008: little of what the netstack sends waits inside the node

Status: accepted, December 2026.

## Context

What the netstack sends goes through a pipe, the dataplane's queue, the workers that encrypt it and the queue of the
direct transport before the socket has it. Together they took over 4 MiB. Whatever waits there is in the way of every
other connection to every peer, and of pings. With larger TCP windows (ADR 0007) there can be more of it.

What waits in the buffer of its TCP connection is in nobody else's way.

## Decision

- **What the netstack has on its way counts until the socket has it,** not only until the dataplane has taken it
  (`Tx::until_sent`). The space goes along through encryption and the transport's queue, and is free once the batch is
  sent. Then whoever waits for it is woken; no timer is involved.
- **The limit is a time, not a number of bytes:** as much as is sent in 250 µs on Linux and in 500 µs elsewhere. A
  number of bytes that fits one machine is too much for a slower one. After every 16 batches the limit follows how long
  they took, down to a half and up by a quarter at most, between 32 KiB (64 KiB elsewhere) and 1 MiB. It only grows if
  the sender had used it up.
- **Only the direct transport counts until sent.** A relay isn't waited for: a slow one mustn't hold up what goes
  elsewhere.
- **The pipe from the netstack holds 64 packets, on macOS 32,** instead of 1,024: enough for the reader to always find a
  batch. The netstack is woken once half of it is free, and not for each packet.
- Packet tunnels, as of a system VPN, keep their queue as it is. Their data has no better place to wait.

## Measurements

Two nodes on one machine (Apple Silicon; Linux arm64 in a container on it with 5 cores), over the direct path, with 1 or
4 TCP connections in one direction or as many in each. Pings go through the tunnel meanwhile. Release builds, taking
turns with 0.8.0+brianmacy.36 in each round; medians of the rounds.

The aim was a speed at most 3 % lower on average than that of 0.8.0+brianmacy.36, and a ping whose slowest 1 % take
at most 10 % longer, but for one case.

### Linux

10 rounds of 2 s, no pings lost. Gbit/s, and the time in ms that 99 % of the pings stayed below (p99):

| Case | .36 | 80 KiB, 250 µs (chosen) | Change | 64 KiB, 500 µs | Change |
|---|---|---|---|---|---|
| 1, one way | 1.90 / 0.36 | 2.56 / 0.39 | +35 % / +10.3 % | 1.79 / 0.39 | −5 % / +11 % |
| 1, both ways | 3.18 / 0.57 | 3.47 / 0.60 | +9 % / +6.0 % | 2.42 / 0.60 | −24 % / +6 % |
| 4, one way | 4.13 / 0.82 | 4.44 / 0.90 | +7 % / +9.6 % | 4.01 / 0.89 | −3 % / +10 % |
| 4, both ways | 5.77 / 1.31 | 6.08 / 1.51 | +5 % / +15.9 % | 5.84 / 1.36 | +1 % / +4 % |
| Speed on average | | | **+14 %** | | **−8 %** |

The first number is the size of a near peer's TCP buffers (ADR 0007), the second the time that data may wait in the node.

**Neither reaches the aim.** With 64 KiB the speed misses it, with 80 KiB the ping does, by one case: two are more than
10 % longer, not one. We took 80 KiB, for 14 % more speed: 0.36 to 0.39 ms and 1.31 to 1.51 ms are small differences, and
close to what 10 rounds can tell apart. The aim stays as it is.

How far the changes of p99 with 80 KiB and 250 µs may be off, as the range that 90 % of random draws from the rounds
gave: −15 to +27 % for 1 one way, −3 to +15 % for 1 both ways, +4 to +21 % for 4 one way, −48 to +39 % for 4 both ways.

**The longer ping doesn't come from the higher speed alone.** 4 connections in both directions, held to the same speed, 10
rounds of 2 s; p50 / p99 in ms:

| Speed | .36 | 80 KiB, 250 µs (chosen) | 64 KiB, 250 µs |
|---|---|---|---|
| 2.5 Gbit/s | 0.80 / 4.67 | 0.71 / 3.92 | 0.61 / 1.74 |
| 4.5 Gbit/s | 0.73 / 1.71 | 0.84 / 2.06 | 0.76 / 2.32 |

Close to full speed the median is 15 % longer than before with 80 KiB (10 to 16 % in 90 % of random draws) and 4 % with
64 KiB, so what is left waits because of the larger windows. Where, isn't measured. p99 varied too much to tell.

80 KiB with 500 µs was as fast, but p99 was 40 % longer with one connection each way (12, 16 and 10 % in the others).

What the limit does alone, both with 64 KiB, in 4 rounds of 1 s of an earlier run: nothing that could be told from
chance on Linux, neither for speed nor for ping. So there it matters only together with the larger buffers.

### macOS

4 rounds of 1 s, no pings lost, with 64 KiB and 500 µs:

| Case | .36 | Now | Change |
|---|---|---|---|
| 1, one way | 1.08 / 0.84 | 1.08 / 0.87 | 0 % / +4 % |
| 1, both ways | 1.00 / 1.48 | 1.07 / 1.58 | +7 % / +6 % |
| 4, one way | 1.05 / 3.03 | 0.98 / 2.32 | −7 % / −24 % |
| 4, both ways | 1.13 / 5.99 | 1.43 / 3.97 | +26 % / −34 % |
| Speed on average | | | **+7 %** |

This reaches the aim. With 80 KiB the speed was the same on average, and p99 with one connection 36 and 43 % longer.

The limit alone made 4 connections in both directions faster there, from 1.06 to 1.32 Gbit/s, and p99 went from 5.87 to
3.91 ms (4 rounds of 1 s of an earlier run).
