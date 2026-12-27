# ADR 0003: batched sends on macOS, for builds outside the App Store

Status: accepted, December 2026. Follows [ADR 0002](0002-backpressure-and-drop-counts.md).

## Context

Taillight and Porthole ship through GitHub releases and a Homebrew tap, not the App Store, so private
macOS API is acceptable where it makes connections faster. On macOS, the direct path sent one datagram per
system call, and the sending thread spent about 60 % of its time in `sendto`.

macOS has `sendmsg_x` and `recvmsg_x`, which take several datagrams per call, but they are declared only in
XNU's own `sys/socket.h`, not in the SDK. It has nothing like Linux's GSO or GRO.

## Decision

With the `apple-private-batching` feature of `ts_runtime`, off by default, `udp::Batch::send` on macOS hands
up to 32 datagrams to `sendmsg_x` per call (`kern.ipc.maxsendmsgx` allows 256). A call that sends only
some of them returns how many it sent; the rest go in the next call. A datagram that the system refuses
ends a batch, and the direct path sends everything from there on one at a time, through its usual path,
which also repairs a closed socket. That is our own code: `quinn-udp`'s `fast-apple-datapath` treats a
call that sent only some datagrams as if it sent them all.

Receiving stays one datagram per call. With `recvmsg_x` as well, TCP through the tunnel was 4 % slower
(0.74–0.79 Gbit/s against 0.77–0.82), and the UDP flood no faster than with batched sends alone.

Without the feature, as for an App Store build, nothing changes. On other systems the feature does nothing.

## Measurements

macOS 27, Apple M1 Max, natively, load average 8–10. The benchmarks from ADR 0002, through a real packet
tunnel and the dataplane, with the builds taking turns, 4 rounds:

| Build | UDP flood, Gbit/s | Median | TCP, Gbit/s | Median |
|---|---|---|---|---|
| Without the feature | 1.67, 1.69, 1.64, 1.66 | 1.66 | 0.83, 0.84, 0.81, 0.84 | 0.84 |
| With it | 1.91, 1.96, 2.06, 1.85 | 1.94 (+16 %) | 0.84, 0.86, 0.84, 0.84 | 0.84 |

No packet was lost in any run. TCP between the two nodes' netstacks gains nothing: its limit is
elsewhere, in the netstack and in encryption on one core per direction (step 4 of
brianmacy/taillightd#17).

## Tests

- `a_batch_that_fails_partway_says_how_many_went`: a datagram that is too large ends a batch; the two before
  it arrive, and the error says two went. It fails with `quinn-udp`'s handling of partial sends.
- `a_batch_is_no_larger_than_macos_allows`: 32 is within `kern.ipc.maxsendmsgx`.
- The direct path's tests and `a_flood_waits_rather_than_being_dropped` pass with and without the feature.

## Update, after the netstack's packets went in batches

The TCP result above was limited by the netstack, which handed the dataplane one packet at a time. With
batches (see CHANGELOG), the whole branch measured, 5 rounds each, taking turns, load 3.3 to 8.8:

| Build | UDP flood, Gbit/s | TCP, Gbit/s |
|---|---|---|
| Without the feature | 1.51 (1.46–1.52) | 0.86 (0.85–0.86) |
| With it | 1.75 (1.72–1.80), +16 % | 1.03 (1.01–1.03), +20 % |

`recvmsg_x` was rejected on the old TCP test; it should be measured again on this one.
It was, on the connected sockets of ADR 0006, and was no faster there either.

