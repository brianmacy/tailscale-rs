# ADR 0001: batched UDP on the direct path

Status: accepted, December 2026. Part of brianmacy/taillightd#17 (exit-node throughput).

## Context

The direct path (`ts_runtime/src/direct.rs`) sent and received one datagram per system call. Go's client
reads and writes in batches and lets Linux split and join datagrams (GSO and GRO). An exit node on Linux
reached about a third of Go's throughput on the same machine.

## Decision

On Linux, the direct path's sockets go through `quinn-udp` (MIT/Apache-2.0, audited through cargo vet's
imports), wrapped in `udp::Batch`:

- **Receiving:** `recvmmsg` takes up to 32 datagrams per call. With GRO, the kernel joins same-sized
  datagrams from one sender, and `Batch::try_recv` splits them again by their size (`stride`).
- **Sending:** consecutive packets to one address that have the same size, the last possibly shorter, go
  out as one `sendmsg` with `UDP_SEGMENT` (GSO): up to the kernel's 64 segments and 64 KiB. `quinn-udp`
  has no `sendmmsg`, so where GSO is not available, sending stays one call per datagram.
- **Fallbacks:** if a socket can't be set up for this, it reads and writes one datagram per call, as before.
  If a network card refuses GSO (`EIO`/`EINVAL`), `quinn-udp` stops using it for that socket, and the packets
  from the failed one on are sent one by one through the usual path, which also repairs a closed socket.
- **Fragmentation:** `quinn-udp` forbids fragments (`IP_PMTUDISC_PROBE`, `IPV6_DONTFRAG`). We set the
  socket's earlier values back, so that the system decides, as with Go.

macOS is unchanged. Its batch calls (`sendmsg_x`, `recvmsg_x`) are private API, which `quinn-udp` offers
only behind `fast-apple-datapath`. That is no option for apps in the App Store. macOS also has no GSO or GRO.

## Measurements

`throughput_test` in `ts_runtime` sends 1280-byte IP packets in batches of 64 from one node's packet tunnel
to another's, over a direct path on one machine, for 5 s. Both nodes run in one process, so encryption,
decryption and both sides' system calls share the CPUs. It is ignored in normal test runs:

```sh
cargo test --release -p ts_runtime --lib throughput -- --ignored --nocapture
```

The sender doesn't wait for anything, so loss shows where the receiving side falls behind. The
"received" rate is the one that counts. All runs were on an M-series Mac with other work running (load
average 15–25).

### Linux

Linux 6.12, arm64, in an Apple `container` VM with 6 CPUs. Five rounds, each version once per round:

| Version | Gbit/s received (5 runs) | Median |
|---|---|---|
| Before (0.8.0+brianmacy.32) | 4.58, 4.55, 4.59, 4.60, 4.52 | 4.58 |
| `recvmmsg` | 4.67, 4.63, 4.42, 4.21, 4.59 | 4.59 |
| `recvmmsg` + GSO/GRO | 5.33, 4.72, 5.29, 5.23, 5.24 | 5.24 (+14 %) |

In an earlier round, one run of the version before delivered nothing for 5 s (100 % lost), which never
happened with batching.

### macOS

Same Mac, natively, load average about 4. Three rounds:

| Version | Gbit/s received (3 runs) | Median |
|---|---|---|
| Before (0.8.0+brianmacy.32) | 1.37, 1.35, 1.35 | 1.35 |
| After | 1.42, 1.43, 1.45 | 1.43 |

The code path on macOS is the same as before, so the difference is within noise. The 79 % lost in every run
were not lost on the way: the sending node encrypted them and then dropped them, as its UDP socket couldn't
keep up. [ADR 0002](0002-backpressure-and-drop-counts.md) has the cause and the fix.

## What it means

On one machine, `recvmmsg` alone made no measurable difference. GSO and GRO gave 14 %. Both nodes share
the CPUs here, and encryption runs on one core per direction. Batched system calls matter more on an exit
node, where one side is the kernel's own forwarding and the network card can split and join for real. The
end-to-end check is taillightd's iperf3 run through the exit node, against Go on the same VM (brianmacy/taillightd#17).

Next, by that issue's plan: a TUN with vnet headers in taillightd (step 3), then encryption across cores
(step 4) if a gap remains.
