# Changelog

Record breaking or significant changes here. All dates are UTC.

## Unreleased - December 2026

Put changes for the upcoming release here!

### New in 0.8.0+brianmacy.42

- Fixed (`ts_runtime`): a node whose data plane failed now and then did not end, as it does since .41, but went on
  without one: another actor that stopped with it was started again, and waited for the data plane for good. (#87)
- Fixed (`ts_runtime`): a peer that keeps naming new addresses for itself, while the path to it is good, no longer has
  the node remember every ping it sent there. They are forgotten after 5 s, and there are at most 1024. (#82)
- Fixed (`ts_dataplane`): a peer with more than 1024 addresses, such as a subnet router, whose flows were pushed out of
  the node's memory no longer has the node take its own flows to others for theirs, so that the replies were left to the
  packet filter's rules. Now that counts for the flows with that peer only. (#82)
- Security (`ts_dataplane`): an ICMP error gets past the packet filter only from the peer that the quoted packet went to:
  the host itself, or the subnet router or exit node on the way. Any peer that knew of a flow could send one. Path MTU
  errors from routers behind a subnet router or an exit node still get in. (#82)
- Fixed (`ts_http_util`): a request or answer with a chunk that is longer than what came is an error now and no panic.
  (#82)
- Security (`tailscale`): `Device::serve_ssh` and `serve_ssh_tui` serve at most 512 connections at once, and 64 of one
  peer; more are closed at once. So is one whose client says nothing for 30 s at the start. (#82)
- Security (`tailscale`): on Windows, a key file that others than its owner, administrators and the system can change is
  refused, as on Unix since .41: the keys in it may be theirs. One that others can only read still loads and is made
  private, now by the file that was opened and not by its path. Compiled for Windows, but not run there. (#82)
- Fixed (`ts_ffi`, `ts_elixir`): `ts_init_from_key_file` and `Tailscale.connect/2` tell control that the keys are not
  encrypted (`AppInfo::state_encrypted`), as they are in a plain file. It was unset. With keys that the application
  loads and passes itself, it still is. (#82)
- Fixed (`ts_control_noise`): an error message on the connection to control ends the connection, as it can be anyone's,
  and only its first 256 bytes are logged. It held up what came after it, and all of it was logged, up to 64 KiB. (#82)
- Fixed (`ts_bart_packetfilter`): a rule for a network counts also where another rule is for a part of it, and a rule for
  all ports but the first or the last isn't taken for all ports. The node only uses this filter to check its other one,
  so nothing was let in or refused by this. (#82)
- Fixed (`ts_packet`): copying a packet without any room no longer panics. (#82)
- Fixed (`ts_netstack_smoltcp`): the netstack no longer panics on a long transfer to this node from a peer that was
  near and is far now. (#81)
- Fixed (`ts_netstack_smoltcp`): a TCP connection no longer sends empty segments in a loop after part of a segment
  that it sent again is ACKed and the rest is lost once more. (#80)
- Fixed (`ts_netstack_smoltcp`): an ACK of data that a TCP connection has not sent yet is answered with a challenge
  ACK and changes nothing (RFC 5961). It was taken. (#82)
- Added (`ts_netstack_smoltcp`): a TCP connection reports a segment that it got twice first in its ACK (D-SACK,
  RFC 2883), when the remote allows SACK, so that a sender can tell a needless resend. (#82)
- Fixed (`ts_elixir`): `Tailscale.Tcp.Stream.send/2` and `send_all/2` take a binary, as their specs say. They raised
  an `ArgumentError`, and only `send/2` took anything, a list of bytes, which it no longer does.
- Changed (`ts_elixir`): `Tailscale.Tcp.Stream.recv/1` and `Tailscale.Udp.recv/1` return the data as a binary, as their
  specs say, not as a list of bytes. Code that turns the list into a binary must stop doing so.
- Changed (`tailscale`, `ts_netstack_smoltcp`): the blocking `write_all` of a TCP stream copies 256 KiB at a time. It
  copied the whole buffer first, so a program that wrote a large one needed its memory twice. (Part of #37)

### New in 0.8.0+brianmacy.41

- Fixed (`ts_runtime`): a peer's offer of a peer relay endpoint can no longer end this node's handshake with another
  peer at the same relay server, nor keep it from starting, which left that peer on DERP. (#74)
- Fixed (`ts_runtime`): of a peer relay endpoint's addresses, this host's own, those in the tailnet's ranges and IPv6
  link-local ones get no messages any more, as with the addresses that a peer names as its own. (#74)
- Security (`tailscale`): a key file of the user that the program runs as is refused if its group or others can change
  it, as with mode `0666` or `0660`: the keys in it may be theirs. If you trust it, set its mode to `0600`. One that
  others can only read still loads and is set to `0600`, but that is logged as an error now. (#74)
- Fixed (`ts_dataplane`): `DataPlane::set_small_paths` with a limit too small for a piece of a packet no longer panics
  or loops forever; the packets go whole. The runtime sets 1200 only. (#74)
- Fixed (`tailscale`): `Config::default_with_key_file` sets `AppInfo::state_encrypted` to `Some(false)`, as the keys
  are in a plain file. It was unset. (#74)
- Fixed (`ts_dataplane`): for a replayed handshake of a peer that has no route yet, the node no longer sends a handshake
  of its own to where the replay came from. It is kept, and goes to the peer once there is a route. (#74)
- Fixed (`ts_runtime`): a peer's offers of peer relay endpoints start at most 8 handshakes within 5 s. Each newer offer
  of an endpoint started one more, with up to 32 messages to addresses that the peer names. (#74)
- Fixed (`ts_netstack_smoltcp`): a peer that reports thousands of tiny received pieces no longer makes each of its ACKs
  cost a look at all of them. Three pieces after a gap now show a loss, however small, as RFC 6675 has it; so losses
  among small segments are repaired sooner. (#74)
- Fixed (`ts_netstack_smoltcp`): what a TCP connection remembers of the segments it sent again counts as buffer memory
  now, and there is at most as much as a full transmit buffer needs. A peer with tiny segments could have it grow to
  megabytes. What doesn't fit is still sent again; if it is lost once more, the retransmission timer finds that. (#74)
- Fixed (`ts_netstack_smoltcp`): how many lost segments and gaps a TCP connection remembers is by the size of the
  segments that are really sent, no longer by what the peer says it takes. With a peer that takes jumbo frames, a large
  window lost at once was more than it could note, and what was lost again waited for the retransmission timer. (#74)
- Fixed (`ts_runtime`): binding to a peer relay waits until the node takes the relay server's messages. On a busy
  machine its answer could be there first and was dropped as a stranger's, and the peer stayed on DERP until the next
  try, 30 s later. (#76)
- Changed (`ts_capabilityversion`): the node tells control the capability version 154 (it was 152). 153 is about
  conn25 connectors only, which the fork is not. With 154, control may leave out the DNS route for `ts.net`: an
  application that sets the system's DNS from `Device::dns_config` has to send `ts.net` to MagicDNS itself, and what
  MagicDNS doesn't know there to the system's own resolvers. One that doesn't touch DNS needs no change.
- Added (`tailscale`): `Config::allowed_users`, off by default. With it, the node hears only the devices of these users:
  packets from any other device are dropped before the TCP/IP stack sees them, except replies to what the node sent.
  An application that checks the user of each connection anyway can so keep others away from the stack as well.
  Struct literals of `ts_runtime::Config` need the new field.
- Changed (`tailscale`): a panic in the TCP/IP stack no longer ends the node. The node starts a new stack with the same
  addresses, three times, and again after an hour without a panic; the next panic ends the node, as any did so far.
  The sockets, listeners and connections of the old stack fail with an error and have to be opened again, for which
  the `Device` waits for the new stack. Each restart is logged as an error.
- Added (`tailscale`): `netstack_restarts_after_panic`, for programs with a panic hook that ends the process: whether
  the panic is one that the node survives in this way.
- Fixed (`ts_runtime`): a node whose data plane failed could go on without sending or receiving anything. It ends now,
  so that the program sees it.
- Fixed (`ts_runtime`): a node that is started again in the same process waits up to 2 s for its UDP port. macOS
  sometimes frees a closed port only after up to a second, but the node took another one after 100 ms, and its peers
  went on sending to the old one for up to 6.5 s. (#76)
- Fixed (`ts_runtime`): one packet that the system refuses to send no longer moves a peer from its direct path to
  DERP. The path is given up once everything sent there is refused for 100 ms. (#78)
- Fixed (`ts_runtime`): when a second address of a peer fails soon after a first, a third one is tried at once, not
  only with the next round of probes, up to 5 s later. (#78)
- Fixed (`ts_runtime`): control hears of the node's endpoints and host info with each new connection. What changed
  before the node was registered, or while it had no connection, was only in the request for the netmap stream, where
  control ignores it, until something else changed. Peers could lack the node's addresses meanwhile. (#79)

### New in 0.8.0+brianmacy.40

- Security (`ts_netstack_smoltcp`): a peer with a TCP connection to the netstack could stop it for all peers with one
  packet, in `.37`, `.38` and `.39`. A selective ACK whose range went half or all the way around the sequence numbers
  was taken as valid, and the sender then panicked. Only what was sent and isn't ACKed counts now. Every
  application that accepts or opens TCP connections through the netstack should move to `.40`. (#72, #75)
- Fixed (`ts_runtime`): a packet that the system refused to send directly, as without a route or behind a firewall, was
  logged as an error and counted as sent, and the path stayed in use until its trust ran out after 6.5 s. It now
  counts in `DroppedPackets::to_underlay`, and the peer is reached another way at once: at another address or
  through DERP. A batch to such an address ends after two refusals in a row, no longer after one system call per
  packet. A packet that is too long, or that finds the interface's queue full, is counted too, and the path stays.
  (#68)
- Fixed (`ts_runtime`): a node that is dropped just as it starts, or as a peer becomes active, no longer panics in a
  background task when its bus or registry is gone first.
- Fixed (`ts_runtime`): a DERP connection that ends while the node stops is no longer logged as an error (#71).
- Security (`ts_runtime`): a peer can no longer have this node send large packets to addresses that it names. One
  call-me-maybe with 32 addresses made the node send 131 KB there; now it is one small ping each, 4 KB in all, and
  at most one call-me-maybe of a peer is acted on every 3 s, of those that come sooner the newest, once the time is
  up. The large pings that ask whether a path takes full packets go only to an address that has answered a small
  one. (#73)

### New in 0.8.0+brianmacy.39

- Fixed (`ts_runtime`): the state of a node that has stopped, or whose last `Device` is dropped, no longer stays in
  memory until the process ends. The task that signs in kept it.
- Changed (`ts_dataplane`): the queue from the overlays holds 1 MiB of packets behind its express side, not 4 MiB.
  Where sealing is the limit, as on Linux, a flood to one peer fills it, and packets to another that don't go
  ahead, such as UDP for a call, a game or DNS, wait behind it. (#44)
- Fixed (`ts_runtime`): stopping a node with active peers no longer panics or logs errors (#71). Messages and
  publishes that find the other side already stopped, as all do while the node stops, end quietly at debug level, as
  do those to an actor that may rightly go while it runs, such as a removed peer's. The node's bus, scheduler,
  registry or dataplane gone while the node runs is still an error; so is any other failure. The DERP connections
  no longer say that they panicked when they end after the bus.
- Fixed (tests, `ts_runtime`): the UDP ports that tests give to nodes and to the Go relay server no longer come from the
  range that the system picks from, where another test's socket could take one before it was used.
- Added (`ts_capabilityversion`): `V153` and `V154`, with what they mean. `CURRENT` stays at `V152`: it is raised only
  once every app on the fork routes `ts.net` names that MagicDNS doesn't know to the host's own resolvers.
- Changed (`ts_runtime`): the pings that keep direct paths, and their answers, take a short way through the node. A ping
  goes from its peer's actor straight to the direct transport, and an answer straight to the actor of the peer that it
  is from, instead of over the bus to every actor that takes such messages; each peer has one timer, in its own actor,
  instead of two elsewhere. Nobody waits for a busy receiver: what it can't take is dropped, counted by kind and
  logged at most every 10 s, and each peer keeps its own room, however many others there are. One lost answer doesn't
  end a path. (#36)
- Changed (`ts_runtime`, `ts_dataplane`): a direct path that loses full packets but carries 1280 bytes on the wire
  is no longer left for DERP: it stays direct, which is far faster than DERP across the internet. Beside the large
  ping goes one of 1280 bytes on the wire (1260 over IPv4); while that one is answered, what goes into the tunnel to
  the peer is kept to 1200 bytes. A TCP SYN, either way, gets an MSS of 1160 over IPv4 or 1140 over IPv6, so that new
  connections fit, the peer's segments too. Anything larger, the segments of connections that were open before
  included, is split with plain IP fragments before it is sealed, the first fragment first, and the receiving system
  puts it together: IPv4 keeps the packet's identification unless it says "don't fragment", IPv6 gets a fragment
  header with ours, and ours count for each peer on its own. What can't be split cleanly goes whole and is lost on
  such a path, never sent broken: IPv4 with options, IPv6 with extension headers before its payload. Only a path that
  loses the 1280 bytes too is left for DERP, as before. Our filter keeps at most 128 of the 512 first fragments it
  remembers for one peer, so that one peer can't push out another's. On a path that carries full packets nothing is
  done per packet, and over IPv6, or where fragments are dropped, the handshake still doesn't fit: it comes up through
  DERP's retries, and then the data goes directly. Known limits: a Go peer older than the filter that steps over an
  IPv6 fragment header drops our large IPv6 packets other than TCP on such a path (Go 1.106.8 takes them); and a Go
  peer's own large packets other than TCP toward us are lost on it, as Go doesn't look for such a path; and IPv4's
  identifications are 16 bits, so at more than about 2,000 split packets a second to one peer, some 25 Mbit/s, ours
  come round within the time a receiver keeps pieces to put together (30 s on Linux), and a piece left over from a
  lost one can be put with a later packet: only the inner checksum, TCP's or UDP's, then tells the wrong pieces apart.
  Connections opened while the path takes small packets only are not split at all. (#69)
- Changed (`ts_runtime`): a direct path that doesn't take even the tunnel's small packets is left for DERP only while
  DERP is seen to deliver to the peer. While such a path is known, two disco pings go to the peer over DERP each
  round; two rounds in a row unanswered, or the handshake's initiations unanswered, and the direct path is used again,
  small as it is, as DERP that takes packets and passes none on is worse. Two answered rounds, and the peer goes back
  to DERP. Until the first round is judged, DERP counts as delivering, as before. Over a simulated path the peer is
  back on the direct path 12 s after DERP stops delivering. No pings go over DERP where its health makes no
  difference: on a path that takes small packets or full ones, or with no direct path at all. Go pings the peer over
  DERP only for `tailscale ping`. (#69)
- Changed (`ts_dataplane`, `ts_runtime`): a direct path in use that stops taking full packets is seen within seconds,
  not at its check once a minute, so open TCP connections stand still for seconds, not minutes. The dataplane notes,
  by length only and with the batch's own time, when large packets go out to a peer; the path discoverer reads that
  at each heartbeat and checks the path's size when large packets have gone out for a second, or four round trips,
  with nothing coming back, or when they keep going out while the last proof that the path takes them is older than
  10 s, as when small packets still come back. A change of our network checks it again too. At most one such check
  goes out in 10 s per peer, none while no large packets go; one-way UDP on a healthy path costs one check, about
  4 KB, in 10 s. The same check sees a path that takes full packets again within about 10 s while packets are being
  split for it. Over a simulated path, an open TCP connection stood still for 12.6 s once its path turned small,
  where it did for about two minutes: the path was seen as small after 8.2 s, and the rest was TCP's own
  retransmission timer. A check counts towards a small path only if the middle ping arrives between two padded ones
  that are both lost, and four in a row are needed, so that a full queue or random loss doesn't look like a small
  path: with 5 %, 20 % and 50 % of pings lost under a bulk flow for 10 simulated minutes, no path was taken to be
  small. Go doesn't look for such a path, so a connection whose packets no longer fit stays stuck there. (#69)
- Added (`ts_runtime`, `tailscale`): `PeerHealth::small_packets`, beside `path`: whether the direct path takes small
  packets only, so that what goes to the peer is kept small. Apps can show it as "direct (small packets)"; `PeerPath`
  is as it was. A change of it counts as a change of the peer's health. Breaking for code that builds a `PeerHealth`
  field by field; `..Default::default()` keeps it building. (#69)
- Fixed (`ts_runtime`): while a way through a peer relay was being set up, a challenge of an earlier handshake that came
  late was answered as if it were the current one's. The server refused that answer, and the valid challenge after it
  was ignored, so this way failed until the next try. As Go since tailscale/tailscale 3e71d675f.
- Fixed (`ts_runtime`): while a stranger flooded us, a peer's pings took 11-15 % longer at p99 than before
  0.8.0+brianmacy.38: the pong to each waited behind the note that its address is a peer's. The pong now goes first.
  (#67)
- Added (CI): the speed gate fails a change, no longer only reports. Its limits: a median CPU time per packet at most
  1.05 times the base's, and at most 0.5 more allocations and 640 more bytes allocated per packet, counted over all
  threads. The counts don't depend on the machine, so they catch a change that copies each packet into a buffer of
  its own: a throwaway branch that did so in the dataplane's outbound task cost no more CPU time than the noise
  (1.002 of base), but 1.25 more allocations and 926 more bytes per packet, and failed. The measurement now hands
  the tunnel packets with room in front for its header, as an embedder's buffers have. (#35)
- Added (tests, `ts_runtime`): a direct path whose MTU is lower than a full datagram, which loses the larger ones
  without a word, as where ICMP is dropped; and a peer that goes quiet for longer than it counts as active, after DERP
  went, which is reached directly again each time. Over 1300 the larger datagrams are lost, a TCP transfer stands
  still, and without DERP no session comes up: that is printed, not checked. (#69, #33 of Taillight)
- Fixed (`ts_netstack_smoltcp`): when many packets of a large window were lost, far more than those were sent again. A
  receiver threw away what arrived beyond 32 gaps, and a sender forgot what the other side had beyond 32. Both now
  remember one range for each two full segments of the largest buffer, about 1,700 at 4 MiB, within `buffer_memory`. In
  a simulated window of 8 MiB, 642 lost packets lead to 642 sent again, before 6,519. (#66)
- Changed (`tailscale`, `ts_netstack_smoltcp`): a UDP socket holds 256 KiB or 512 datagrams in each direction by
  default, before 4 KiB or 32, which was three full datagrams. It takes memory for them only once they wait, so an idle
  socket takes less than before. `DroppedPackets::udp_sockets` counts those that still find no room, which nothing told
  before. (Part of #37)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): sending a datagram that is too long for the netstack returns the error
  `BigPacket`: more than 1,472 bytes over IPv4, or 1,232 over IPv6 (with the default MTU). Up to 4 KiB, it was dropped
  without a word. (Part of #37)
- Fixed (`ts_netstack_smoltcp`): while packets came faster than the stack took them, reads, writes and other tasks on
  its thread waited until there was a gap. It now takes 64 packets at most before it answers them. The output of
  `IoPoller` tells whether it stopped for that, and `poll_device_ingress_async` returns how many packets it took.
  (Part of #37)
- Added (tests, `ts_runtime`): the same through DERP, each node 10 ms from the server over a link of 50 Mbit/s with 50
  ms of queue, through its own DERP client. On a Mac and on Linux alike, over 3 rounds: median 50-58 ms alone, 202
  ms beside the flood, p99 203-206 ms. The pings wait behind the flood in the client's queue, which keeps up to 100
  ms of it, first come, first served, for every peer that the server reaches, and in the link's own queue. (#44)
- Changed (tests, `ts_runtime`): the measurement of pings beside a flood pings with UDP, as a game, a call or DNS
  does, and with ICMP, which goes ahead of bulk data; C answers both from its own packet tunnel, and B counts what
  arrives. On a Mac, direct: UDP median 17 ms beside the flood, ICMP 2.3 ms (0.7 and 0.8 alone), at 3.6 Gbit/s to
  B. The bytes wait in the queue from the overlays (4 MiB, full) and, on the Mac, in the one to the socket (about 3
  MiB); on Linux that one is about empty. (#44)
- Fixed (tests, `ts_runtime`): the DERP server of the tests over slow links answers a node's pings. A node asks for
  one after a change of its network and connects again without it, so a node that nobody sent anything gave its
  connection up 3 s after it started; the server lost all that came for it then, a flood included.
- Fixed (`ts_runtime`): a direct path that loses full packets without a word, as where ICMP is dropped on a link with
  a lower MTU, is no longer used while DERP works: each full round of pings sends, beside the small ping, one as large
  as a full tunnel packet, and the path in use gets one once a minute. When the small ping is answered and the large
  one isn't, three times a second apart, the peer is reached through DERP within about 3 s, with a line in the log.
  Without DERP, or for a peer without a home region, the path stays in use, as it is better than none; it is left
  once DERP connects, and used again as soon as DERP goes. One answered large ping makes it a full path again. Lost
  pings alone don't do this: an hour with 5 % of pings lost, and no limit, left no path. Over 1300 bytes a 1 MiB
  transfer, which stood still, now arrives in about 3 s. The peer's own direction is only tested by its own large
  pings. (#69)
- Changed (`ts_runtime`, Linux): our IPv4 datagrams no longer forbid fragments, as on macOS: a router splits what
  doesn't fit its link, so full packets and the handshake's initiation of 1376 bytes go directly over a path with a
  smaller MTU, where they were lost, and a session comes up without DERP. A datagram that fits is never split. Where
  fragments are dropped too, the large ping finds out, as above. IPv6 has no such setting: there only the sender
  splits, and Linux can't be made to split at 1280 for one socket or message (`IPV6_MTU` sends whole, Linux 6.18);
  macOS's `IPV6_USE_MIN_MTU` couldn't be shown to work without a real network and isn't used. Over IPv6 such a path
  is left for DERP. Where the handshake doesn't fit and there is no DERP, the log says so once. (#69)
- Added (`tailscale`, `ts_runtime`): `Config::kept_netmap_file`, off by default. With it, the node keeps the last
  network map from control in that file (JSON, mode 0600, written in one piece by a task of its own, at most every
  10 s after a change and every 10 min when only a keepalive came or a write failed), with no private key. A node that starts again uses it before control answers, and while control can't be reached, for up to 24 h
  after control last sent a map or a keepalive; a clock that went back counts as too old. While it runs on the kept
  map, it looks every minute, by the wall clock and by the one that stands still while the machine sleeps, and the
  sooner of the two ends it. The kept map goes through
  the same checks as one from control (node key expiry, ours and the peers', Tailnet Lock signatures, the packet
  filter; without a filter nothing is let in), and control's first map replaces it in whole. A file of another node
  key, machine key or control server is removed; one of another version, damaged, not ours or open to others is
  logged and not used. Signing out, a refused registration, control asking for a sign-in or an admin's approval, or a new node key removes it (what only the kept map let in is cut off at once), waiting for a write under way, and nothing is
  kept again until control's next whole map, after a sign-out that failed or a new sign-in. The cost: a peer that
  control removed meanwhile can reach the node until control's first map, and without control for up to 24 h. In a
  test, a restarted node was reached 0.4 s after its start with its control server not answering. The parser is a
  fuzz target (`fuzz_kept_map`). `Device::kept_network_map` says whether the node runs on the kept map, when control
  was last heard and until when it is used.
- Fixed (`ts_runtime`): when very many peers became active at once, most stayed without a direct path: of 1,000 that all
  answer, about 195 had one after 10 s, and 650 after 30 s. Beyond 256, the pings waiting to be sent were dropped, and
  so were those of each next round. Each peer can now have 16 waiting, however many others do, and all 1,000 have a
  direct path within 10 s. (Part of #36)
- Fixed (`ts_runtime`, `ts_control`): a registration that control took and never answered held up the sign-in for
  good. Control now has 30 s to answer one that doesn't wait on a sign-in URL; after that the node connects again and
  retries with the growing delay. A request that waits on a sign-in URL still waits as long as the user takes, and
  the second request that sends a re-signed Tailnet Lock signature has 30 s of its own. Breaking:
  `ts_control::register` takes that limit as a last argument. (#70)

### New in 0.8.0+brianmacy.38

- Fixed (`ts_runtime`): on a Mac whose firewall blocks all incoming connections, a transfer stopped after about 1 MiB
  when the peer's packets came from an address that we didn't send to, as when each side takes another way to the
  other, and went on only once the path was given up 6.5 s later. Since 0.8.0+brianmacy.37, an address that sent much
  got a socket of its own, which the system then gave its packets to; but it takes what comes to a socket only as
  answers to what that socket sent there, and this one had sent nothing. Now the socket of an address that we send
  to, or from which a peer answered our ping in the last minute, sends it an empty datagram first, before it takes
  the address's packets; our receivers and Go's drop it. Any other address that sends much gets a socket that never
  sends to it, as before, which makes room for those, and is replaced by one that sends first once we send to the
  address or a peer answers from there; an address counts as a peer's after a pong to our ping from there, or a ping
  from there with a known peer's key, which we answer. An address that the first datagram can't be sent to stays on
  the shared socket until the next look at idle sockets. Known cost: while a stranger floods us, a peer's pings take
  about 0.5 ms longer at p99 than without this change (11-15 %), with none lost. (#67)
- Added (tests, `ts_runtime`): the TCP throughput measurement fails when the transfer moves nothing for 2 s, and
  says where each node's path and queues stand, instead of reporting 0.00 Gbit/s after its time ran out. (#67)
- Fixed (`ts_dataplane`): as a Tokio runtime with several workers shut down, `DataPlane::run` could panic with "the
  inbound dataplane task stopped: task N was cancelled". It now waits to be dropped, like the runtime's other tasks.
- Added (tests, `ts_runtime`): how long pings to one peer wait beside a flood to another through the same packet
  tunnel, an ignored measurement. Over 3 rounds, release builds: on a Mac the median goes from 0.4-0.6 ms to 16-17 ms
  and p99 to 23-27 ms; on Linux from 0.6 ms to 3.3-3.5 ms and p99 to 4.6-9 ms. That is the time for the queues in
  series before the socket to empty, about 8.5 MiB, at what each system sends. (#44)
- Fixed (tests, `ts_runtime`): the test of a peer's relay offers read the addresses' sockets one after the other, 100
  ms each, so that a bind that came later than that counted at the wrong address. It now waits for each bind that is
  due, and then checks that no other came. (#38)
- Fixed (tests, `ts_runtime`): the flood test for new peers failed on Linux about 3 times in 10, on a 208 KiB socket
  buffer. Each failure had the system drop 160,000 to 1,400,000 datagrams in the node's socket during the flood that
  was meant to be one the node reads; passing runs had at most 5,000. Two causes: each flooding thread sent all of
  its peers' batches at once, about 512 datagrams against the 90 that such a buffer holds, and the rate measured in
  2 s didn't hold for the rest of the test on a machine that others share. The flood now sends one batch at a time,
  slows down each time the system drops datagrams in the socket, and must stay above a quarter of its rate. A newcomer
  whose first handshake needed another still fails the test, unless the system dropped datagrams meanwhile; then
  another takes its place. 20 of 20 on Linux with 208 KiB and on macOS. (#45)
- Added (CI): a speed gate, `speed-gate.yml`, that reports and doesn't block yet. It builds the pushed commit and
  the one main had before it (or a pull request's merge base) in release mode, and runs a fixed flood of 1,000,000
  packets between two nodes with each in turns: base, head, base again, five rounds. It writes the CPU time per
  packet, the median of head/base and of base/base, and both spreads to the job summary; without a commit to compare
  against, it says so and measures nothing. A limit is set once about ten pushes have shown the spread. CPU time
  counts what the work costs, not how long packets wait: it catches costs, not longer pings. A first calibration on
  Linux, the same build in both places: medians 1.019 and 1.011, rounds from 0.994 to 1.087. (#35)
- Fixed (`ts_dataplane`): a node whose cores were busy lost much of a UDP flood in its socket's buffer. The socket's
  reader waited for room in the peer's lane, which held 512 KiB, less than one large read (2 MiB with GRO), and the
  socket overflowed meanwhile. A lane now has room for one large read, 2.25 MiB, for a reader that waits. On Linux
  arm64, with the sender of the flood on the exit node's cores, 17 to 18 % of the datagrams were lost there before
  and none now, and the node passed on 11.1 instead of 9.1 Gbit/s. All lanes together keep their limit.
- Fixed (`ts_dataplane`): packets for a tunnel that was slow but still took some were dropped. The inbound task rightly
  waited for it, but the socket's reader gave up after 50 ms without room in the peer's lane: with a batch read every
  40 ms, 272 of 3,000 packets were lost. It now waits for as long as the tunnel takes packets at least every 50 ms.
- Added (`ts_runtime`): a warning, once, when the system grants a UDP buffer of less than half the 7 MiB that we ask
  for, with the setting that limits it (`net.core.rmem_max` or `wmem_max` on Linux, `kern.ipc.maxsockbuf` on
  macOS). Measured during a flood of 750,000 packets/s: with 7 MiB, as taillightd gets it with `CAP_NET_ADMIN` and
  macOS gives it, no handshake of a new peer was lost; with the 208 KiB that Linux grants by default without it
  (416 KiB with its bookkeeping), 10 to 12 of 40 newcomers needed a second handshake. A reader that held what had no
  room in a peer's lane rather than waiting for it showed no difference with 7 MiB and is not part of this release.
  (#45)
- Added (tests, `ts_runtime`): how long pings take while control sends a full netmap of 1,000 peers every
  500 ms, against without, an ignored measurement. On a Mac, over 3 rounds of 10 s: p99 2.0 to 2.5 ms without,
  1.6 to 4.2 ms with, and no ping lost. (#36)
- Changed (`ts_runtime`): the peers' routes are made before the dataplane's lock is taken, and only put in place
  under it; the outbound table is shared with the route updater, not copied. With 1,000 peers the lock is held
  75 µs instead of 133 µs for new routes (medians on a Mac). A peer that only goes online or offline still sends
  no routes. (#36)
- Changed (`ts_dataplane`): a change through `DataPlane::inner()` publishes only what it changed: the routes if
  they differ from those published, the peers' table only if WireGuard's sessions or peers changed. Before, any
  change published both again. The outbound overlay table is shared rather than copied when it is published, and
  `Router::set` takes one made beside the path. With 1,000 peers the lock is held 22 µs instead of 70 µs for a
  change to another field, and 42 µs instead of 90 µs for one peer's new key (medians on a Mac).
  `DataPlane::routes_published` counts the routes' publications. `ts_tunnel`'s `sessions_version` now also
  changes when a peer is added. (#36)
- Changed (`ts_control`): netmaps are asked for compressed with zstd, as Go asks, and unpacked with `ruzstd`;
  a server that sends them plain is still read. A netmap of 1,000 peers is 145 KB on the wire instead of 972 KB,
  and unpacking it takes 1.6 ms, against 2.8 ms to parse its JSON. A message may be no larger on the wire than
  before (256 MiB), may unpack to no more than 1 GiB, as in Go, which is checked while it unpacks, and a frame may
  ask for a window of no more than 64 MiB, which the decoder takes as soon as it reads the frame's header; Go's
  encoder uses 8 MiB. A broken frame ends the stream, as broken JSON does. The netmap fuzz tests have a target
  for compressed messages. (#36)
- Added (tests, `ts_dataplane`): how long the dataplane's lock is held with 1,000 peers, an ignored measurement.
  On a Mac, the medians: 0.8 ms for WireGuard's peers of a first netmap, 0.12 to 0.17 ms for all the routes,
  0.09 ms for one peer's key, and 0.07 ms for any other change, which publishes all again. (#36)
- Fixed (`ts_dataplane`): a handshake kept from before its peer was known was answered only once there was a route to
  the peer as well, so a peer without a home DERP and without a direct path yet waited for its own retry, 5 s later,
  while a handshake that came after control named it was answered at once where it came from. A kept one is now
  answered in the same way, once and with the same limits. `DataPlane::process_inbound` and `process_inbound_later`
  take the underlay that the packets came from, to answer there. (#63)
- Fixed (`ts_tunnel`, `ts_dataplane`): answering a handshake where it came from, before there was a route to the
  peer, brought the session up first, and the data that the node sent the peer then was sealed and dropped without a
  word until a route came: a reply sent only once, such as a DNS answer, was lost. Such data now waits, unsealed, in
  the queue that holds data during a handshake, with its limits and in order, and the peer counts as waiting for a
  way; it goes as soon as there is a route, or is dropped after 5 s, as a handshake that found no way is, and counted
  in `DroppedPackets::without_session`. Nothing but the answer to the handshake goes where it came from. When a
  route goes away for a moment, up to 32 packets per peer now wait up to 5 s for it, where they were dropped.
  `Endpoint::set_ways`, `held` and `release_held` are new. Taillight's tests of the whole path found it: the fork's
  tests checked the answer, not the data after it, and the runtime's gave each node DERP. (#63)
- Added (tests, `ts_runtime`): four new peers connect, one after the other, while 16 others flood the node with
  data at 70 % of what the node reads on the machine that runs the test, measured first; each must get its session
  with its first handshake. The flood as fast as the peers send is an ignored test to run by hand: faster than the
  node reads, the system drops datagrams in the socket's buffer before they are read, handshakes among them, and
  how many depends on the machine. Its peers use the hybrid handshake that the node uses with them, so it also
  passes with `classical-fallback`, which makes the classical one the default for a new `PeerConfig`. (#45)
- Removed (`ts_runtime`): the reader of a direct socket no longer stops waiting for the dataplane while the
  socket's buffer is half full, a change made earlier in this release. For new peers and pings during a flood, it
  made no difference: on Linux, 12 of 40 new peers needed a second handshake during a flood of 750,000 packets/s
  with it and 10 of 40 without; on macOS, another peer's pings during a flood were answered in 1 to 3 ms either
  way. (#45)
- Added (tests, `ts_runtime`): two nodes transfer 1 MiB over the slowest path that we support, 1 Mbit/s with a
  round trip of 1 s and a queue of a round trip, while one asks the other for an echo every 250 ms: directly, and
  through a DERP server that each node reaches over a TCP connection on such a link, with the node's own DERP
  client, its queue and its limits. The transfer must reach 0.35 Mbit/s (0.54 direct and 0.65 through DERP when
  nothing is lost; 0.40 direct when slow start overshoots the queue), at most a tenth of the echoes may go missing,
  and their median must stay under 2.5 s. (#44, #35)
- Fixed (`ts_runtime`, `ts_dataplane`, `ts_tunnel`): with no way at all to a peer yet, neither a direct path nor DERP,
  the first handshake was dropped, and a peer that ignored our first ping because control had not named us to it yet
  was pinged again only 5 s later: the first contact took 5.5 to 11 s. While a peer's traffic waits for a way, its
  probes now go again after 250 ms, then after pauses that double up to 4 s, and from 250 ms again when something
  new is learned of the peer or of this node's addresses; never more often than every 250 ms, and without waiting
  traffic at the usual pace of one round every 5 s. The handshake that found no way is kept, the newest of each
  peer, and sent as it is once there is a way, if the tunnel still waits for its answer and it is younger than 5 s:
  the same initiation, not a new one, as it never got out. A dropped handshake is logged. Go has no such rounds: a
  packet with no direct path goes over DERP there, its pings go with traffic at most every 5 s per address, and one
  with no way at all is dropped. Here, too, a peer with DERP is a peer with a way, and nothing changes for it; the
  case is the start, before the DERP connection is up, and a tailnet or test without DERP. A peer that sends disco
  before it is known is still ignored. (#65)
- Added (tests, `ts_runtime`): a node that control sends without addresses passes nothing to or from a peer, and
  once control sends them, a datagram goes both ways on the same connection to control. Going back from this
  version to one before .36, which reports no OS, is untested. (#59)
- Changed (`ts_netstack_smoltcp`): a command that waits for a socket, such as a read of a connection without data, is
  tried again only when that socket has changed, not after each packet for any of them. So idle connections slow a
  busy one less. (Part of #37)
- Changed (`ts_netstack_smoltcp`): a connection without anything to do costs nothing while others are busy. Each packet
  used to go past all sockets, and each was asked for packets and for its next timer. (Part of #37)
- Changed (`ts_netstack_smoltcp`): a write that found none of the memory that all connections share goes on as soon as
  another gives some back, not up to 100 ms later. (Part of #37)
- Added (tests): a fuzz target for the JSON of one netmap message, with its length put in front by the test, as the
  stream target's inputs mostly broke the length and so barely reached the JSON. (#35)
- Fixed (`ts_keys`): a key string of the right length in bytes with a character of more than one byte in it, in a
  netmap or a config, panicked; it is refused as malformed. (#35)
- Fixed (`tailscale`, `ts_tunnel`, `ts_dataplane`): the first contact between two nodes could take 5.5 s. Control tells
  them of each other one after the other, and a handshake that came before this node knew the peer was dropped, until
  the peer repeated it. It is now kept for up to 5 s and answered as soon as control has named the peer; nothing is
  answered before, and at most 16 are kept, so that a stranger with one address can't push out others' handshakes. A
  peer that is known before the way to it gets its answer where it sent from; before, that was dropped too. (#63)
### In 0.8.0+brianmacy.37 and the fork's tags before it

- Added (tests, `ts_test_util::fuzz`): fuzz targets that run as plain tests on stable Rust, in the normal test job.
  Each gets a committed corpus, seeds made from real messages, and 20,000 inputs mutated from them with a printed
  seed; `TS_FUZZ_SEED` and `TS_FUZZ_COUNT` run another or a longer search. They cover a datagram from the underlay
  with or without a Geneve header, an IP packet, disco (sealed, and every message a peer can seal, CallMeMaybeVia
  and the relay messages among them), what a DERP server sends, control's Noise handshake and records, the netmap
  stream, and a WireGuard datagram. Nothing new is downloaded. (#35)
- Fixed (`ts_control_noise`): a malformed message from control could panic the client. (#35)
- Fixed (`ts_packetfilter_serde`): an IP range of `*` followed by other text was read as the wildcard, and a debug
  build panicked on it; as in Go, it is refused. (#35)
- Added (`ts_runtime`, tests and the `test-util` feature): the test relay between whole nodes can be a simulated link,
  `Relay::with_link(Link { one_way, loss, reorder, seed })`, which delays, loses and reorders packets in real time, and
  can lose the next few at a moment that a test chooses. Its seed is printed, and `TS_LINK_SEED` runs a case with
  another. Four cases run in the normal test job, over nodes that reach each other only through it: 16 MiB over 50
  and 100 ms, at least twice as fast as a window that never grows; 4 MiB whole and in order over 1 % loss and 1 %
  reordering; an old and a new connection after two minutes of silence; and 2 packets lost just as a full receiver
  reads again. The silence takes two minutes of the job. (#35)
- Fixed (`ts_runtime`): a node that stopped could panic in its path discoverer, which published its last paths after
  the node's bus was gone. (#35)
- Speed, measured against 0.8.0+brianmacy.36 on one Apple silicon Mac, medians, "delay" being ping's 99th percentile
  under full load. Between two nodes of our own, 10 rounds each with 1 and 4 connections, one way and both ways: on
  macOS with `apple-private-batching` 1.8 to 2.5 times the throughput with 36 to 44 % less delay, and without it 1.6 to
  1.9 times with 17 to 41 % less; on Linux arm64 12 to 35 % more throughput with 4 to 15 % more delay. As an exit
  node on Linux arm64, 3 rounds each with 1 and 4 clients sending, receiving and both: throughput within 1.3 % either
  way, processor time per byte up to 1.4 % more, and delay from 22 % less to 8 % more. Not measured: amd64, and a
  real network between two machines.
- Changed (`ts_runtime`): on macOS, a peer address that we send 1 MiB within a second, or that sends us as much, gets a
  UDP socket of its own, connected to it, on the shared port (at most 16), which the system handles with less work. The
  sending task sends from it, and from a repaired address's own socket, in batches, where the actor sent the repaired
  ones a packet at a time. What a busy peer sends us then fills its own socket's buffer, not the shared one, where
  everyone else's packets come. It is closed when idle, on a receive error or a send error other than those below, and
  when the network or the shared socket changes. Through the tunnel on one Mac, TCP is 1.4 to 1.8 times as fast and a
  UDP flood 1.8 to 2.2 times, with less CPU per byte and nothing lost. `recvmsg_x` on these sockets was no faster, and
  isn't used. Received bytes are counted for at most 256 addresses a second, and an address that we send much to gets a
  socket before one that only sends to us. Receiving counts as use, so a peer that only sends to us keeps its socket. A
  datagram too long (`EMSGSIZE`) or a full interface queue (`ENOBUFS`) drops datagrams but keeps the socket. Measured on
  the loopback only; a real network interface hasn't been. See ADR 0006. (#41)
- Added (`ts_runtime`): tests that hold a batch to fixed counts that don't depend on the machine, in the normal
  test job: system calls to send and to receive 64 datagrams with each way that the system offers (GSO and GRO,
  `sendmmsg` and `recvmmsg`, `sendmsg_x`, one at a time), from a shared and from a connected socket, with no
  allocation or copy; and for `receive_batch`, the same allocations for 64 packets as for 16. With the dataplane's
  and the tunnel's budgets, a copy, an allocation or a system call more per packet fails them, which was tried at each
  of these places on macOS and Linux. (#35)
- Fixed (`ts_runtime`): what those tests found. A received batch's vector grew a packet at a time (6 allocations
  for 64 packets, now 2); `sendmsg_x` on macOS allocated its headers for each call (now none); and on Linux a peer's
  own connected socket sent one datagram per call, 64 calls for 64, where it now sends with GSO or `sendmmsg` as the
  shared socket does, 2 calls. On Linux, datagrams too long for the path, which the system sends alone in fragments,
  were all dropped when they came as a GSO train, which it refuses; they now go apart, as before for a peer's own
  socket. Every system call on a socket that sends or receives is counted, and a test fails if one isn't. (#35)
- Documented (`ts_dataplane`): where this node starts an exchange of its own on the same fixed UDP ports as a flow
  that a peer once opened, the replies are left to the rules, and are dropped if those no longer let the peer in.
  Nothing that the node sees tells that from its service answering the peer late, which #28 closed, so it's accepted
  and tested. Go lets both in. An exchange from a port of its own is unaffected. (#61)
- Fixed (`ts_control_serde`, `ts_control`, `ts_runtime`, `tailscale`): control may send this node without addresses
  and say why in `Health`, as it does when the node's OS changed since its last connection; a node or peer that
  didn't have exactly one IPv4 and one IPv6 address ended the map stream, which reconnected without end, and the
  reason was lost. Now a node's addresses are a list, as in Go: `TailnetAddress` has an optional address of each
  family (a breaking change, with `addrs()` and `nets()` for the ones there are). Without addresses, this node stays
  connected, carries no traffic and logs it, `Device::ipv4_addr` and `ipv6_addr` wait for them, and it takes them up
  once control sends them. `Health` and `DisplayMessages` are kept per map session as Go keeps them, logged, and
  passed on by `Device::control_messages`, to wait on; Go's text and title are used for `Health`. The C binding's
  peer address lookups return 0 for a peer without such an address. (#59)
- Changed, breaking (`ts_runtime`, `tailscale`): `PeerPath` has a case of its own for a path through a peer relay,
  `PeerRelay { server, vni }`, as Go's `PeerStatus.PeerRelay`, where `Device::peer_paths` reported such a path as
  DERP; a `match` that names every case needs one more. `PeerPath::from_endpoint` makes one from an endpoint. Between
  two relay paths, the server's address counts as a direct path's does, as in Go. (#38)
- Added (`ts_control`, `ts_disco_protocol`, `ts_transport`, `ts_dataplane`, `ts_runtime`): paths through peer relays,
  the client side of Tailscale's UDP relay servers, ported from Go. While a peer has no trusted direct path, the nodes
  that the packet filter lets relay for us (`tailscale.com/cap/relay-target`) are asked over DERP for an endpoint, at
  most every 30 s; the peer is offered it over DERP, both bind to it, and once a ping through it is answered it is used,
  unless a direct path comes, which always wins. Data and disco go in a Geneve header written into the packet's headroom
  and stripped by advancing past it, so nothing is copied. Go's limits hold: 10 pings and 30 s per handshake, one retry
  of an allocation after 3 s, given up after 10 s; offers only from known peers, over DERP. Ours, as Go has none: a
  peer's offers have at most 8 handshakes under way at once, and of an endpoint's addresses, unspecified, multicast,
  broadcast, port 0 and repeated ones are skipped and at most 32 get a bind. It wakes at the next retry, timeout or end
  of a handshake, and not at all while nothing is under way. Tested against Tailscale's own relay server
  (`tools/go-relay`, which needs Go). Being a relay is not supported. See ADR 0009. (#38)

- Fixed (`ts_runtime`): after a network change, a stall of the process longer than the 3 s wait for the DERP
  server's answer could end a connection that had already answered: the timer and the answer were both there, and
  whichever came first decided. The connection now reads on for 100 ms once the wait is over, and is given up only
  if the answer still isn't there. (#43)
- Added (`tailscale`, `ts_dataplane`, `ts_runtime`): `DroppedPackets::in_socket` counts the datagrams that the system
  dropped in a direct UDP socket's receive buffer before they were read, as when the dataplane was behind and the reader
  waited for it. Read on Linux with `SO_MEMINFO`, after a batch that waited and otherwise at most every 100 ms; other
  systems don't tell, and it stays 0 there. (#46)
- Changed (`ts_dataplane`, `ts_runtime`): changes that leave the packet path as it was no longer hold it up.
  A peer that only goes online or offline publishes no routes or source filter again, and takes no lock in the
  dataplane; WireGuard's peers are compared, and read from the store before the lock is taken; a look through
  `DataPlane::inner()` no longer makes the packet path's tables again, only a change does
  (`DataPlane::tables_made` counts that). Tables count as published only once that worked, and a dataplane
  that its supervisor restarts gets the current ones from the bus. (#36)
- Changed (`ts_runtime`): over a direct path that takes 5 ms or less, only heartbeats go, as in Go: every
  address is probed only while there is no trusted path, or once a minute if the best one is slower. Disco
  messages go to their peer's actor only, instead of to those of all active peers. When the best path loses the
  trust, every address is probed at once, not with the next round 5 s later. (#36)
- Fixed (`ts_derp`): the answer to a server's ping waited for a write in flight, and reading waited with it.
  The newest answer is now sent by whoever writes, and reading goes on. (#36)
- Fixed (`ts_netcheck`, `ts_runtime`): a STUN round trip ended once the answer had been through the
  dataplane's queues and actors, which on a busy node could make a near region seem far. It ends when the
  answer is read from the socket, and begins when the request has gone; if that is learned only after the
  answer was read, it begins when the request was made. `StunBatch` and `Response` carry that time. (#36)
- Fixed (`ts_runtime`, `tailscale`): `Device::shutdown` left tasks running, so an application that stops one
  device and starts another kept the old one's: the runtime's bus, scheduler and registry, which a link doesn't
  stop when the runtime stops normally; the netstack's and the dataplane's tasks, which kameo doesn't tell when
  their owner's supervisor stops it (`Task::spawn_owned` and `OwnedTask` end them with their owner); and the
  store's notifier. After 20 devices, 380 tasks were left; now none. The shared environment's memory may still
  stay, as kameo's supervisors keep their children's arguments. (#39)
- Fixed (`ts_dataplane`, `ts_runtime`): a slow link was taken for a stuck one. The dataplane waits for a
  direct path without room as long as it takes packets, but counted only whole batches, and passed it over
  after 50 ms without one: a batch can take longer than that at a few Mbit/s, and what was sealed meanwhile
  was dropped. The direct sender now tells it after each system call that sent some
  (`queue::Rx::progress`), and gives a batch up only once nothing of it has gone for 1 s, instead of after 1 s
  in all, which at 1 Mbit/s was about 90 full packets. Packets that go through the direct actor, as to a repaired
  address, go in pieces of at most 1 s each, so that the actor gets to its disco answers, rebinding and repairs
  between them. (#44)
- Changed (`ts_dataplane`): pings and the acknowledgements of other flows no longer wait behind bulk data in the
  dataplane's queues. The queue from the overlays and those to the underlays have a small express side, which is
  taken from first. From the overlays, ICMP and TCP without data go there (not FIN or RST, so none overtakes its own
  flow's data); what went ahead there goes ahead to its underlay too, once sealed, overtaking at most half of
  WireGuard's replay window. A packet that can't go ahead keeps its place and isn't dropped. The express side
  gives at most 64 KiB in a row while bulk data waits (`queue::EXPRESS_TURN`), so that a peer's flood of pings or
  acknowledgements can't hold up everybody's data. Part of #47.
- Changed (`ts_control`): the version that control shows for a node is `{name}-{version}` of the application, such as
  `example-1.4.0`, from `client_name` and `AppInfo::version`; without those it is this library's, such as
  `tailscale-rs-0.8.0+brianmacy.37`. The bare number of before was marked in the admin console as a client without
  Tailscale's security updates. Posture rules that compare `node:tsVersion` with a number may decide differently now:
  see [docs/device-posture.md](docs/device-posture.md). (#58)
- Fixed (`ts_derp`): it didn't compile by itself, as it didn't declare the `alloc` feature of `futures` that it uses.
- Added (`tailscale`, `ts_netns`): `set_resolver` looks the node's own names up (control's, and DERP's and STUN's
  where the DERP map gives no address) with a function of the embedder's, so that a host that routes its traffic
  into the tunnel can send these queries past it too. `ts_http_util::connect_tcp` takes a host and a port now, and
  `connect_tcp_to` takes addresses.
- Added (`tailscale`, `ts_netns`): `set_socket_mark` marks the node's own sockets (Linux's `SO_MARK`): those of the
  tunnel and STUN, of control, DERP and netcheck's HTTPS, of port mapping, and the one that looks up the route that
  the node's connections take. A host that routes its traffic into the tunnel, as one that uses an exit node, can
  let them out past it with a rule for the mark, as Go does with `0x80000`. It is the process's and needs
  `CAP_NET_ADMIN`; Linux only. Names are still looked up by the system's resolver, without the mark.
- Fixed (`ts_netcheck`): a report no longer waits out the whole timeout for a region whose probes all couldn't be
  sent (no route or no address of their family), as with a single DERP region, self-hosted, and no IPv6: it ends once
  the last of them was due. This differs from Go, which waits; a probe that left, or a send that failed as a datagram
  can be lost, is still waited for. (#57)
- Added (`tailscale`, `ts_control`): control hears what the device is and runs, in the registration and in the map
  requests: operating system and version, Linux distribution, machine type and model, each read from the system and
  left out if it can't be. `Config::app_info` and `Device::set_app_info` add what only the application knows: its own
  version (shown after `client_name`), how it was installed, whether it updates itself, and whether it keeps the node's
  keys encrypted. All of these are unset by default. Control is told again when one changes, on Linux also when the
  distribution is upgraded under a running node. See [docs/device-posture.md](docs/device-posture.md). (#42, #55)
- Changed (`ts_control`): when control asks the node to update itself, it answers "not supported", as Go's client does
  where it can't, instead of an error about an unknown path. (#55)
- Changed (`ts_control`): `Config` has the new fields `app_info` and `host`, and the registration has the SSH host keys,
  as the map requests do. (#55)
- Changed (Rust API): `RegionLatency`, which `Device::network_report` gives for each DERP region, has the new field
  `id`, the region's number in the DERP map, so that a peer's `NodeInfo::derp_region` can be matched with it. Its type
  is now public as `tailscale::RegionId`. Code that builds a `RegionLatency` itself has to set it.
- Added (`tailscale`): `Device::peer_health` tells how the tunnel to each peer is doing: when it was last heard from and
  sent to, since when it has left data or a handshake unanswered, when a handshake last completed or was given up, and
  its path. `Device::peer_health_changes` changes when that does, though not with each packet, so nobody has to poll.
- Fixed (`ts_netmon`, macOS): a routing message with an address of `sa_len` 0 that has a family, or of `sa_len` 1,
  panicked the network monitor. Such an address is now that family's zero address, as Go reads it, and takes 4 bytes.
  A message of a dump that can't be read is skipped by its own length and logged; until a dump is read in full,
  nothing is reported removed, where before every route or interface after it was. One that comes on the routing
  socket no longer ends the event stream: both tables are dumped again. A message length of 0 or 1 is no longer taken
  for a message of no bytes, read again and again. (#56)
- Changed (`tailscale`, `ts_netstack_smoltcp`): a TCP connection of the netstack that may send much at once, as after a
  pause or a lost ACK, sends a small burst and spreads the rest over the round trip: up to 10 segments, or 1 ms worth
  up to 64 KiB, and right after ACKs up to 1 ms worth of any size. With large buffers it could send thousands at once,
  which overflows routers with short queues. (#51)
- Changed (`tailscale`, `ts_netstack_smoltcp`): when one of the last packets of a message is lost, a TCP connection of
  the netstack sends it again after about two round trips, or a quarter of one if later ones arrive (RFC 8985). Before,
  it waited 200 ms or more and began again with one packet at a time. (#51)
- Added (`tailscale`): `DroppedPackets::tcp_memory` counts the TCP segments that the netstack dropped because its
  buffers had no memory left. (#51)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): while the pipe between the netstack and the device was full, the netstack
  woke about every millisecond, or in `run_blocking` without a pause, to send what there was no room for. It now waits
  for room; commands and its own timers still wake it. (#60)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): a TCP connection of the netstack could stand still for good, until the
  peer counted as gone, when data was lost just as the peer's receive buffer was full. The netstack then had no timer to
  send it again, or asked for room with empty packets, which nobody has to answer. (#62)
- Changed (`tailscale`, `ts_netstack_smoltcp`): a read from a TCP connection of the netstack gives all that has arrived.
  Before, it stopped at the end of the ring buffer, and the rest took another request. (#32)
- Changed (`tailscale`, `ts_dataplane`, `ts_netstack_smoltcp`): what the netstack sends counts until the socket has it,
  and only as much as is sent in 250 µs on Linux, or 500 µs elsewhere, may be on its way through the node. The rest
  waits in the buffers of the TCP connections, where it is in nobody else's way. Against 0.8.0+brianmacy.36, and
  together with the growing buffers, TCP between two near nodes is 18 % faster on average on Linux, but the slowest 1 %
  of the pings meanwhile took 5 to 12 % longer. On macOS it is 6 % faster, and they took from 33 % less to 3 % longer.
  The pipe out of the netstack holds `PIPE_OUT_LIMIT` packets, and `WakingPipe::bounded_each` makes one with a limit for
  each way. See docs/adr/0008-little-waits-in-the-node.md. (#32)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): the netstack handled packets with the time from before it waited for them,
  so round trips were measured too short, down to a few µs. Buffers hardly grew then, and far peers looked near: 64 MiB
  over a round trip of 50 ms took 12 to 19 s, and now take 1.3 s. `Netstack::wait_io_async` takes a clock instead of a
  time. (#32)
- Fixed (`ts_netstack_smoltcp`): a peer whose data arrived all at once could be taken for one that is near, whose
  buffers don't grow. (#32)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): when a peer was away, as in sleep, for a minute or more while a TCP
  connection of the netstack had something to send to it, the connection stood still for up to another minute after the
  peer was back, until the retransmission timer expired. It now goes on as soon as the peer is heard from. (#48)
- Added (`tailscale`, `ts_netstack_smoltcp`): a UDP socket of the netstack sends and receives several datagrams with one
  request: `UdpSocket::send_many` waits until the socket has taken all of them and drops none, and `recv_many` gives
  those that are there. Between two nodes on one machine, with buffers of 1 MiB, datagrams of 1200 bytes went 2.9 times
  as fast on macOS and 10 times as fast on Linux when 16 were sent and up to 64 received at a time, with a third and a
  sixth of the processor time. The default buffers hold about 3 datagrams, so a receiver with those still loses most of
  such a burst: set `udp_buffer_size` and `udp_message_count`. The public enums `netcore::udp::Command` and `Response`
  have new variants. (#50)
- Fixed, security (`ts_dataplane`): a UDP flow that a peer opened to this node's own service, idle for 5 minutes and
  then taken up again by the service first, became the node's own and outlasted later rule changes. It stays the
  peer's, and the rules are asked again; only a new TCP connection that the node opens is its own. (#28, #54)
- Fixed, security (`ts_dataplane`): on a subnet router or an exit node, hosts beyond it, as on its LAN, could push the
  node's own flows out of what it remembers by opening many of their own, so that replies to the node were left to
  the rules. What the node forwards is now remembered apart, in as many flows again. (#54)
- Changed, security (key file, Unix): a key file of root's that any user can read or change, such as one with mode
  0644, is no longer loaded: the node does not start. One that its group can change is still loaded, with a warning.
  Mode 0640 or less stays fine. (#54)
- Fixed, security (`ts_runtime`): anything that came from an address that left disco unanswered, which anyone can send
  with a forged source, counted as its answer and ended its trial, so that on macOS the address went back to the
  shared socket that the system may block. Only a pong that the peer sealed and that answers one of our pings counts
  now: the path discoverer tells the direct transport of it (`direct::Answered`). (#54)
- Fixed (`ts_runtime`): after a network change, the ping that asks a DERP server for a sign of life waited for the
  write that was going on, which went on only while the ping was not awaited: with a slow relay, nothing more was
  sent for up to 10 s, and then the connection was given up. The ping now waits beside the write. (#54)
- Fixed (`ts_runtime`): on Linux an empty UDP datagram was read but not passed on, so a batch of them never reached
  its limit and the receive loop went on reading for as long as they came, holding up what came behind. (#54)
- Fixed (`ts_dataplane`): while a packet tunnel that is waited for was behind, the peer whose lane came first took
  nearly all the room each round, as long as it had data: another peer that sent as much got about a twelfth as far.
  A round now ends where the room ran out, and the next one starts with the first lane that got none. (#54)
- Fixed, security (`ts_netstack_smoltcp`, `ts_runtime`): what the netstack sent while the dataplane had no room for
  it waited without limit, so a peer that drew answers faster than the node could send them, such as with pings,
  could fill its memory. The netstack's pipe now holds 1024 packets each way (`PIPE_LIMIT`). While what the stack sent
  fills it, the stack neither sends nor reads: TCP's data waits in its buffers, and new packets for the stack are
  dropped by the dataplane and counted in `DroppedPackets::to_overlay`. What the stack sends is still never dropped
  for lack of room. `WakingPipe::with_rx_limit` is gone; `WakingPipeReceiver::len` and `WakingPipeSender::dropped`
  are new. (#53)
- Fixed, security (`ts_tunnel`): a first data packet for a session that this node answered, delivered after the session
  expired by the wall clock (the node slept, or its clock stepped forward), ended the inbound dataplane task if data
  was queued for the peer; a recorded packet was enough. Such a session is now refused and dropped, what was queued
  waits for a new handshake, which starts at once, and it can no longer push a live session out. (#52)
- Fixed, security (`ts_dataplane`): a peer whose access was taken away kept it on UDP flows and TCP connections through
  an exit node or a subnet router, and to this node itself, if the far side went on sending. New rules now decide about
  everything that a peer opened, whatever is sent to it, and if they allow it, it goes on without a gap. Later fragments
  of a packet get in only for 60 s after the first, and not past new rules. Behind a subnet router, a TCP connection
  from the LAN to a peer whose first SYN wasn't seen, as after a restart of the router, needs rules that allow the
  peer's side of it. A connection to the peer API that is open goes to the rules that its first SYN goes to. New:
  `DataPlane::set_own_addresses`, which tells what is this node's own from what it forwards.
- Added (Rust API): `Device::packet_tunnel_queues` gives a packet tunnel with several receivers, one for each reader,
  such as each queue of a TUN device (`PacketTunnelQueues`; `ts_runtime::NewPacketTunnelQueues`,
  `ts_dataplane::async_tokio::DataPlane::new_overlay_queues`). Each packet comes to one of them by its flow (its
  addresses, protocol and ports), so that a flow keeps its order; the choice is keyed with a random value of the
  process's own, so that a sender can't aim its flows at one receiver. `packet_tunnel` still gives one.
- Changed (`tailscale`, `ts_runtime`, `ts_dataplane`): packets for a packet tunnel that has no room wait for it, back to
  the direct UDP sockets they came from, instead of being dropped: the inbound task takes from the peers' lanes only
  what the tunnel's receivers have room for, and a socket's reader waits while its peer's lane is full, as long as
  room is freed at least every 50 ms (`Arrivals::receive_waiting`). So the system's socket buffer holds what comes
  meanwhile, as in Go. A receiver that takes nothing for 50 ms is passed over, and what is for it is dropped and
  counted in `DroppedPackets::to_overlay`, until it takes again; one that is dropped holds up nothing, and what is
  for it is counted there too. Handshakes, disco and STUN go on meanwhile, and so does sending. A packet tunnel's
  queue holds 1 MiB rather than 4 MiB, as what waits there is ping, and a peer's lane 2.25 MiB for the direct path
  rather than 4 MiB, one large read. The netstack and DERP drop as before. See ADR 0005.
- Changed (`tailscale`, `ts_netstack_smoltcp`): TCP connections of the netstack slow down when packets are lost (CUBIC,
  RFC 9438), and send only those again (selective ACKs), as those of Go's netstack do. Before, a sender kept a full
  window under way whatever got lost: over a link of 10 Mbit/s with a queue shorter than that, up to 74 % of its packets
  were dropped and at most 0.12 Mbit/s arrived. Now 6.5 to 9.6 Mbit/s do, and about 1 % are dropped at most. If a few
  packets are lost at random, not because a queue is full, a connection can be slower than before, as with other
  systems' CUBIC. This takes a changed copy of smoltcp, `ts_smoltcp`.
- Changed (`tailscale`, `ts_netstack_smoltcp`): the buffers of the netstack's TCP connections grow while a connection
  needs it, from 64 KiB (80 KiB on Linux) up to 4 MiB each. Before, 64 KiB for each round trip was the most: 25 Mbit/s
  at 20 ms and 10 Mbit/s at 50 ms, where a link of 100 Mbit/s now carries 92 and 94. They take memory only while there
  is data in them, and all together 32 MiB at most (`Config::tcp`: `receive_buffer_max`, `send_buffer_max`,
  `buffer_memory`; `Netstack::tcp_memory` tells what is used, and how many segments found none and were dropped). When
  the application reads nothing for 10 to 20 s, a connection's limit goes back to where it began. To and from a peer
  with a round trip below 1 ms they don't grow, as more would mostly wait in queues and make the ping longer.
  `Config::tcp_buffer_size` of the netstack is 64 KiB by default, and 80 KiB on Linux, rather than 16. The connections
  with one peer get half of the 32 MiB at most, so that it can't keep the others from working. See
  docs/adr/0007-tcp-buffers.md. (#32)
- Fixed (`tailscale`, `ts_netstack_smoltcp`): when the last data of a TCP connection of the netstack and its end came in
  one packet, but the data went beyond the window, the end was taken without the data, and the application read a clean
  end with bytes missing. Now the end counts only once all data before it is there.
- Changed (`ts_packet`, `ts_runtime`): `Slabs` has at most as many slabs as it keeps, and gives a packet a buffer of
  its own while every slab is in use (`Slabs::missed`). The direct UDP path then copies each datagram it receives
  (`udp::RECEIVED_COPIED`), so packets that a slow reader holds keep at most 8 MiB of slabs per socket, and a receive
  takes only as many datagrams as are left in its slab.
- Changed (`ts_packet`): with the new `std` feature, `PacketMut::for_tunnel` and `copy_for_tunnel` cut packets from
  slabs that each thread keeps, and cost no allocation in steady state (`with_room` costs two). A cloned
  `PacketMut` keeps its room in front and behind.
- Changed (`ts_netstack_smoltcp`): the netstack's pipe carries `ts_packet::PacketMut` rather than `Bytes`. Packets
  that the netstack sends are written into slabs with room for WireGuard, and packets for it are passed in as they
  are (`WakingPipeSender::send_packet`, `send_packet_async`), so neither is copied or allocated on its way.
  `WakingPipeDev` is made with `WakingPipeDev::new`.
- Changed (`tailscale`, `ts_runtime`): `PacketSender::buffer` and the netstack cut packets from 256 KiB slabs that are
  used again once their packets are sent, instead of allocating each (`ts_packet::Slabs`, which the direct UDP path's
  receive slabs now use too). A packet cut where another was shows none of its bytes.
- Changed (`ts_runtime`): the direct UDP path receives into 2 MiB slabs that its packets are slices of, instead of
  copying each datagram out of one buffer into a new one; a slab is used again once its packets are gone, and each
  socket keeps 4. A datagram that came alone in little of its 64 KiB is moved next to the one before, so that a few
  small packets don't keep a slab each. A packet shows only its own bytes.
- Changed (`ts_runtime`, Linux): the direct UDP path sends datagrams joined for GSO straight from the packets
  (`sendmsg` over one `iovec` each) instead of copying them into one buffer first, and those it can't join up to 64
  per call (`sendmmsg`) instead of one per call. A network card that refuses GSO turns it off for that socket,
  with a warning and a count (`udp::GSO_REFUSED`), and the datagrams go apart.
- Added (Rust API): `PacketSender::buffer`, `send_packets` and `send_packets_or_drop`, and
  `PacketReceiver::recv_packets`, pass batches of `tailscale::PacketMut` without copying them. A buffer has room in
  front and behind, so it is sealed where it is; a TUN device can read into it (`bytes::BufMut`) and take its own header
  off the front. `send` and `recv` still take and give byte slices and `Vec`s, and copy once.
- Added (`ts_packet`): `PacketMut::with_room` and `PacketMut::for_tunnel` make a packet with room in front and behind in
  one buffer, so that a header goes in front without moving it (`grow_front`, `extend_front_from_slice`) and
  padding and a tag go behind without growing it. What `truncate_front` takes off becomes room, and reads as zeros
  if it is ever taken back. Packets without room work as before.
- Changed (`ts_dataplane`, `ts_tunnel`): encryption and decryption happen outside the dataplane's lock, and batches
  of more than 32 packets are cut into parts that Tokio's other workers seal or open at once, one peer's included;
  the order is kept, and the replay window is set only once a packet is verified, in the order that batches came.
  On Linux a UDP flood between two nodes went from 5.4 to 7.1 Gbit/s, and TCP is 1–2 % slower; macOS is unchanged
  (docs/adr/0004-parallel-crypto.md). `ts_tunnel::Endpoint` gains `send_later`, `recv_later` and `commit`, which
  hand the crypto to the caller as `SealJob` and `OpenJob`; `send` and `recv` work as before.
- Changed (`ts_runtime`): the direct UDP path sends and receives in tasks of its own, one per direction, instead of
  in the actor that also does its control work (disco, rebinding, port mapping), so a slow control step no longer
  holds up packets. On a Mac, netstack TCP between two nodes went from 0.87 to 0.96 Gbit/s and a UDP flood from 1.51
  to 1.59; Linux is unchanged.
- Added (`tailscale`): `Device::dropped_packets` tells how many packets a device has dropped, and why.
- Fixed (`tailscale`, `ts_netstack_smoltcp`): dropping the future of a netstack read, accept or connect, as `select!`
  does, no longer loses data or a connection that was already on its way to it. The next read or accept gets it, and
  a socket that nobody took is closed. Reading from a `TcpStream` with a smaller buffer than an earlier, unfinished
  read had no longer panics. A write that was given up is no longer reported as the next one's: what
  `AsyncWrite::poll_write` reports has been taken over, and arrives also if the stream is dropped then.
- Fixed (`ts_netstack_smoltcp`): dropping a socket always closes it. Before, it stayed open for good if the netstack's
  command queue was full just then. `NetstackControl::socket_count` tells how many sockets a netstack has.
- Changed (`tailscale`, `ts_netstack_smoltcp`): connecting to a TCP address that doesn't answer fails with
  `Error::Timeout` after 30 s instead of never. An idle connection whose peer has gone without a word ends too, 15
  minutes after its last packet: until then the peer is asked every 2 minutes whether it is there. Before, the
  connection and whoever read from it stayed for good. `Config::tcp` has the settings.
- Changed (`ts_netstack_smoltcp`): reading from or writing to a connection that was reset returns `ConnectionReset`
  instead of an internal error.
- Changed (`ts_netstack_smoltcp`): the netstack's TCP sends small packets at once, as Go's does, so keystrokes in an
  SSH session no longer wait for a round trip. `Config::tcp` (`netstack::TcpOptions`) can switch Nagle's algorithm
  back on.
- Fixed (`ts_runtime`, `ts_derp`): packets no longer wait for seconds in front of a slow DERP server. Up to 4 MiB
  could, which is 7 s at 5 Mbit/s. Traffic now waits for at most 100 ms, and then the oldest is dropped and counted;
  handshakes and disco messages go first. The system also gets no more than 16 KiB ahead of what it can send
  (docs/adr/0002-backpressure-and-drop-counts.md).
- Fixed (`ts_runtime`): after a change of the network, the connections to control and to DERP servers are made again
  at once if they were made from an address that is gone, or if another interface leads there now. Before, only two
  minutes of silence ended them, and until then peers couldn't reach the node through its relay. A DERP server that
  can still be reached is asked for a sign of life, and has 3 s for it, as in Go. The network's return also ends the
  wait between attempts to connect, which can be 45 s, and a sign-in goes on where it was, with the same URL.
  An attempt that began before the change is made again too, instead of taking its full 15 s.
- Fixed (`ts_derp`): a DERP server that doesn't answer no longer keeps a node from the other servers of its region.
  The next one is tried after 1.5 s, as in Go; before, the first took all 15 s that connecting may take, each time.
- Fixed (`ts_derp`, `ts_control`): the connections to DERP servers and to control send small packets at once
  (`TCP_NODELAY`), as Go's do. Before, the system held a small relayed packet back until the server had acknowledged
  the one before, so they left in clumps, one per round trip.
- Added (`ts_runtime`, macOS): the `apple-private-batching` feature sends up to 32 UDP datagrams per system call with
  `sendmsg_x`, which is not public API, so not for the App Store. A UDP flood between two nodes went from 1.66 to
  1.94 Gbit/s (docs/adr/0003-macos-batched-sends.md). Off by default; it does nothing on other systems.
- Changed (`ts_runtime`, Linux): the direct path's sockets get 7 MB buffers past `net.core.rmem_max` and `wmem_max`
  where the process may (`CAP_NET_ADMIN`, as an exit node running as root), as Go does. Fewer datagrams are lost when
  a burst arrives while the node is busy.
- Fixed (`ts_runtime`, `ts_dataplane`): a packet tunnel or netstack that sent faster than the UDP socket could had most
  of its packets encrypted and then dropped, without a count; on macOS, a UDP flood between two nodes lost 76 %. The
  dataplane now takes packets from overlays only while the direct UDP path has room, so the sender waits instead. DERP
  is never waited for: what doesn't fit is dropped, as in Go, so a slow DERP server can't hold up other peers. A path
  without room that has taken nothing for 50 ms is passed over until it takes something. Sending one batch may take 1 s
  on the direct path and 5 s to a DERP server, which then reconnects. A UDP flood is as fast as before; netstack TCP is
  2–3 % slower (docs/adr/0002-backpressure-and-drop-counts.md).
- Added (`ts_runtime`): `dataplane::DroppedPackets`, through `Runtime`, counts the packets dropped since the node
  started: those an underlay or overlay didn't take in time, disco and STUN packets, and packets for a peer without a
  WireGuard session beyond the 32 that wait for its handshake (`ts_tunnel::Endpoint::dropped_without_session`).
- Changed (key file, Unix): a key file that belongs to root is loaded by a node that runs as another user, so that an
  administrator can provide it; before, it was refused. A file of any other user still is. Saving the key file no
  longer fails when only the sync of its folder does, as in a folder that the node can't read: the new keys are in
  place by then, and a warning is logged (brianmacy/tailscale-rs#13).
- Security (`ts_control`): a map response has to arrive within 10 minutes, and not only without a pause of 2 minutes,
  so a connection on which bytes trickle in no longer keeps the node on an old netmap (brianmacy/tailscale-rs#8).
  A dial plan's timeout for a candidate counts up to 30 s, and an extreme start delay in one no longer makes the node
  panic (brianmacy/tailscale-rs#19).
- Fixed (`ts_netstack_smoltcp`): connections to a listener that were given up or ended before they were accepted no
  longer count toward its 128 waiting ones while the application accepts none. 128 abandoned ones had each new
  connection reset (brianmacy/tailscale-rs#14).
- Security (`ts_runtime`): packets of a peer repeated from other addresses no longer push out the addresses where the
  peer has answered (brianmacy/tailscale-rs#7).
- Security (`ts_tunnel`): removing a peer and adding it again, as when its key expires and is renewed, no longer gives
  whoever sends from its address another 3 minutes to cause handshakes. Only a session that the peer had when it was
  removed does, until it ends (brianmacy/tailscale-rs#17).
- Changed (`ts_runtime`, Linux): the direct UDP path receives up to 32 datagrams per system call (`recvmmsg`,
  through `quinn-udp`), and lets the system split same-sized packets that are sent together (GSO) and join them
  on arrival (GRO). Two nodes on one machine went from 4.6 to 5.2 Gbit/s (docs/adr/0001-batched-udp.md,
  brianmacy/taillightd#17). Where the socket can't be set up for it, or the network card refuses GSO, packets go
  one per call as before. The socket's fragmentation setting stays the system's. macOS is unchanged.
- Added (Rust API): `Device::peer_changes` gives a count that goes up each time a peer is added, removed or changed,
  its expiry included, so that an application can read `Device::peers` again when they change instead of polling
  (brianmacy/tailscale-rs#31).
- Changed (Rust API), from upstream tailscale-rs: `Device` is `Clone`, and stopping it changed. `Device::shutdown`
  now takes `self` and returns `ShutdownStatus` (`Success`, `TimedOut`, or `InUse` when other clones remain and it
  stopped nothing) instead of a `bool`; `Device::force_shutdown(&self, timeout)` stops
  the node from any clone, such as one in an `Arc<Device>`, and also returns `ShutdownStatus`. Once a device is
  stopped, its other methods fail with `Error::DeviceShutdown`. An app that called `device.shutdown(Some(t)).await` on
  an `Arc<Device>` and checked a `bool` now calls `device.force_shutdown(Some(t)).await` and compares the result with
  `ShutdownStatus::Success`.
- Security (Tailnet Lock, brianmacy/tailscale-rs#26): when control asks a node renewing its key to re-sign its
  node-key signature, the node signs nothing unless that signature is its own, for its old node key, with its
  Tailnet Lock key as the wrapping key and every rotation signed by that key. Before, control could send a chain of
  its own node keys on top of the node's first signature and have the node sign them when the chain was cut, which
  peers would then accept. `ts_tka::resign_nks` takes the node's lock key and old node key for the check.
- `ts_runtime`: after a long sleep, a peer whose node key expired meanwhile is marked expired within a minute of
  waking, not when the monotonic timer for its expiry fires, which could be hours late. Go handles a clock jump
  since tailscale/tailscale 0422c46eb.
- `ts_tunnel`: time the system slept counts in a session's age, as in wireguard-go since tailscale/wireguard-go
  a5278373c. The monotonic clock stops during sleep on macOS, iOS, Linux and Android, so a node that woke from a
  long sleep went on sending under keys its peer had dropped, and didn't rekey, until traffic stalled.
- Security (`ts_http_util`): `ResponseExt::collect_bytes` reads at most 1 MiB (`MAX_RESPONSE_BODY`) and refuses a
  larger body, so a malicious or broken control server can't make us buffer its answers to register, set-DNS,
  SSH actions or the key fetch without end. Go caps them the same way since tailscale/tailscale 8344d9705.
- `ts_runtime`: a peer that comes back in a delta after a full netmap without it keeps its user's profile, which
  control doesn't send again, as in Go since tailscale/tailscale 5201273ae. Profiles of users with no peer are
  dropped only past 4096.
- Security: low-order Curve25519 keys, the zero key among them, are refused, as in Go since tailscale/tailscale
  c896e0c27. With such a key the shared secret is all zeros, so anyone could forge what it protects. A DERP
  server that offers one is not connected to, and a peer's disco key that is one is ignored, so that the peer is
  reached through DERP only. `ts_keys` public keys have `is_low_order()`.
- `ts_netcheck`: a DERP server on another port than 443 has its latency checked on that port, as in Go since
  tailscale/tailscale 8785c64a1.
- Security (tailscale `ssh`): a peer can no longer make a `ChannelServer` use unbounded memory, as with Go's
  TS-2026-015. Each channel may have 1 MiB of events waiting for its handler; a peer that sends more, such as a
  flood of window changes, has its connection ended. A connection may have 16 channels open.
- Fixed (ts_dataplane): a reply to what this node sent no longer marks its flow as one a peer opened, so new rules no
  longer end this node's own connections, as the change for brianmacy/tailscale-rs#28 meant
  (brianmacy/tailscale-rs#30).
- Security (ts_tunnel): a recorded handshake initiation, replayed while the session it made is live, no longer makes
  the node start a new handshake with that peer every 5 seconds. The first replay still starts one at once, in case
  the peer lost its session; each one after that waits twice as long as the one before, up to 3 minutes
  (brianmacy/tailscale-rs#29).
- Security (ts_dataplane): flows that skip the packet filter's rules now end. A flow that a peer opened (whose first
  packet the rules let in) ends as soon as the rules or the source filter change, so a peer whose access was taken
  away, such as an exit node's client, does not keep it on its open connections. Flows this node opened outlast rule
  changes, as in Go. Idle flows end after 5 minutes (TCP: 2 hours 4 minutes), and a TCP connection's first SYN always
  goes to the rules, even on the ports of a connection that was (brianmacy/tailscale-rs#28).
- Added (Rust API): `Device::set_dns` asks control to publish a DNS record, such as the TXT record of an ACME DNS-01
  challenge, as Go's `tailscale cert` does; `DnsConfig::cert_domains` names the domains it can be used for. With an
  ACME client, an application can get a TLS certificate for its own `*.ts.net` name.
- Added (Rust API): `Device::ssh_policy` gives the tailnet's rules for incoming SSH connections, and
  `Device::ssh_action` asks control to decide about one, for check mode. An application can apply them in its own
  SSH server.
- Added (Rust API): `Device::tailnet_lock` says whether the tailnet uses Tailnet Lock.
- Changed (ts_keys): the node's Tailnet Lock key (`NetworkLockKeyPair`, sent to control as `NLKey`) is an ed25519 key,
  as Go's `key.TLPrivate`; it was an X25519 key, with which no rotation signature could verify. Its private half is
  still kept as 32 bytes, now the ed25519 seed, so key files load as they are; a node with an old one gets a new
  Tailnet Lock key and sends it at its next registration. `NetworkLockPrivateKey::sign` signs; the X25519
  conversions of these keys are gone. Public keys also read the CLI's `tlpub:` form.
- Added (ts_control, ts_tka): a node that registers a new node key in place of an old one keeps its Tailnet Lock
  signature, as Go's client does. When control hands back the old key's signature, the node registers once more with
  a rotation signature over the new key, made with its own Tailnet Lock key (`ts_tka::resign_nks`, Go's `ResignNKS`).
  Peers accept it if the node was signed with its Tailnet Lock key as the rotation key, so no signing node is needed.
- Added (Rust API, ts_runtime): `TailnetLockState::public_key` is this node's Tailnet Lock key, for a signing node to
  sign it with (`tailscale lock sign nodekey:... tlpub:...`).
- Added (Rust API, ts_runtime, ts_tka): the node checks Tailnet Lock signatures. It takes the chain of the lock's
  updates from control and keeps it in step, in `Config::tailnet_lock_dir` if set, and leaves out every peer without a
  good signature from a trusted key, or whose key a rotation replaced, logging each. Control can turn the lock off only
  with a secret that the chain accepts. `Device::tailnet_lock_status` gives the trusted keys, the head, the peers left
  out, and whether this node's own key is unsigned. Signing and managing the lock is not supported.
- Fixed (ts_runtime, ts_control): a peer that control marks `UnsignedPeerAPIOnly`, which Go's Tailnet Lock lets in
  unsigned to reach the PeerAPI, is left out like any other unsigned peer, and the status lists it as
  "unsigned, may reach only the PeerAPI" (brianmacy/tailscale-rs#20, #27). This node lets no unsigned peer reach its
  PeerAPI, so such a peer had nothing to use, and kept, it took the addresses, routes and names control gave it,
  even a signed peer's address. `StateUpdate::peer_api_only`, which carried their addresses for the packet filter, is
  gone.
- Changed (Rust API, ts_runtime): Tailnet Lock fails closed. On a tailnet that control says is locked, every peer that
  needs a signature is left out until this node has the chain: while it is fetched, if control fails to hand it over
  (asked again after 10 s, then less often, up to every 5 minutes), if this node lacks the lock's capability, and if
  `Config::tailnet_lock_dir` is not set, as a chain kept only in memory would let control hand over another after a
  restart. `Device::tailnet_lock_status` gives the reason as its `problem`.
- Changed (ts_runtime, ts_control): Tailnet Lock's requests to control run apart from the processing of updates, which
  no longer wait up to 90 s for them. An answer over 4 MiB (`ts_control::TKA_MAX_ANSWER`, was 512 MiB) is refused.
  `StateUpdate` implements `Default`.
- Fixed (ts_tka): when Tailnet Lock is turned off, only the chain's own files are removed from its directory, and the
  directory only if nothing else is left in it.
- Fixed (ts_dataplane): the packet filter lets in before its rules only packets of a flow that this node sent, tracked
  by protocol, addresses and ports: TCP as well as UDP and SCTP, echo replies to its requests, ICMP errors about a
  packet it sent, and later fragments of a packet whose first fragment got in. Before, as in Go, every TCP segment but a
  first SYN, every ICMP reply and error and every later fragment got in, whatever its destination, so a peer could send
  them through an exit node or subnet router to anywhere. 16384 flows are remembered.
- Fixed (Rust API, ts_runtime): signing out ends a sign-in in every state, also before control has answered, and has
  control expire the node key also while a sign-in URL or an admin's approval is pending, as Go's `TryLogout` does.
  If control can't be reached, the sign-in is still over and signing out again tries again.
- Fixed (ts_control_serde): a node's `KeySignature` is read from base64, as Go writes it; `MarshaledSignature` is now
  the decoded bytes.
- Fixed (ts_runtime): an exit node or subnet router can no longer send packets with the address of a peer whose key has
  expired.
- Fixed (ts_runtime): what a peer sends in disco messages has limits. Its `CallMeMaybe` can name 32 addresses, none of
  them this node's own, the tailnet's or multicast; 16 addresses that it was seen at are remembered; and when too many
  messages wait, those of the peer with the most are dropped. The key shared with a peer is computed once.
- Fixed (ts_tunnel): under load, the limit for handshakes counts an IPv6 /64 network as one sender.
- Changed (ts_dataplane, ts_runtime): a connection to the PeerAPI no longer gets past the rules. It gets in if the
  rules let the peer reach the PeerAPI's port, or, as Go's exit node asks for its DNS proxy, the internet (`0.0.0.0`
  or `2000::`) on TCP port 53. Go lets every peer in and leaves it to the PeerAPI; here a peer that the rules let
  reach neither can't open a connection to it, so a Taildrop sender needs a rule to the receiver's PeerAPI port.
- Fixed (ts_tunnel): after a restart, handshakes recorded before it can't be repeated: a peer's first handshake must
  be timed after the node started, by the node's clock as it is now, so a clock set right after the start counts. A
  handshake that is refused as no newer than the last, because it is a replay or the peer's clock is behind or was
  stepped back, gets the peer a handshake of this node's own instead, at most every few seconds, so no peer is locked
  out. `CLOCK_FLOOR` is gone.
- Fixed (ts_runtime, ts_control): signing out during a sign-in ends it, so that finishing it in the browser later has no
  effect. A control server that stops in the middle of a message, sends no answer to a pong, or keeps ending connections
  no longer holds the node up or is asked every second. The delays between attempts vary by chance.
- Changed (ts_runtime): the peer API's DNS proxy is advertised only by nodes that offer to be an exit node.
- Fixed (ts_runtime): an unexpected error of the UDP socket no longer restarts the part that receives. Users of peers
  that are gone are forgotten.
- Changed (Rust API): `load_key_file` refuses a file of another user on Unix, as it does on Windows, and a path without
  a file name is an error. A saved key file also survives a crash right after.
- Fixed (ts_netstack_smoltcp): at most 128 connections wait in a TCP listener. Beyond that, the address with the most
  unfinished ones loses its oldest.
- Fixed (ts_netcheck, ts_runtime): an answer to a STUN request counts only from the server that was asked, and at most
  256 wait.
- Fixed (ts_tunnel): old handshakes of a peer can't be repeated after it was removed and added again. Data for a session
  that the node doesn't have starts a handshake only in the first 3 minutes after the peer was added.
- Fixed (ts_control): setting up a connection to control gives up after 30 s, and no longer panics if the first bytes
  are read in small pieces.
- Fixed (ts_http_util): a request to control that takes long to be answered no longer holds up the others.
- Added (Rust API): `Device::network_report` says what the node knows about its network: whether UDP works, its
  outside addresses, port mappings and the latency to the DERP regions.
- Changed (ts_noise): the keys that a handshake derives, and the ML-KEM shared secret, are wiped from memory after use.
- Fixed (ts_tunnel): two peers that start a handshake at the same moment now both get a session. Each used
  to drop its own attempt for the other's, and nothing went through for up to 3 minutes.
- Fixed (ts_dataplane): the packet filter drops what peers send to multicast and link-local addresses, and
  takes ICMP for a reply only in packets of its own IP version. A stray fragment no longer stops the
  netstack from putting other packets together.
- Fixed (ts_runtime): after a change of the network, the node measures all DERP regions anew and no longer
  compares them with what it measured before. A late report, port mapping or path from before the change no
  longer replaces a newer one, and each UDP socket is opened again on its own.
- Fixed (ts_derp, ts_runtime): a DERP server that accepts a connection and then says or reads nothing no longer
  holds up its region: connecting ends after 15 s, and sending after 10 s. The largest packets are no longer
  refused.
- Fixed (ts_runtime, tailscale): a lost connection to control no longer makes the node forget its own address,
  its DNS settings, its PeerAPI and what it knows of its network. While control can't be reached, the node
  still answers and can be shut down, and `Device::new` no longer waits for control. Requests to control end
  after 30 s, and a server that ends each connection at once is asked ever less often.
- Fixed (Rust API): `Device::logout` fails while control is not connected, instead of reporting success
  without having asked control. `Device::peers` and the other questions about
  peers are answered in a tailnet without other devices.
- Added (Rust API): `Config::ssh_host_keys` announces the keys of an SSH server that the application runs, so
  that `tailscale ssh` can verify it. `Config::udp_buffer_size` and `Config::udp_message_count` set how much
  each UDP socket holds.
- Fixed (ts_netstack_smoltcp): TCP connections that no one waits for end. A connection attempt whose
  caller gave up, as a timeout does, kept its buffers and went on asking for good. So did a stream that
  was dropped after its path died, and an incoming connection whose peer went away in the middle of the
  handshake. Now the first ends at once, and the others after 60 s without progress.
- Fixed (ts_runtime): on a Mac whose firewall blocks all incoming connections, a direct path no longer
  depends on an error from the system. macOS blocks an address for the node's UDP socket if a packet from
  there arrives before the node has sent one, and usually fails the next send, on which the node opens a
  socket of its own for the address. But at times it reports success and drops the packet, again and
  again, and the path stayed on the relay. Now an address that has left the node's disco pings
  unanswered for 2 s gets such a socket on trial. If nothing comes from the address within 15 s, the
  socket is closed, and the address waits 60 s for its next trial, then twice as long each time, up to
  10 minutes. At most 4 sockets are on trial at a time, they count towards the 8 sockets for blocked
  addresses and give way to those, and the node keeps track of at most 64 silent addresses. An address
  that the system refuses to send to is not tried, nor one that the node only pings to check where a
  message came from. Nothing listens, and no firewall setting is involved.
  Go does not have this: Tailscale's own app is not blocked in this way.
- Fixed (ts_runtime): opening a socket for a blocked address right after closing one for the same address
  could fail with "address in use", as macOS keeps the old one for some microseconds. The node now tries
  again for up to 2 ms.
- Fixed (ts_tunnel, ts_runtime): a node that restarts also gets traffic back sooner from a peer whose
  address the netmap doesn't have, such as a link-local one in the same LAN. The node now pings
  an address from which a peer pings it, and the answer tells for 30 s whose address it is, unless several
  peers claim the disco key.
- Added (ts_tunnel, ts_runtime): a node that restarts gets traffic back sooner. When a peer keeps sending
  data for a session the node no longer has, the node starts a handshake with it after 250 ms, unless the
  peer starts one itself. The handshake goes back to where the data came from, as right after a restart
  there may be no route to the peer yet. The node does this only for a peer it knows: by the key that DERP
  vouches for, by an address that the netmap or a direct path gives for one peer, or by an address that
  sent a valid handshake initiation for the peer's key in the last 30 s, before the netmap was there (at
  most 256 such addresses are kept). It does so at most once per peer every 5 s, and only without a
  session or a handshake in flight. Go waits for the peer's own retry instead: 5 s, or more.
- Fixed (ts_runtime): while waiting on a sign-in URL keeps failing, the node asks for a new one after a
  delay that grows from 1 s to 30 s, as Go does. Before, it asked again every second.
- Added (Rust API): `Device::exit_node_dns_allows` tells an exit node's DNS proxy which names it may
  answer: not those in the netmap's `DNSConfig.ExitNodeFilteredSet`, as Go's
  `allowExitNodeDNSProxyToServeName`. `StateUpdate::exit_node_filtered_set` carries the set.
- Added (Rust API): the `test-util` feature gives `tailscale::testing`, a control server and whole nodes
  for the tests of programs built on this crate. It is for tests only: the control server is plain
  HTTP, and the feature allows fetching control's key that way.
- Fixed (ts_runtime): a task that the runtime cancels as it shuts down no longer counts as a panic of its
  actor. Before, a device that stopped together with its runtime could end with a panic report.
- Added (Rust API): `Device::logout` signs out, as `tailscale logout` does: control expires the node key
  at once. `PersistState::renew_node_key` makes a new node key and keeps the machine key, as Go does
  after a key expires or the node signs out; `save_key_file` writes the key state back; and
  `Config::old_node_key` names the old key in the next registration, so that control asks for a sign-in
  and moves the node to its new key instead of making a new node.
- Fixed (ts_control, ts_runtime): when control asks to wait, with a `429`, or a `503` with `Retry-After`, on
  registering or on a map request, the node waits as long as asked (at most 5 minutes; 5–10 s if the
  header is missing or odd) and asks again, as Go does. This is what capability versions 137 and 147,
  which this client claims, promise. Before, it tried again after a second. While it waits, the node
  still answers and can be shut down, and it sends control nothing.
- Fixed (ts_derp): a device that stops while it is dialing a DERP server no longer panics. The
  runtime cancels the dial's tasks as it shuts down, and that was taken for a panic in them.
- Added (ts_runtime, Rust API): a node with a PeerAPI (`Device::set_peerapi_port`) also advertises its DNS
  proxy (`peerapi-dns-proxy`), through which Go clients send an exit node their DNS queries, and lets TCP
  connections to the PeerAPI past the tailnet's rules, as Go's `tstun` does: the server checks who may use
  it, and `Device::allows_tcp` (Go's `Filter.CheckTCP`) asks the rules.
- Added (Rust API): `Device::set_advertised_routes` changes the offered routes while the node runs,
  as Go's `AdvertiseRoutes` pref does, and tells control at once. An exit node withdraws its
  default routes with it while it cannot reach the internet. The change outlives reconnects.
- Added (Rust API): `Config::advertise_routes` offers subnets, and `0.0.0.0/0` with `::/0` to be an exit
  node, as Go's `--advertise-routes` and `--advertise-exit-node`. They go to control in
  `HostInfo.RoutableIPs` of the register request and of every map request; an admin still approves them.
- Added (Rust API): `Device::set_peerapi_port` advertises a PeerAPI, the HTTP server through which
  peers send files (Taildrop), as the node's `peerapi4` and `peerapi6` services; the caller runs the
  server. `NodeInfo::peerapi_port` and `NodeInfo::unsigned_peer_api_only` tell a peer's.
- Fixed (ts_netstack_smoltcp): the netstack answers pings to its own addresses, as the Go client does.
  Before, a node could not be pinged, although its TCP and UDP sockets worked.
- Fixed (ts_packetfilter, ts_bart_packetfilter): as in Go, ICMP gets in from a source for which any port
  is open. Before, it took a rule for ICMP and port 0, so a rule for single ports kept pings out.
- Fixed (ts_dataplane): replies from beyond the tailnet, such as through an exit node or a subnet
  router, get in again. The packet filter's rules name only tailnet sources, so every reply was
  dropped; now, as in Go, ICMP echo replies and errors, TCP other than a connection's first SYN, and UDP
  to a flow this node sent (the last 512) get in before the rules.
- Fixed (ts_dataplane): fragmented packets get in. The packet filter could not read the ports of a first
  fragment and dropped every later one; packet headers are now read as Go reads them. Like in Go, what is
  cut off, a first fragment too short for its transport header, a later one that could rewrite that
  header, and IPv6 packets with other extension headers are dropped.
- Fixed (ts_dataplane): ICMPv6 "packet too big", ICMP "parameter problem" and replies to SCTP flows from
  beyond the tailnet get in.
- Added (Rust API): `Device::set_route_prefs` chooses an exit node and whether subnet routes are
  used, by Go's rule. `NodeInfo::offers_exit_node` and `NodeInfo::subnet_routes` tell what a peer
  offers.
- Fixed: a peer's default routes are used only if it is the chosen exit node. Before, every exit
  node's `0.0.0.0/0` went into one table, and one of them won.
- Fixed (ts_runtime): if several peers offer the same route, packets go to one, always the same, and
  replies from it are accepted. Before, they could go to one and be accepted only from another.
- Added (Rust API): `Device::packet_tunnel` carries the device's tailnet traffic as raw IP packets,
  for a TUN device or a platform's packet tunnel, instead of through the netstack.
  Its `PacketSender::send` waits while the tailnet's side is full; `send_or_drop` drops the batch.
- Fixed (ts_runtime, tailscale): after an interactive sign-in, a node that waits for an admin's
  approval is reported as `AuthState::NeedsApproval` and registers once approved; before, it was
  reported as "auth key rejected" and stayed so. A failed wait on the sign-in URL (control answers
  `410 Gone` once the URL is used) now registers again instead of restarting the control runner.
  **Breaking** (Rust API): `AuthState` has a new variant.
- Added (tailscale, ts_runtime): `Device::peer_paths` says how each peer with recent traffic is
  reached: directly at an address, or through a DERP region (`PeerPath`), as Go's status shows.
- Added (Rust API): `tailscale::POST_QUANTUM_ONLY` says whether the classical handshake was left out
  (it is, unless `classical-fallback` is on), so that an embedder can refuse to build with it.
- Added (Rust API): `Device::peers` lists every peer with its status, addresses and routes; `NodeStatus` and
  `NodeLastSeen` are re-exported to read the status.
- Added (ts_control, tailscale): `Node::os`, `Node::os_version` and `Node::app`, from what each node says about
  itself in its Hostinfo.
- Changed (ts_runtime): UDP sockets ask for 7 MB receive and send buffers, as Go does. The system's
  defaults are smaller (786 kB to receive on macOS), so a burst that arrives while we are busy was lost.
- Added (tailscale): `Device::user` gives a user's profile by id, also this node's own user, which
  `Device::user_by_tailnet_ip` does not find.
- **Breaking** (Rust API): key state files' permissions are restricted to 0600 on unix and a
  comparable ACL on Windows. Existing files' permissions will be changed on access; if this fails
  but we're nonetheless able to read the file, a warning is emitted which will become a hard error
  in a future release.
- **Breaking** (Rust API): `Device` can now be cloned. The semantics and return type of `Device::shutdown`
  have changed, and a `force_shutdown` method has been added. The `ssh` module now uses `Device` rather than
  `Arc<Device>`.
- Added (ts_netstack_smoltcp): support for explicitly half-closing and aborting TCP
  streams. [#525](https://github.com/tailscale/tailscale-rs/pull/525)
- Fixed (ts_ffi): `ts_sockaddr_set_port` now sets the port; it previously assigned to a copy of the
  address and left the argument unchanged.
- Changed (ts_ffi): tracing is now disabled by default, and you must call `ts_init_tracing` to
  enable it.
- Fixed (ts_runtime, ts_control, ts_derp): notice when control or a DERP server goes silent, and keep
  reconnecting to both after a network loss. Before, a lost DERP connection was never reopened, and a
  dead control connection was never noticed. Creating a device without a network now waits for one.
- Security (ts_tunnel): a peer that comes with another node key is now replaced completely. Before, it
  stayed unreachable until a restart because our handshakes used the old key's MAC, and the old key's
  sessions kept working for up to 3 minutes.
- Fixed (ts_control, ts_runtime, tailscale): a registration that control refuses is reported with the
  message it gave (`Error::RegistrationRejected`), or as `Error::NodeKeyExpired`. Before, every
  failure showed as "auth key rejected". **Breaking** (Rust API): `Error` is no longer `Copy`.
- Security (ts_control): the auth key is no longer written to the log (at trace level, in debug
  builds) with the registration request.
- Fixed (tailscale): the key file is written to a temporary file that is synced and renamed over the
  old one. Before, it was truncated and written in place, so a crash could leave it torn.
- Fixed (ts_control_serde): a registration response with JSON escapes in a string, such as `\u0026`
  in the auth URL or a quote in an error message, no longer fails to parse.
- Fixed (ts_control_serde): names with escapes, such as the display name `AT&T`, no longer make the
  whole netmap fail to parse. **Breaking** (Rust API): these fields are now `Cow<str>`.
- Fixed (ts_control_serde): use Go's names and types for the fields of `Hostinfo`, `NetInfo`, `TPMInfo`
  and `Service`. Before, what control sent in them was dropped. **Breaking** (Rust API): `TpmInfo`'s
  numbers are numbers, and `ServiceProto` can hold an unknown kind.
- Security (ts_runtime): disco messages from peers whose key has expired are ignored.
- **Breaking** (ts_derp): `TlsValidationConfig::SelfSigned::sha256` is 32 bytes, the size of a SHA-256
  hash. Before, `sha256-raw:` names of DERP servers never parsed, because 128 hex digits were
  expected instead of 64.
- Fixed (ts_tunnel): ignore repeated and older handshake initiations. Before, a duplicate broke the
  session being set up.
- Security (ts_tls_util): no longer trust eMudhra's root certificates, whose authority leaked signing
  keys (TS-2026-013).
- Added (all): the hybrid post-quantum WireGuard handshake, as in version 1.106 of the Go client. It
  is used with every peer that supports it.
- **Breaking** (all): by default, there is only the hybrid handshake, and peers without it can't connect. The
  new `classical-fallback` feature brings the classical one back, for those peers only. The
  `post-quantum-only` feature, which left it out before, does nothing any more and will be removed
  after the next release.
- Added (ts_tunnel): floods of WireGuard handshakes are now answered with cookies and limited per
  address, as in wireguard-go.
- Fixed (ts_runtime, ts_tunnel): repeated post-quantum handshakes are also sent through DERP, as in the
  Go client. They are larger than other packets, so that some direct paths can't deliver them.
- Fixed (ts_runtime): a busy or stopped actor no longer ends the actor registry, which left the device
  without any connection until the program was restarted.
- Fixed (ts_runtime): shutting down while reconnecting no longer panics.
- Fixed (ts_runtime): a direct path to a peer that stops working is given up after 6.5 seconds, and
  traffic goes through DERP again. Before, it was used until another direct path was found.
- Security (ts_runtime): disco messages are only accepted from peers, and malformed ones no longer
  stop the answers to pings. Before, anyone who knew our disco key could make us send pings to any
  address.
- Security (ts_runtime): peers whose key has expired are cut off, also when control doesn't tell us
  that they expired. `Node::expired` says whether that is so, and
  `Device::user_by_tailnet_ip` returns no user for them.
- Fixed (ts_runtime, ts_tunnel): packets that anyone can send, such as ones that can't be decrypted,
  are no longer logged as errors or with their content, which could fill up the log.
- Fixed (ts_tunnel): accept packets that arrive up to 8128 packets late, as wireguard-go does, instead
  of 192. Links that reorder packets lost some of them.
- Fixed (all): request the configured tags (`requested_tags`) from control. Until now they were
  ignored. Control refuses tags that the user or auth key may not assign.
- Fixed (ts_derp): frames from the DERP server that are too short, of an unknown type or about the
  server's health no longer cause a panic or a reconnect.
- Fixed (ts_runtime, ts_control): no longer panic when control gives the node key or name of a peer to
  another one, for example when a node is added again. Map responses over 256 MiB are refused.
- Added (tailscale): `Config::udp_port` sets the UDP port for traffic with peers, for example for a
  rule in a router. If it is taken, the node uses another one.
- Fixed (ts_runtime): a UDP socket that the system has closed is opened again, as in the Go client.
  If macOS blocks all incoming connections and a peer's packet came before ours, the way to this peer
  gets a socket of its own on the same port, and the other peers keep theirs.
- Fixed (ts_runtime): pings that arrive through DERP are answered, as in the Go client. `tailscale ping`
  got no answer without a direct path.
- Added (ts_runtime): one log line, with the target `ts_runtime::path`, when the way to a peer changes
  between a direct path and DERP, and when our home region changes.
- Fixed (ts_runtime, ts_kv_store_kameo): a node no longer locks up for good after many reconnects to
  control. A restarted control runner kept its old netmap stream, so that control and the node ended
  each other's streams in turn, and each restart left another subscription behind that sent every
  update once more. When these filled the control runner's queue, it and the message bus could wait
  for each other forever: pings went unanswered, and paths to peers were no longer found or changed.
- Changed (ts_runtime): the message bus no longer waits for a slow actor, and what waits for one has a
  limit. States are merged, so that an actor may skip older ones, and of more than 256 waiting disco or
  STUN packets the oldest are dropped, which the log says. Each message type has to say which of these
  applies, see `BusMessage`.
- Security (ts_runtime, ts_dataplane, ts_netstack_smoltcp): packets that come faster than they are
  handled no longer take more and more memory, nor keep everything else from running. Before, anyone who
  could reach the UDP port could do that with any packets. The queues between the sockets, the data
  plane and the network stack now have limits, and the log says when packets are dropped. **Breaking**
  (Rust API): `ts_dataplane::async_tokio::{Tx, Rx}` are types of their own.
- Changed (ts_netcheck, ts_runtime): the node finds out how it looks from outside as the Go client does.
  It asks STUN servers in all DERP regions or in the nearest ones, over IPv4 and IPv6, instead of one
  server, and repeats lost requests. Peers get every address at which we can probably be reached, for
  5 minutes after we last saw it, and behind a router that has a port for each destination also our
  own port if it is fixed with `Config::udp_port`. Control is told whether that is such a router, and
  whether UDP and IPv6 work.
- Fixed (ts_runtime): the addresses that a peer sends through DERP are used as paths at once, and pings
  leave before our own addresses do, so that our router lets the peer's in. As in the Go client.
- **Breaking** (ts_netcheck): the `stun` module has its own `TransactionId` and reads `MAPPED-ADDRESS`
  too. `stun-rs` is no longer needed.
- Changed (ts_netcheck, ts_runtime): the home DERP region is chosen again after each STUN report, by the
  rules of the Go client. It is left only for one that is at least 10 ms and a third faster, or if it
  neither answers nor sends anything, and never while control is unreachable, because peers would not
  hear of it. Before, it was chosen once, from one measurement over HTTPS, which is now only used if no
  STUN server answers. Control hears only of a new region, not of each measurement.
- Fixed (ts_netmon): on Linux, all addresses and routes are known from the start. Before, the kernel
  refused to list them while it was still listing others, so that some were missing until they changed.
- Added (tailscale, ts_runtime, ts_portmapper): `Config::port_mapping` asks the router for a port through which
  peers can reach the node directly, by NAT-PMP, PCP or UPnP. It is off by default. Control is told about it, and
  `Device::shutdown` closes the port again.
- Fixed (tailscale): `Device::shutdown` returns when the runtime has cleaned up. Before, it returned while that was
  still going on, so that a program that ended then could cut it off. It takes `&self`, so that a shared
  device can be shut down too.
- Fixed (ts_tunnel, ts_runtime): a peer that restarts is reachable again at once, as in Go. Before, packets
  went into the session that it no longer had, for up to 3 minutes. Now a new disco key starts a new
  handshake and a new search for a path, and 15 seconds without any answer start a new handshake.
  Added `Endpoint::handshake_on_next_send`.
- Fixed (ts_tunnel): a keepalive that came due after its session had expired stopped all later ones to that
  peer.
- Fixed (ts_tunnel): keepalives are no longer answered with keepalives, as in wireguard-go. Two nodes with this
  library kept each other busy forever, also with pings to find a path.
- Fixed (ts_runtime): the first answer to a ping makes the direct path, as in Go. Before, it was used only
  from the next search on, so that traffic to a peer went through DERP for up to 5 more seconds after each
  idle time. A path replaces another one only if it is better by Go's rules.
- Added (Rust API): `Device::dns_config()` gives the tailnet's DNS configuration (MagicDNS, split DNS,
  resolvers, search domains, extra records), which was parsed and dropped before.

## [0.7.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.1) - 2026-11-06

- Changed (ts_netstack_smoltcp): reverts change to cubic congestion control in smoltcp, which requires `std` for a few
  math functions, preventing publishing to crates.io.

## [0.7.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.0) - 2026-11-06

- Changed (all): tidied up the repo root by grouping crates into category-specific directories and consolidating some
  crates. [#425](https://github.com/tailscale/tailscale-rs/pull/425), [#426](https://github.com/tailscale/tailscale-rs/pull/426), [#429](https://github.com/tailscale/tailscale-rs/pull/429)
- Changed (ts_netstack_smoltcp): enabled cubic congestion control on TCP streams by default.
  [#438](https://github.com/tailscale/tailscale-rs/pull/438)
- Changed (ts_netmon): only export PlatformMon on supported platforms. Thanks to @YisHub for the report!
  [#467](https://github.com/tailscale/tailscale-rs/pull/467)
- Fixed (ts_netstack_smoltcp): accept TCP sockets in the half-closed state rather than dropping/closing them. Thanks to
  @kasper0406 for the report! [#475](https://github.com/tailscale/tailscale-rs/pull/475)
- Fixed (ts_python): passing both `keys` and a key file no longer generates and saves a new set of
  keys before saving the `keys` argument. [#472](https://github.com/tailscale/tailscale-rs/pull/472)
- Fixed (Rust API): return an error from `is_authorized` when the user's auth key is rejected by
  the control server. Resolves crashes and panics that would otherwise occur in this case.
  [#440](https://github.com/tailscale/tailscale-rs/pull/440)
- Fixed (ts_netstack_smoltcp): netstack futures now (configurably) cancel on drop, preventing futures like UDP recv
  from silently eating queued datagrams after cancellation. Thanks to @kasper0406 for the report!
  [#466](https://github.com/tailscale/tailscale-rs/pull/466)
- Fixed (ts_control_serde): Unicode escapes in `ResolverAddr` are now properly handled, which allows deserialization of
  DoH/DoT/etc URLs for NextDNS users with per-device configuration profiles. Thanks to @a1ecbr0wn for the report!
  [#418](https://github.com/tailscale/tailscale-rs/pull/418)

## [0.6.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.1) - 2026-09-17

- Fixed: a Trusted Publisher issue with the `ts_future_util` crate that prevented publishing `0.6.0` to crates.io.

## [0.6.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.0) - 2026-09-17

- **Security** (ts_tunnel): we've completed a third-party security audit of the cryptography in ts_tunnel, and this
  release remediates all security-relevant findings. A number of low-priority findings and "things to think about" are
  open in [GitHub Issues](https://github.com/tailscale/tailscale-rs/issues/162), but aren't security-relevant at the
  moment; as such, we're comfortable recommending `tailscale-rs` from a security perspective. We've removed the README
  security caveats and env var requirement (see below).
- **Breaking** (Rust API): changed the key types of `tailscale::keys::PersistState` to new "exportable" keys. This
  should require no changes to code if you're just serializing/deserializing `PersistStates` without touching the
  contents.
- **Breaking** (Rust API): removed support for the "old" stored key format. State files produced by v0.2 and that
  have not been loaded by a more recent version (up to v0.5 inclusive) will no longer load.
- **Breaking** (ts_keys): removed a number of methods and trait impls from key types, to make it harder to accidentally
  leak private keys through serialization and type-erasing conversions. In code that requires the ability to serialize
  private keys (e.g. state storage), a new `Export` wrapper type and corresponding `export()` methods on private and
  pair types allow code to explicitly opt into serializability.
- Changed (Rust API, lang bindings): the `TS_RS_EXPERIMENT` environment variable is no longer required to use the
  library. The library logs a warning during initialization, as a reminder that it's still work-in-progress software.
- Changed (ts_runtime): the overlay netstack is now configured with 64KiB TCP rx/tx buffers (up from 16KiB) and a deeper
  command channel queue, improving throughput for file downloads.
- Added (ts_netmon): support for macOS. This brings macOS support for direct peer-to-peer connections to parity with
  Linux and Windows. [#396](https://github.com/tailscale/tailscale-rs/pull/396)
- Fixed (ts_control_serde): `DerpMap::omit_default_regions` is now correctly deserialized from the control plane. Thanks
  to @valkum for the report! [#416](https://github.com/tailscale/tailscale-rs/pull/416)
- Updated MSRV to 1.97.

## [0.5.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.5.0) - 2026-08-14

- **Breaking** (Rust API, lang bindings, ts_control): Support for `ephemeral`
  config option. This was previously effectively hardcoded to `true`, the default is now `false` (tailscale-rs nodes are
  _not_ ephemeral unless you explicitly configure them to be).
  [#292](https://github.com/tailscale/tailscale-rs/pull/292).
- **Security** (C bindings): Don't log private keys in `ts_load_key_file`. Previously loaded keys were logged at INFO
  priority. These logs aren't persisted or streamed anywhere by default, so this is only a concern in non-default
  configurations. Users of the C bindings who persisted logs should provision new nodes with fresh keys and invalidate
  existing credentials.
- **Security** (ts_netmon, Windows): Fix use-after-free in Windows network monitoring code. During client shutdown,
  there is a short window in which network change notifications could fire with an already freed context pointer.
- **Security** (ts_control_serde): don't print authkeys when logging `RegistrationRequest`s. Previously when TRACE level
  logging was enabled, the client printed the authkey as part of logging the serialized registration request.
- **Security** (ts_keys): remove Debug/Display implementation for private keys to avoid inadvertent logging via
  Debug/Display impls of structs that carry private keys. Private keys now `Debug`-format themselves as `[redacted]` and
  do not have a `Display` impl. Private keys continue to have serde implementations for serializing to/from disk.
- **Security** (ts_elixir): don't print fields of the Keystate struct when inspected. Previously a GenServer crash would
  print the keystate in logs.
- **Security** (ts_tunnel): fix DoS in handshake logic, where an attacker could force handshakes to fail by racing an
  invalid response to the initiator. (#334)
- Fixed (ts_keys): Return an error when parsing a key string with invalid hex digits, rather than panic.
- Fixed (ts_tunnel): adjust session rotation logic to match the spec (#286)
- Fixed (ts_tunnel): don't yield empty decrypted keepalive packets to the caller (#287)

## [0.4.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.4.0) - 2026-07-08

- Added (Rust API): Experimental support for user-defined tailnet SSH servers using
  [`russh`](https://docs.rs/russh/latest/russh/) and (optionally)
  [`ratatui`](https://docs.rs/ratatui/latest/ratatui/).
  [#178](https://github.com/tailscale/tailscale-rs/pull/178).
- Added (ts_netmon): Monitor network interface changes across Linux and Windows (macOS coming in a future release).
  [#214](https://github.com/tailscale/tailscale-rs/pull/214).
- Added (ts_kv_store): Transactional KV store for future use by multiple components (peer tracker, control client,
  etc.).
  [#208](https://github.com/tailscale/tailscale-rs/pull/208).
  [#223](https://github.com/tailscale/tailscale-rs/pull/223).
  [#228](https://github.com/tailscale/tailscale-rs/pull/228).
  [#241](https://github.com/tailscale/tailscale-rs/pull/241).
  [#252](https://github.com/tailscale/tailscale-rs/pull/252).
  [#263](https://github.com/tailscale/tailscale-rs/pull/263).
  [#265](https://github.com/tailscale/tailscale-rs/pull/265).
- Added (ts_control*, ts_derp, ts_runtime): Handling of various peer change messages from the control plane.
  [#185](https://github.com/tailscale/tailscale-rs/pull/185).
  [#248](https://github.com/tailscale/tailscale-rs/pull/248).
- Added (ts_runtime): STUN protocol support and periodic STUN checks.
  [#234](https://github.com/tailscale/tailscale-rs/pull/234).
  [#244](https://github.com/tailscale/tailscale-rs/pull/244).
- Added (ts_tunnel): Cleanup of expired sessions that no longer receive traffic.
  [#264](https://github.com/tailscale/tailscale-rs/pull/264).
- Added (ts_python): Type stubs for the `tailscale-py` package, along with minor improvements to documentation.
  [#211](https://github.com/tailscale/tailscale-rs/pull/211).
  [#247](https://github.com/tailscale/tailscale-rs/pull/247).
- Fixed (ts_keys, ts_noise): Private key types are properly zeroized on drop and are now passed by reference rather than
  Copy.
  [#221](https://github.com/tailscale/tailscale-rs/pull/221).
  [#245](https://github.com/tailscale/tailscale-rs/pull/245).
  [#249](https://github.com/tailscale/tailscale-rs/pull/249).
  [#251](https://github.com/tailscale/tailscale-rs/pull/251).
- Fixed (ts_packetfilter_serde): `IpRange::Wildcard.iter_prefixes()` now covers the full `::/0`
  IPv6 address space. Thanks to @immanuwell for the report!
  [#212](https://github.com/tailscale/tailscale-rs/pull/212).
- Fixed (ts_netstack_smoltcp{_core}): Overlay network stack now returns an error on IP version mismatch between
  local/remote endpoints instead of panicking.
  [#213](https://github.com/tailscale/tailscale-rs/pull/213).
- Fixed (ts_netstack_smoltcp_core): TCP accept loop now correctly handles CLOSE_WAIT transitions and half-open sockets
  that transition back to the LISTEN state.
  [#200](https://github.com/tailscale/tailscale-rs/pull/200).
  [#239](https://github.com/tailscale/tailscale-rs/pull/239).
- Fixed (ts_runtime): DERP connectivity is now re-established after a control client reconnect.
  [#242](https://github.com/tailscale/tailscale-rs/pull/242).

## [0.3.3](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.3) - 2026-05-20

- Fixed: don't generate `tailscale.h` on publish.
  [#196](https://github.com/tailscale/tailscale-rs/pull/196).
- Fixed: Elixir CI/CD publishing infrastructure.
  [#197](https://github.com/tailscale/tailscale-rs/pull/197).

## [0.3.2](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.2) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: removed `std` dependency from `ts_netstack_smoltcp_core`.
  [#194](https://github.com/tailscale/tailscale-rs/pull/194).

## [0.3.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.1) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: Python CI/CD publishing infrastructure.
  [#191](https://github.com/tailscale/tailscale-rs/pull/191).
- Fixed: Rust CI/CD publishing infrastructure.
  [#193](https://github.com/tailscale/tailscale-rs/pull/193).

## [0.3.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.0) - 2026-05-19

Internal release; this version is tagged, but was not published to any package repositories.

- **Breaking** (Rust API): exports `config`, `netstack`, and `keys` modules and moves some functionality from the crate
  root to these modules. Replaces `load_key_file` with `Config::default_with_key_file`. Exports a few more types so
  fewer users will have to depend on internal crates.
  [#105](https://github.com/tailscale/tailscale-rs/pull/105).
- **Breaking** (Rust API, ts_netstack_smoltcp, ts_control): errors have been refactored, some minor changes to APIs
  around errors.
  [#154](https://github.com/tailscale/tailscale-rs/pull/154).
- Added (Rust API): load configuration options from environment variables. Adds `config::auth_key_from_env`
  and `config::Config::default_from_env`.
  [#97](https://github.com/tailscale/tailscale-rs/pull/97).
- Added (Rust API, Python, Elixir): `Device::self_node`.
  [#147](https://github.com/tailscale/tailscale-rs/pull/147).
- Added (Python and Elixir bindings): optional configuration parameters.
  [#140](https://github.com/tailscale/tailscale-rs/pull/140)
  and [#148](https://github.com/tailscale/tailscale-rs/pull/148).
- Fixed (ts_netstack_smoltcp): big improvement to TCP accept performance.
  [#141](https://github.com/tailscale/tailscale-rs/pull/141).
- Updated MSRV to 1.94.1.
  [#181](https://github.com/tailscale/tailscale-rs/pull/181).

## [0.2.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.2.0) - 2026-04-15

Initial public release.

## 0.1.0

Hello, world!
