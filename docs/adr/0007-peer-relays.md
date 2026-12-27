# ADR 0007: paths through peer relays

## Context

Two nodes behind firewalls that let nothing in find no direct path, and only DERP is left, which is slow and
shared. Tailscale's Go client can use a peer relay instead: a node of the tailnet that runs a UDP relay server
(`net/udprelay`) and that the packet filter lets relay for others (#38). We port the client side from Go v1.106.8
(`wgengine/magicsock/relaymanager.go`, `endpoint.go`, `disco/disco.go`, `net/packet/geneve.go`) and invent no
protocol of our own.

## Decision

- **Who relays.** Nodes with capability version 121 or later to which the packet filter grants
  `tailscale.com/cap/relay-target` towards one of our addresses (`ts_control::CapGrants`, which keeps the filter's
  capability grants that the packet filter itself leaves out). Grants to node capabilities (`cap:...` sources) are
  not matched, as Go matches them only for packets.
- **When.** A peer's path discoverer asks the `RelayManager` (`relay_manager.rs`) while the peer has no trusted
  direct path, at most every 30 s, and every minute while a relay path is used, for a better one
  (`wantUDPRelayPathDiscoveryLocked`).
- **Allocation.** Over DERP to each server's disco key: our two disco keys, sorted, and a generation, never zero.
  Asked again once after 3 s, given up after 10 s. The answer must echo both. The peer is offered the endpoint with
  `CallMeMaybeVia` over DERP; we take such an offer only over DERP, from a known peer, for the two of us.
- **Handshake.** `BindUDPRelayEndpoint`, sealed to the server's disco key, to each of its addresses; its challenge
  is answered, and the peer pinged through the server, at most 10 times. The handshake lasts the server's bind
  lifetime, 30 s at most. Per server endpoint, and per peer and server, the newest Lamport ID wins. The dataplane
  takes disco messages from a server's key only through that server, while a handshake with it lasts.
- **Limits of our own.** Go limits neither how many handshakes a peer's offers start nor how many addresses get a
  bind, so a peer that makes up server keys could have us send a bind to each address of each offer. Here a peer's
  offers have at most 8 handshakes under way (an endpoint on each of its relay servers); unspecified, multicast,
  broadcast and port-0 addresses and repeated ones get no bind, and at most 32 others do, in the order given. Our
  own allocations aren't counted: there is one per server and search.
- **Timers.** The manager wakes at the next deadline (an allocation's retry or timeout, a handshake's end), and not
  at all while nothing is under way.
- **Choice.** Once a ping through it is answered, the path goes to the peer's path discoverer, which keeps it with
  heartbeats like any other. A direct path always beats one through a relay, however slow (Go's `betterAddr`);
  a relay path beats DERP.
- **Packets.** A path through a relay is a `UdpRelayEndpoint` (server address and VNI, stored inline). WireGuard and
  disco go in an 8-byte Geneve header, without the control bit; the handshake's messages with it. `direct.rs` writes
  the header into the packet's headroom (the tunnel leaves 16 bytes) and strips it on the way in by advancing past
  it, sorting a received batch into runs by VNI. Nothing is copied and nothing allocated per packet; a batch from
  one server with one VNI stays one batch.

## Consequences

- Peers that can't reach each other directly talk through a peer relay, if the tailnet has one.
- Being a relay server is not supported.
- `relay_test` checks it against Tailscale's own relay server: `tools/go-relay` wraps `net/udprelay` from the Go
  client and needs Go to build. The test's relay node carries allocation requests from DERP to it.
- Go keeps a path through a relay alongside a direct one for a while; we have one path at a time.
