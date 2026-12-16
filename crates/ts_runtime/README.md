# ts_runtime

Tailscale runtime.

## The message bus

Actors publish messages on a bus, and get those of the types they subscribe to. Most do both, so neither the
bus nor a publisher may wait for a slow actor: if that one waited for the bus as well, nothing would be
delivered any more. And as each disco packet of a peer is a message, what waits must not grow without a limit.

So each actor has a queue of its own for what its mailbox has no room for, and each message type says what
happens there (`BusMessage`):

| `Waiting` | For | What an actor must expect |
|---|---|---|
| `Merge` | states, and changes that can be combined | It may never see an older state, only the newest. |
| `Drop` | packets | Of more than 256, the oldest get lost, as on the network. The log has a counter. |
| `Block` | netmap updates, of which each is needed | Nothing gets lost, but the publisher waits. |

The price: an actor can't count on seeing each state or packet, and a merged state can arrive before a message
of another type that was published earlier. While a peer floods us, pings of others can get lost, too; they
are sent again after a few seconds. `Block` is only safe if no actor that gets such a message ever waits for
one that publishes it.

## Queues for packets

Packets don't go through the bus, but through queues between the sockets, the data plane and the network
stack. Others decide how many packets come and how large they are, so the limits are in bytes: 4 MiB in each
direction for traffic, 256 KiB for disco and STUN. Only the pipe into the network stack has a limit in
packets, 1024.

- Who passes packets from a socket to the data plane waits until there is space. Meanwhile the system drops
  what comes over UDP, which costs us nothing, and the DERP server does so for what comes through it.
- The data plane never waits for those who get packets from it, as they may wait for it. What they have no
  space for is dropped, and the log has a counter.
- A UDP socket is read in batches of up to 128 packets, so that others get their turn during a flood.

The price: a flood still gets pings and traffic of others lost, as the system can't know which packets matter.
But it doesn't take more memory, and everything works again as soon as it ends. There is no limit for what
the network stack sends, because the stack would block its thread there. How much that is depends on the sizes
of its sockets' buffers, not on others.
