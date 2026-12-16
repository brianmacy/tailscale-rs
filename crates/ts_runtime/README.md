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
