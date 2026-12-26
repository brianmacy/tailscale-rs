# ts_netns

The mark that the node's own sockets get (Linux's `SO_MARK`), as Go's `netns` package gives them
one: the sockets that carry the tunnel, reach control and DERP, ask STUN servers and map ports.
A host that routes its traffic into the tunnel, as one that uses an exit node, can then send
these out past it with a rule for the mark.

The mark is the process's, as in Go: every such socket that is made after [`set_mark`] gets it.
Setting one takes `CAP_NET_ADMIN`. Names are looked up by the system's resolver, whose sockets
this can't mark, unless [`set_resolver`] gives one that sends its queries past the tunnel too.
