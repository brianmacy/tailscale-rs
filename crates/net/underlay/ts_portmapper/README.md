# ts_portmapper

Asks the router to pass packets for one of its UDP ports on to us, by NAT-PMP, PCP or UPnP. A port of
the Go client's `net/portmapper`.

It differs from that in what it refuses. It maps nothing

- if the router's outside address is not a public one, because nobody could reach us there,
- and if the router offers only mappings without an end, because one would stay after a crash.

It talks only to the router. The search for UPnP goes to the whole network as well, as some routers
answer only to that, but only the router's answer counts. What the router says is not trusted: all
answers have limits for their size and time, redirects are not followed, and XML with a DTD is refused.
