// Command go-relay runs Tailscale's own peer relay server, from its Go client, on loopback for tailscale-rs's
// tests, so that our client is checked against the real thing.
//
// It serves at 127.0.0.1 on the port given, and reads allocation requests on stdin, one per line: the plaintext
// disco message in hex (its type, version and body), as the relay node gets it over DERP. For each it writes Go's
// own encoding of the answer, also in hex, or a line that starts with "error: ". The test carries both over its
// DERP relay, sealed with the relay node's disco key, which this program never sees.
//
// It prints "ready" once it serves.
package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"

	"tailscale.com/disco"
	"tailscale.com/net/udprelay"
	"tailscale.com/types/views"
	"tailscale.com/util/usermetric"
)

func main() {
	port := flag.Uint("port", 0, "the UDP port to serve at, on 127.0.0.1")
	flag.Parse()
	if *port == 0 || *port > 65535 {
		log.Fatal("-port is needed")
	}

	server, err := udprelay.NewServer(log.Printf, uint16(*port), true, new(usermetric.Registry), nil)
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(*port))
	server.SetStaticAddrPorts(views.SliceOf([]netip.AddrPort{at}))
	fmt.Println("ready")

	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		answer, err := allocate(server, lines.Text())
		if err != nil {
			fmt.Println("error:", err)
			continue
		}
		fmt.Println(hex.EncodeToString(answer))
	}
	if err := lines.Err(); err != nil {
		log.Fatal(err)
	}
}

// allocate answers one request, as a relay node does with one that came over DERP.
func allocate(server *udprelay.Server, line string) ([]byte, error) {
	plain, err := hex.DecodeString(line)
	if err != nil {
		return nil, err
	}
	message, err := disco.Parse(plain)
	if err != nil {
		return nil, err
	}
	request, ok := message.(*disco.AllocateUDPRelayEndpointRequest)
	if !ok {
		return nil, fmt.Errorf("not an allocation request: %T", message)
	}
	endpoint, err := server.AllocateEndpoint(request.ClientDisco[0], request.ClientDisco[1])
	if err != nil {
		return nil, err
	}
	response := &disco.AllocateUDPRelayEndpointResponse{
		Generation: request.Generation,
		UDPRelayEndpoint: disco.UDPRelayEndpoint{
			ServerDisco:         endpoint.ServerDisco,
			ClientDisco:         endpoint.ClientDisco,
			LamportID:           endpoint.LamportID,
			VNI:                 endpoint.VNI,
			BindLifetime:        endpoint.BindLifetime.Duration,
			SteadyStateLifetime: endpoint.SteadyStateLifetime.Duration,
			AddrPorts:           endpoint.AddrPorts,
		},
	}
	return response.AppendMarshal(nil), nil
}
