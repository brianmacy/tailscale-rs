#!/bin/bash
# Tests the port mapper with miniupnpd as a real router. Needs Linux, root, iproute2, iptables,
# conntrack, socat and miniupnpd.
#
# Usage: miniupnpd.sh <the program of examples/map_port.rs> [<the tests of ts_runtime>]
#
# There are three network namespaces: a home, its router, and a peer on the internet.
set -euo pipefail

map_port=$1
runtime_tests=${2-}
dir=$(mktemp -d)
home=192.168.77.2 router=192.168.77.1 outside=123.123.123.1 peer=123.123.123.2 port=41641

cleanup() {
    for ns in home router peer; do
        ip netns pids $ns 2>/dev/null | xargs -r kill || true
        ip netns del $ns 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap cleanup EXIT

in_home() { ip netns exec home "$@"; }
in_router() { ip netns exec router "$@"; }

for ns in home router peer; do
    ip netns add $ns
    ip -n $ns link set lo up
done
ip link add home0 netns home type veth peer name lan netns router
ip link add peer0 netns peer type veth peer name wan netns router
ip -n home addr add $home/24 dev home0
ip -n router addr add $router/24 dev lan
ip -n router addr add $outside/24 dev wan
ip -n peer addr add $peer/24 dev peer0
for link in "home home0" "router lan" "router wan" "peer peer0"; do
    read -r ns dev <<<"$link"
    ip -n "$ns" link set "$dev" up
done
ip -n home route add default via $router
in_router sysctl -qw net.ipv4.ip_forward=1
in_router iptables -t nat -N MINIUPNPD
in_router iptables -t nat -A PREROUTING -i wan -j MINIUPNPD
in_router iptables -t nat -N MINIUPNPD-POSTROUTING
in_router iptables -t nat -A POSTROUTING -o wan -j MINIUPNPD-POSTROUTING
# Another outside port for each destination.
in_router iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully
in_router iptables -t mangle -N MINIUPNPD
in_router iptables -N MINIUPNPD
in_router iptables -A FORWARD -i wan -o lan -j MINIUPNPD
in_router iptables -A FORWARD -i wan -o lan -m conntrack --ctstate NEW -j DROP

start_router() { # the protocol
    local natpmp=yes upnp=no
    [[ $1 != Upnp ]] || { natpmp=no; upnp=yes; }
    # It speaks NAT-PMP whenever it speaks PCP. The question for the address by NAT-PMP has two bytes.
    in_router iptables -F INPUT
    [[ $1 != Pcp ]] || in_router iptables -A INPUT -p udp --dport 5351 -m length --length 30 -j DROP
    cat >"$dir/conf" <<EOF
ext_ifname=wan
listening_ip=lan
enable_natpmp=$natpmp
enable_upnp=$upnp
secure_mode=yes
uuid=00000000-0000-0000-0000-000000000001
allow 1024-65535 0.0.0.0/0 1024-65535
EOF
    # Not through a function, whose shell would be the one that `kill` ends.
    ip netns exec router miniupnpd -d -f "$dir/conf" -P "$dir/pid" >"$dir/log" 2>&1 &
    daemon=$!
    sleep 1
}
stop_router() {
    kill $daemon
    wait $daemon || true
    in_router iptables -t nat -F MINIUPNPD
    in_router iptables -t nat -F MINIUPNPD-POSTROUTING
}
mappings() { in_router iptables -t nat -S MINIUPNPD | grep -c -- '-j DNAT' || true; }

start_mapper() {
    coproc mapper { in_home "$map_port" $router $home $port; }
    expect "$1"
}
expect() { # a pattern for the first line. The second one has the protocols.
    local line
    read -r -t 20 line <&"${mapper[0]}"
    read -r -t 20 protocols <&"${mapper[0]}"
    echo "$line, $protocols"
    [[ $line == $1 ]] || { echo "expected: $1"; cat "$dir/log"; exit 1; }
}
again() { echo >&"${mapper[1]}"; expect "$1"; }
stop_mapper() {
    local pid=$mapper_PID in=${mapper[1]}
    exec {in}>&-
    wait "$pid"
    [[ $(mappings) == 0 ]] || { echo "the mapping is still there"; exit 1; }
}
expect_mappings() { [[ $(mappings) == "$1" ]] || { in_router iptables -t nat -S; exit 1; }; }

# Sends packets from our port, and from the peer's to the mapping, whose answers must come back.
check_traffic() { # who sends first
    in_router conntrack -D -p udp >/dev/null 2>&1 || true
    if [[ $1 == home ]]; then
        echo hello | in_home socat -u - UDP4-SENDTO:$peer:5000,sourceport=$port
    fi
    ip netns exec home socat UDP4-RECVFROM:$port,fork EXEC:cat &
    local echo=$!
    sleep 0.2
    local answer
    answer=$(echo hello | ip netns exec peer socat -t 1 - UDP4:$outside:$port,sourceport=5000)
    pkill -P $echo 2>/dev/null || true
    kill $echo
    wait $echo || true
    echo "$1 sends first: ${answer:-no answer}"
    [[ $answer == hello ]]
}

for protocol in NatPmp Pcp Upnp; do
    echo "== $protocol"
    start_router $protocol
    ! check_traffic peer || { echo "there is a way without a mapping"; exit 1; }
    start_mapper "$protocol $outside:$port"
    expect_mappings 1
    again "$protocol $outside:$port"
    expect_mappings 1
    check_traffic peer
    check_traffic home

    echo "= the router starts again"
    stop_router
    expect_mappings 0
    start_router $protocol
    again "$protocol $outside:$port"
    expect_mappings 1
    stop_mapper
    stop_router
done

if [[ $runtime_tests ]]; then
    for protocol in NatPmp Pcp Upnp; do
        echo "== the whole runtime with $protocol"
        start_router $protocol
        coproc runtime {
            in_home "$runtime_tests" --ignored --nocapture a_real_router_maps_the_port_of_the_runtime
        }
        runtime_pid=$runtime_PID
        while read -r -t 30 line <&"${runtime[0]}" && [[ $line != *mapped ]]; do :; done
        expect_mappings 1
        wait $runtime_pid || { echo "the runtime's test has failed"; exit 1; }
        expect_mappings 0
        stop_router
    done
fi

ip -n router addr del $outside/24 dev wan
ip -n router addr add 10.9.9.1/24 dev wan
for protocol in NatPmp Pcp Upnp; do
    echo "== $protocol without a public address"
    start_router $protocol
    start_mapper "error: *"
    expect_mappings 0
    stop_mapper
    stop_router
done
echo "all good"
