#!/usr/bin/env bash
# Build a private two-host test network. Nothing here touches your real
# interfaces: both ends of the virtual cable live in new namespaces.
#
#   [bst-client] bst-c 10.99.0.1 <=======> 10.99.0.2 bst-s [bst-server]
#                                                     ^ XDP and engine here
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

"$(dirname "$0")/netns-down.sh"
ip netns add bst-client
ip netns add bst-server
ip link add bst-c netns bst-client type veth peer name bst-s netns bst-server

ip -n bst-client addr add 10.99.0.1/24 dev bst-c
ip -n bst-server addr add 10.99.0.2/24 dev bst-s
ip -n bst-client addr add fd00:99::1/64 dev bst-c nodad
ip -n bst-server addr add fd00:99::2/64 dev bst-s nodad
# Spare client addresses, so each demo "attacker" can be blocked separately.
for i in $(seq 101 120); do
	ip -n bst-client addr add "10.99.0.$i/24" dev bst-c
done

for pair in bst-client:bst-c bst-server:bst-s; do
	ns=${pair%:*} dev=${pair#*:}
	ip -n "$ns" link set lo up
	ip -n "$ns" link set "$dev" up
	# Without this, captured packets have unfinished checksums and merged
	# segments that never appear on a real wire.
	ip netns exec "$ns" ethtool -K "$dev" tx off rx off tso off gso off gro off >/dev/null
done
