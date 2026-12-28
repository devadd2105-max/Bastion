#!/usr/bin/env bash
# Guided demo. Part 1 replays sample captures and needs no root. Part 2 runs
# the live filter between two private namespaces and needs root.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x build/bastion ] || make build

say() { printf '\n\033[1;32m== %s ==\033[0m\n' "$*"; }

say "Writing sample captures"
build/bastion gen -out samples

for s in clean traversal-split overlap-evasion injection-decoys fragmented smuggling bad-tls dns-tunnel port-scan; do
	say "replay $s"
	build/bastion replay -tls-log "samples/$s.pcap"
done

if [ "$(id -u)" != 0 ]; then
	say "Part 2 (live XDP blocking) needs root: sudo make demo"
	exit 0
fi

say "Live: building two namespaces and attaching XDP to one end of a veth pair"
tmp=$(mktemp -d)
cleanup() {
	kill "${engine:-}" "${server:-}" 2>/dev/null || true
	wait 2>/dev/null || true
	scripts/netns-down.sh
	rm -rf "$tmp"
}
trap cleanup EXIT
scripts/netns-up.sh
echo '<p>hello</p>' >"$tmp/index.html"
ip netns exec bst-server python3 -m http.server 80 --bind 10.99.0.2 --directory "$tmp" >/dev/null 2>&1 &
server=$!
ip netns exec bst-server build/bastion run -iface bst-s &
engine=$!

fetch() { # source-address path
	ip netns exec bst-client curl -s -o /dev/null --path-as-is --max-time 3 \
		--interface "$1" -w '%{http_code}' "http://10.99.0.2$2" || true
}
for _ in $(seq 1 60); do
	[ "$(fetch 10.99.0.1 /)" = 200 ] && break
	sleep 0.5
done

say "A normal visitor (10.99.0.101)"
echo "GET /index.html        -> HTTP $(fetch 10.99.0.101 /index.html)"
say "An attacker (10.99.0.102) tries path traversal"
echo "GET /../../etc/passwd  -> HTTP $(fetch 10.99.0.102 /../../etc/passwd)"
sleep 1
say "The attacker tries an ordinary page afterwards (000 = no answer)"
echo "GET /index.html        -> HTTP $(fetch 10.99.0.102 /index.html)"
say "The normal visitor is unaffected"
echo "GET /index.html        -> HTTP $(fetch 10.99.0.101 /index.html)"
say "Stopping the engine: the kernel program detaches with it"
kill -INT "$engine"
wait "$engine" || true
