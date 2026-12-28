#!/usr/bin/env bash
# Run every fuzz target in turn.   FUZZTIME=5m scripts/fuzz.sh
# A failing input is saved under that package's testdata/fuzz/ directory and
# is then replayed by every later "go test".
set -euo pipefail
cd "$(dirname "$0")/.."
for target in \
	packet:FuzzDecode pcap:FuzzReader dnsparse:FuzzParse httpparse:FuzzParser \
	tlsparse:FuzzClientHello tlsparse:FuzzParseBody rules:FuzzParse \
	reassembly:FuzzReassembly reassembly:FuzzHostileSegments engine:FuzzEngine; do
	echo "== $target"
	go test -run '^$' -fuzz "^${target#*:}\$" -fuzztime "${FUZZTIME:-30s}" \
		-parallel "${FUZZPROCS:-2}" "./internal/${target%:*}/"
done
