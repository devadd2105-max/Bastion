#!/usr/bin/env bash
# Remove the test namespaces (and with them the virtual cable).
for ns in bst-client bst-server; do
	if ip netns list | grep -qw "$ns"; then
		ip netns del "$ns"
	fi
done
