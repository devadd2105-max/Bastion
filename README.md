# Bastion

A small network intrusion **prevention** engine, written to be read.

A C program in the kernel (XDP/eBPF) drops traffic. A Go program in userspace
rebuilds TCP streams, parses HTTP, DNS and TLS, fingerprints TLS clients,
applies rules and simple behaviour thresholds, and tells the kernel program
what to drop.

```
            packets in
                |
        +-------v--------+   drop    (blocked address or connection)
        |  XDP filter    |--------->
        +-------+--------+
                | pass                  ^ block entries (BPF maps)
        +-------v--------+              |
        | kernel stack   |        +-----+---------------------------+
        | -> your server |  copy  |  engine (Go)                    |
        |                +------->|  decode -> reassemble -> parse  |
        +----------------+        |  -> rules + thresholds          |
             AF_PACKET            +---------------------------------+
```

This is a learning project, not a product. It reacts **after** it has seen an
attack, so the first malicious request still reaches the server. Read
[LIMITATIONS.md](LIMITATIONS.md) before drawing conclusions from it.

## What is in it

- XDP filter with per-address (IPv4, IPv6) and per-connection blocks that expire
- TCP reassembly: out of order, overlaps, sequence wrap, forged RST, bad
  checksums; IPv4 defragmentation
- Parsers for DNS, HTTP/1.x and TLS ClientHello, written here
- JA3 and JA4 TLS client fingerprints
- A one-line rule language
- Threshold detectors: port scan, SYN flood, DNS tunnelling, 4xx bursts
- Offline pcap replay with no root
- Unit tests, fuzz targets, live tests in network namespaces, and recordings of
  how real Linux kernels resolve overlapping segments

## Set up on a Linux VM

Written for Ubuntu 24.04. Use a VM you can afford to break.

```sh
sudo apt install golang-go clang libbpf-dev linux-libc-dev make \
    iproute2 ethtool nftables openssl curl python3 tcpdump tshark
git clone <this repository> bastion && cd bastion
make build          # build/bastion and build/xdp_filter.o
```

Go 1.22 or newer. The two Go dependencies are vendored, so no downloads are
needed. See "Dependencies" below.

## Use

### Replay a capture (no root)

```sh
build/bastion gen -out samples               # nine sample attack captures
build/bastion replay samples/overlap-evasion.pcap
build/bastion replay -tls-log -json your-capture.pcap
```

Classic pcap only. Convert pcapng with `editcap -F pcap in.pcapng out.pcap`.
If a capture was taken on the sending machine, add `-ignore-checksums`.

### Protect an interface (root)

Try it in the private test network first:

```sh
sudo make demo      # samples, then live blocking between two namespaces
```

or by hand:

```sh
sudo scripts/netns-up.sh
sudo ip netns exec bst-server build/bastion run -iface bst-s
# in another terminal:
sudo ip netns exec bst-client curl --path-as-is http://10.99.0.2/../../etc/passwd
sudo scripts/netns-down.sh
```

`run` refuses to attach in the machine's main network namespace unless you pass
`-allow-root-netns`, because a bad rule there can lock you out. If you do, set
`-allow` to the address you administer from.

| Flag | Meaning |
|---|---|
| `-rules FILE` | rules file (default `rules/default.rules`) |
| `-overlap linux\|first\|last` | which copy of overlapping TCP data wins |
| `-allow CIDR,...` | networks never to block |
| `-block-ttl 10m` | how long a block lasts |
| `-anomaly-block` | let behaviour detectors block, not only alert |
| `-block-udp` | allow blocking on UDP evidence (source can be forged) |
| `-drop-fragments` | (`run`) drop all IPv4 fragments in the kernel |
| `-generic` | (`run`) driver-independent, slower XDP mode |
| `-json`, `-tls-log`, `-stats` | output options |

Stopping the engine detaches the kernel program, so all blocks are lifted.

### Rules

```
block id=1001 severity=high msg="Path traversal" when http.uri.decoded contains "../"
alert id=3001 msg="Listed domain" when dns.qname suffix ".bad.test" and dns.qtype equals "TXT"
```

- Actions: `alert`, `block` (source address), `blockflow` (one connection)
- Operators: `equals`, `contains`, `prefix`, `suffix`, `regex`; add `nocase`
- Fields: `http.method`, `http.uri`, `http.uri.decoded`, `http.header.NAME`,
  `http.anomaly`, `http.body`, `dns.qname`, `dns.qtype`, `tls.sni`,
  `tls.ja3`, `tls.ja4`, `tcp.payload`
- A rule fires once per TCP connection.

## Test

```sh
make test                 # no root; kernel tests are skipped
sudo make test-root       # load the XDP program and feed it crafted packets
sudo make e2e             # live traffic through namespaces
make fuzz                 # FUZZTIME=5m make fuzz for longer
make bench
make check                # everything, from a clean build
```

If your machine does not allow `bpf()` (many containers), `scripts/vm-test.sh`
runs the kernel tests in a throwaway QEMU guest: `USE_VM=1 make check`. Its
header lists what to download.

To re-record kernel overlap behaviour on your own kernel:

```sh
sudo python3 tests/differential.py --pairs --cases 500 \
    --out internal/reassembly/testdata/linux_$(uname -r)_pairs.json
go test -v -run Linux ./internal/reassembly/
```

## Measured

Userspace engine only, one thread, frames already in memory, on a shared 2-vCPU
Intel Xeon 2.10 GHz virtual machine with other work running (load average 2 to
4). These are **not** network throughput figures: capture and kernel costs are
left out.

| Traffic | Packets/s | Gbit/s | Connections/s |
|---|---|---|---|
| Short HTTP connections, all rules | 725,000 | 1.33 | 80,600 |
| Bulk transfers, all rules | 240,000 | 2.42 | 5,000 |
| Bulk transfers, no `tcp.payload` rules | 271,000 | 2.74 | 5,700 |

Repeat runs on this machine varied by tens of percent. Kernel-side XDP speed
was not measured (only an emulated guest was available).

## Fingerprint specifications and licences

- **JA3**: <https://github.com/salesforce/ja3> (BSD 3-Clause, repository
  archived in 2025).
- **JA4** (TLS client):
  <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>
  (BSD 3-Clause).
- **JA4+** (JA4S, JA4H, JA4X, JA4L, JA4SSH, JA4T and others) is under the FoxIO
  License 1.1: permissive for academic and internal use, not for monetisation
  without an OEM licence. None of it is implemented here. Check the
  [current terms](https://github.com/FoxIO-LLC/ja4) before adding any.

## Dependencies

`github.com/cilium/ebpf` v0.11.0 (MIT) and `golang.org/x/sys` v0.17.0 /
`golang.org/x/exp` (BSD 3-Clause), vendored from Ubuntu 24.04's source packages;
their copyright files sit beside them in `vendor/`. To use verified upstream
modules instead:

```sh
rm -rf vendor && go mod tidy && go mod vendor
```

## Layout

```
bpf/xdp_filter.c        the kernel program
cmd/bastion/            command line
internal/engine/        connection tracking and decisions
internal/reassembly/    TCP byte streams
internal/packet/        Ethernet/IP/TCP/UDP, IPv4 defragmentation
internal/{httpparse,dnsparse,tlsparse}/
internal/fingerprint/   JA3, JA4
internal/{rules,anomaly}/
internal/{xdp,capture}/ kernel interfaces
internal/pktgen/        synthetic (including hostile) traffic
tests/                  live end-to-end and kernel comparison scripts
docs/                   project page for GitHub Pages
```

See also [DESIGN.md](DESIGN.md) and [LEARN.md](LEARN.md).

## Use it responsibly

Run it only on machines and networks you own or are authorised to protect.
Captured traffic can contain personal data.
