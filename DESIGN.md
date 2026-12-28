# Design

## Goal

Build the parts of an intrusion prevention system that are interesting to
understand, keep each small enough to explain, and be exact about what the
result can and cannot do.

## Split between kernel and userspace

| | XDP (C) | Engine (Go) |
|---|---|---|
| Job | enforce decisions | make decisions |
| Sees | one packet at a time | whole conversations |
| Limits | verifier: bounded loops, checked memory access, no allocation | ordinary program |
| Speed | earliest possible drop | per-packet parsing cost |

The kernel program does no inspection. Keeping it that way keeps it small,
easy to verify and hard to crash. It communicates only through maps.

## Passive capture, reactive blocking

The engine reads a **copy** of each packet through an `AF_PACKET` socket while
the original continues to the server. Blocking affects later packets.

Alternatives, and why not:

- **Inline through userspace** (AF_XDP or NFQUEUE): every packet waits for a
  verdict, so the first attack packet can be stopped. It also means a slow or
  crashed engine stalls the network, and AF_XDP needs its own forwarding path.
- **Inspection in eBPF**: the verifier makes stream reassembly and protocol
  parsing impractical.

## Failure behaviour

Fail open everywhere. A packet the XDP program cannot parse is passed. The
program is attached with a BPF link owned by the process, so it detaches when
the engine exits, however it exits. Block entries carry a deadline checked in
the kernel. For a learning tool, "the network keeps working" beats "nothing
gets through"; a real deployment might choose the opposite.

## Blocking policy

An IPS that can be tricked into blocking the wrong address is a denial of
service tool. So:

- TCP evidence blocks only after the client has acknowledged the server's
  initial sequence number. An off-path attacker forging a source address cannot
  guess it.
- UDP evidence alerts only, unless `-block-udp`.
- Half-open (SYN flood) findings never block.
- Behaviour findings alert only, unless `-anomaly-block`. A port scan finding
  is made from unverified SYNs, so enabling this accepts that risk.
- `-allow` overrides everything.

## TCP reassembly

Each direction keeps the next expected sequence number, a 64-bit stream offset,
a list of held segments and a short history of delivered bytes.

- Sequence arithmetic uses the signed 32-bit difference, so wrap-around works.
- History lets a retransmission with **different** content be noticed.
- If the receiver acknowledges data the capture never saw, the gap is skipped
  and reported, so one lost packet does not blind the engine to a connection.

### Overlaps

`first` and `last` are what they say. `linux` imitates
`tcp_data_queue_ofo`: held segments stay whole, ordered by start; earlier start
wins; a segment inside its predecessor is discarded; same start and longer
replaces; exactly adjacent is joined on; completely covered successors are
removed.

`tests/differential.py` sends hand-made overlapping segments to a real kernel
and records what the application read. Results on 6.8 and 6.18 (identical
match counts):

| Cases | linux | first | last |
|---|---|---|---|
| two competing segments (500) | 500 | 199 | 319 |
| three to seven (800) | 738 | 38 | 75 |

The remaining 62 are not modelled. The likely cause is that the kernel stores
segments in a balanced tree and which neighbour a new segment meets depends on
the tree's shape; that explanation has not been confirmed by tracing the
kernel. The practical answer does not depend on it: **any overlap with
differing bytes raises an evasion alert**, whichever copy wins.

## Parsers

All parsers take untrusted input and follow the same rules: check every length
before slicing, cap every buffer and count, never trust a declared size for
allocation, and have a fuzz target.

- HTTP is incremental and gives the same result however the bytes are cut. It
  accepts what tolerant servers accept and records the irregularity.
- DNS compression pointers must point strictly backwards, with a jump limit.
- TLS reassembles records into the handshake message, so a ClientHello split
  across records or segments is still read.

## Resource limits

16,384 connections (stalest half-open evicted first), 256 KiB and 512 pieces
held per direction, 64 MiB held in total, 64 KiB of each HTTP body inspected,
32 KiB of headers, idle timeouts of 30 s (half-open) and 5 min.

## One thread

No locks, and replaying a capture gives the same events every time. To scale,
hash each connection to one of N engines (both directions to the same one).
