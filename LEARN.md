# Learning Bastion

A walk through the project for someone who knows Python. Read the code next to
it, in this order.

## 0. The idea in one paragraph

A firewall decides from addresses and ports. An IPS reads what is being said.
To do that it has to rebuild conversations from packets exactly as the victim's
computer will, understand the protocol, decide, and enforce. Each step is one
folder here.

## Go for Python readers

| Go | Python |
|---|---|
| `type Stream struct {...}` | a class with only attributes |
| `func (s *Stream) Insert(...)` | a method; `s` is `self` |
| `[]byte` | `bytearray` / `memoryview` |
| `b[2:4]` | a slice, but it **shares** memory with `b` |
| `map[string]int` | `dict` |
| `x, err := f(); if err != nil` | exceptions, but returned as values |
| `_test.go`, `func TestX` | `pytest` files and `test_x` |

The sharing of slice memory matters: the capture buffer is reused for the next
packet, so anything kept must be copied (`append([]byte(nil), b...)`).

## 1. Packets: `internal/packet`

A frame is nested headers: Ethernet (14 bytes), IP (20 or more), TCP (20 or
more), then data. `decodeIPv4` reads fields at fixed offsets.

Two details to know:

- Short Ethernet frames are padded. Trusting the frame length instead of the IP
  total length would feed padding into the stream.
- A checksum error means the receiver will discard the packet, so the engine
  must too.

## 2. Streams: `internal/reassembly/stream.go`

TCP numbers every byte. Packets can arrive late, twice or overlapping. The
stream holds out-of-order pieces until the gap before them is filled.

Work this example on paper. The first data byte is number 1000:

1. segment at 1004: `/etc/passwd` (held: 1000-1003 are missing)
2. segment at 1000: `GET ` (gap filled, everything is delivered)

Result: `GET /etc/passwd`. Neither packet alone contains a request.

Now the attack: two segments both at 1004, saying different things. Only one
reaches the application. If the sensor keeps the other, it is blind. Run
`build/bastion replay samples/overlap-evasion.pcap`, then again with
`-overlap first`, and explain the difference.

`int32(seq - s.nextSeq)` is how wrap-around works: sequence numbers are 32-bit
and roll over to 0, and the signed difference stays correct.

## 3. Connections: `internal/engine/flow.go`

`flowKey` sorts the two endpoints so both directions find the same entry. The
handshake is followed to learn who is client, where each side's numbering
starts, and whether the client's address is real.

A forged RST is a trick to make the sensor forget a connection that the server
keeps. So a RST is believed only at exactly the expected sequence number.

## 4. Parsers

Read `dnsparse`, then `tlsparse`, then `httpparse`.

- DNS compresses repeated names with pointers. A pointer to itself would loop
  for ever; `readName` only follows pointers that go backwards.
- TLS is length-prefixed all the way down. The `reader` type fails safely, so
  one check covers many reads.
- HTTP is a state machine because data arrives in arbitrary pieces.
  `TestChunkingIndependence` proves the pieces do not matter.

**Request smuggling:** if one server believes `Content-Length` and the next
believes `Transfer-Encoding: chunked`, they disagree about where a request ends,
and the leftover bytes become a hidden second request.

## 5. Fingerprints: `internal/fingerprint`

A ClientHello lists what a TLS library supports, in its own order. JA3 joins
those numbers and takes MD5. JA4 sorts the lists first, because browsers began
shuffling extension order, and keeps the result partly readable:
`t13d0306h2` = TCP, TLS 1.3, has a server name, 3 ciphers, 6 extensions, `h2`.

GREASE values are random placeholders clients add to keep servers tolerant;
both methods ignore them.

## 6. Rules and behaviour

`rules` turns a text line into conditions. `anomaly` counts things per source
over 10 seconds. It is thresholds, not machine learning, and you should say so.

Entropy measures how unpredictable text is: `aaaaaaaa` is 0 bits per
character, random hex is close to 4. Data smuggled in DNS names looks random.

## 7. The kernel: `bpf/xdp_filter.c` and `internal/xdp`

XDP runs for each arriving packet before the kernel allocates anything for it.
eBPF is loaded at run time, after the **verifier** proves it cannot read out of
bounds or loop for ever. That is why every header access follows a
`> data_end` check.

Maps are key-value stores shared with userspace: Go writes "this address,
until this time", C looks it up.

## Exercises

1. Add a rule that alerts on `TRACE` requests. Replay a capture that triggers it.
2. Add a `dns.qname` regex rule and a test for it.
3. Add a counter for VLAN packets to the XDP program.
4. Make `anomaly` detect one source contacting many hosts.
5. Harder: capture with `TPACKET_V3` and measure the difference.
6. Harder: find why some overlap cases differ from the kernel.

## Likely interview questions

**What is the difference between an IDS and an IPS? Which is yours?**
An IDS reports, an IPS blocks. Mine blocks, but reactively: it reads a copy, so
the triggering packet still arrives. Inline prevention would need AF_XDP or
NFQUEUE, at the cost of latency and of the network depending on the engine.

**Why eBPF and not iptables?**
XDP acts before the kernel builds a packet structure, so dropping is cheap, and
I can define my own maps and logic. For a few addresses nftables would be
perfectly good, and I did not benchmark the two.

**What does the verifier do?**
It checks every path through the program before loading: memory accesses in
bounds, loops bounded, limited size.

**Why is TCP reassembly security-relevant?**
The sensor and the server must see the same bytes. Splitting, reordering,
overlapping, bad checksums and forged resets all try to make them differ.

**How do you know your reassembly is right?**
Property tests (random cuts and orders must give the original), fuzzing, and a
comparison with real kernels: exact for two-segment overlaps, 738 of 800 for
more. I alert on every conflicting overlap so the misses are still visible.

**How could an attacker abuse the blocking?**
Forge a victim's address. So TCP blocks need a completed handshake, UDP does
not block by default, and there is an allow list.

**How would you evade it?**
Use HTTPS or HTTP/2, spread a scan slowly, encode payloads in ways the rules
miss, rotate addresses, or finish the attack in the first packet.

**What happens if it crashes?**
It fails open: the XDP program detaches. That is a deliberate trade-off.

**What is JA4 and what are its limits?**
A fingerprint of the ClientHello. It identifies a TLS stack, not a person, and
can be imitated. Only the TLS client part is BSD licensed; the rest of JA4+ has
a different licence, which is why I implemented only that part.

**How fast is it?**
The userspace engine handles a few hundred thousand packets a second on one
thread with frames already in memory. I have not measured live or kernel
throughput, and I would not quote a line rate.

**What was the hardest part?** and **What would you change?**
Answer these from your own experience after you have changed the code. Before
an interview, do at least three exercises and be able to redraw the diagram in
the README from memory.

**Did you write it all yourself?**
Be straightforward about how it was built and what help you had, then show what
you understand and what you have changed. That survives follow-up questions;
claiming more does not.
