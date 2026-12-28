# Limitations

## Fundamental to the design

- **Reactive, not inline.** The packet that triggers a rule has already gone to
  the server. In the live test the attacker received the server's HTTP response
  (a 404) before the block took effect. Against a single-packet exploit this
  prevents nothing; it only stops what follows.
- **Blocking by address is blunt.** Users behind one NAT share a block, and an
  attacker with many addresses moves on.
- **Encryption hides content.** For HTTPS only the ClientHello is visible.
  Encrypted ClientHello hides the server name too. There is no decryption.
- **Stopping the engine lifts every block.**

## Not handled

- HTTP/2, HTTP/3/QUIC, DoH, DoT, WebSocket framing, compressed bodies.
- IPv6 fragment reassembly (reported, not inspected). Flow blocks do not apply
  to IPv6 packets with extension headers; address blocks do.
- pcapng.
- TCP urgent data, timestamp (PAWS) checks, the receiver's actual window and
  ACK validation. A decoy that the server rejects for one of these reasons but
  this engine accepts can desynchronise it.
- Low-TTL insertion is only flagged as a TTL change, not resolved.
- Overlap behaviour of Windows, BSD or other stacks. The `linux` policy is
  exact for two competing segments and matched 738 of 800 recorded cases with
  three to seven.
- HTTP framing differs between servers. Junk before a request line that a
  particular server tolerates would leave only `tcp.payload` rules active.
- The DNS tunnel detector treats the last two labels as the base domain, which
  is wrong for suffixes such as `com.sg`.

## Detection quality

The rules and thresholds are examples. **No false positive or detection rate
has been measured**, and the engine has seen only synthetic and test traffic.
Scans slower than the window go unnoticed. Simple encodings or rewording evade
the string and regex rules.

## Performance and robustness

- One thread; one system call per captured packet (no `TPACKET_V3`, no AF_XDP).
- Live throughput and kernel-side XDP cost were not measured.
- Limits bound each connection, but worst-case total memory (all 16,384
  connections holding full parser buffers) is far above typical use and has not
  been stress tested.
- A SYN flood large enough can still cause churn in the connection table.

## What was not verified

The development machine's kernel refused `bpf()`, so every test that loads the
XDP program ran in an emulated QEMU guest (Ubuntu kernel 6.8.0). Therefore
none of these has been tried:

- a physical network card, or native XDP on any driver other than `veth`
- kernels other than 6.8 for XDP (the reassembly comparison also ran on 6.18)
- architectures other than x86-64
- live VLAN-tagged traffic (VLAN handling is tested with `BPF_PROG_TEST_RUN`)
- `-drop-fragments` on live traffic (tested with `BPF_PROG_TEST_RUN`)
- high packet rates, long-running operation, multi-queue interfaces
- the kernel tests directly on a host with `sudo make test-root` / `sudo make e2e`
- an installation following the README on a fresh VM
- building with Go versions other than 1.27

Also:

- JA3 was compared with Wireshark for three clients. JA4 was checked only
  against the specification's worked example and unit tests.
- Fuzzing was short (seconds to a minute per target), which finds shallow bugs
  only. The XDP program was not fuzzed beyond its seed inputs.
- Dependencies are Ubuntu's packaged, older versions, without `go.sum`
  verification against upstream.
