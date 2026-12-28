#!/usr/bin/env python3
"""Ask a real Linux kernel what it does with overlapping TCP segments.

Builds two private network namespaces joined by a veth pair. A hand-made TCP
client sends contradictory segments behind a one-byte hole, fills the hole, and
the script records which bytes the server's application actually received.
Each segment uses its own letter, so the output shows which one won each byte.

The results are written as JSON. Recordings placed in
internal/reassembly/testdata/ are replayed by TestAgainstLinuxKernel.

Needs root and nftables. Touches only the namespaces it creates.

    sudo python3 tests/differential.py --pairs --out /tmp/pairs.json
    sudo python3 tests/differential.py --out /tmp/many.json
"""
import argparse, ctypes, json, os, platform, random, socket, struct, subprocess, time
from contextlib import contextmanager

NS_C, NS_S = "bst-diff-c", "bst-diff-s"
C_IP, S_IP, PORT = "10.98.0.1", "10.98.0.2", 9000
libc = ctypes.CDLL(None, use_errno=True)


def sh(*args, **kw):
    subprocess.run(args, check=True, **kw)


@contextmanager
def netns(name):
    """Sockets created inside this block belong to the namespace for life."""
    old = os.open("/proc/self/ns/net", os.O_RDONLY)
    new = os.open(f"/var/run/netns/{name}", os.O_RDONLY)
    try:
        if libc.setns(new, 0x40000000) != 0:
            raise OSError(ctypes.get_errno(), "setns")
        yield
    finally:
        libc.setns(old, 0x40000000)
        os.close(old)
        os.close(new)


def setup():
    teardown()
    sh("ip", "netns", "add", NS_C)
    sh("ip", "netns", "add", NS_S)
    sh("ip", "link", "add", "bstd-c", "netns", NS_C, "type", "veth",
       "peer", "name", "bstd-s", "netns", NS_S)
    for ns, dev, ip in ((NS_C, "bstd-c", C_IP), (NS_S, "bstd-s", S_IP)):
        sh("ip", "-n", ns, "addr", "add", ip + "/24", "dev", dev)
        sh("ip", "-n", ns, "link", "set", dev, "up")
    # The client kernel knows nothing about our hand-made connections and
    # would reset them, so discard its RSTs.
    rules = """table inet bst {
        chain out {
            type filter hook output priority 0;
            tcp flags & rst == rst drop
        }
    }
    """
    sh("ip", "netns", "exec", NS_C, "nft", "-f", "-", input=rules.encode())


def teardown():
    for ns in (NS_C, NS_S):
        subprocess.run(["ip", "netns", "del", ns], stderr=subprocess.DEVNULL)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def segment(sport, seq, ack, flags, payload=b""):
    head = struct.pack("!HHIIBBHHH", sport, PORT, seq & 0xFFFFFFFF, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(C_IP) + socket.inet_aton(S_IP) + struct.pack("!BBH", 0, 6, len(head + payload))
    return head[:16] + struct.pack("!H", checksum(pseudo + head + payload)) + head[18:] + payload


def run_case(raw, listener, sport, case):
    isn = random.randrange(1, 2**31)
    raw.sendto(segment(sport, isn, 0, 0x02), (S_IP, 0))
    deadline = time.time() + 3
    while True:
        if time.time() > deadline:
            raise TimeoutError("no SYN-ACK")
        pkt = raw.recv(2048)
        ihl = (pkt[0] & 15) * 4
        src, dst, sseq, sack = struct.unpack("!HHII", pkt[ihl:ihl + 12])
        if src == PORT and dst == sport and pkt[ihl + 13] & 0x12 == 0x12:
            break
    ack = (sseq + 1) & 0xFFFFFFFF
    raw.sendto(segment(sport, isn + 1, ack, 0x10), (S_IP, 0))
    conn, _ = listener.accept()
    conn.settimeout(3)
    for off, data in case["segments"]:
        raw.sendto(segment(sport, isn + 1 + off, ack, 0x18, data.encode()), (S_IP, 0))
    want = max(off + len(d) for off, d in case["segments"])
    got = b""
    while len(got) < want:
        chunk = conn.recv(4096)
        if not chunk:
            break
        got += chunk
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()
    return got.decode()


def make_case(rng, pairs=False):
    """Random segments that leave offset 0 missing, then one that fills it."""
    while True:
        segs = []
        for i in range(2 if pairs else rng.randint(3, 7)):
            off, n = rng.randint(1, 18), rng.randint(1, 10)
            segs.append([off, chr(ord("A") + i) * n])
        covered = {i for off, d in segs for i in range(off, off + len(d))}
        if covered == set(range(1, max(covered) + 1)):
            break
    # Usually just the missing byte; sometimes a longer in-order segment.
    segs.append([0, "z" * (1 if rng.random() < 0.7 else rng.randint(2, 8))])
    return {"segments": segs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=600)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--pairs", action="store_true",
                    help="exactly two competing segments per case")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    try:
        setup()
        with netns(NS_S):
            listener = socket.socket()
            listener.bind((S_IP, PORT))
            listener.listen(8)
            listener.settimeout(3)
        with netns(NS_C):
            raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            raw.settimeout(3)
        time.sleep(0.5)
        cases = []
        for i in range(args.cases):
            case = make_case(rng, args.pairs)
            case["received"] = run_case(raw, listener, 20000 + i, case)
            cases.append(case)
        raw.close()
        listener.close()
    finally:
        teardown()
    with open(args.out, "w") as f:
        json.dump({"kernel": platform.release(), "pairs": args.pairs, "cases": cases}, f, separators=(",", ":"))
        f.write("\n")
    print(f"recorded {len(cases)} cases from Linux {platform.release()}")


if __name__ == "__main__":
    main()
