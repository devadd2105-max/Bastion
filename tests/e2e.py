#!/usr/bin/env python3
"""Live end-to-end test: real kernel, real XDP, real TCP stacks.

Creates the namespaces from scripts/netns-up.sh, runs the engine on the server
side, attacks it from the client side and checks both what was reported and
what the network actually did afterwards.

Needs root, iproute2, ethtool, openssl, curl; tcpdump and tshark for the JA3
cross-check. Run `make build` first.
"""
import ctypes, json, os, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, time
from contextlib import contextmanager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "bastion")
C, S = "bst-client", "bst-server"
SERVER = "10.99.0.2"
libc = ctypes.CDLL(None, use_errno=True)
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""), flush=True)


@contextmanager
def netns(name):
    """Sockets created inside this block stay in the namespace."""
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


def in_ns(ns, *args, **kw):
    return subprocess.Popen(["ip", "netns", "exec", ns, *args], **kw)


def connect(src, port, host=SERVER, timeout=2.0):
    with netns(C):
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.bind((src, 0))
    try:
        s.connect((host, port))
    except OSError:
        s.close()
        raise
    return s


def reachable(src, port=80, host=SERVER):
    try:
        connect(src, port, host, timeout=1.5).close()
        return True
    except OSError:
        return False


def http_get(src, path, pieces=1, host=SERVER, port=80):
    """Send a request, optionally in several segments; return the status line."""
    s = connect(src, port, host)
    req = f"GET {path} HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n".encode()
    step = -(-len(req) // pieces)
    try:
        for i in range(0, len(req), step):
            s.send(req[i:i + step])
            time.sleep(0.02)
        return s.recv(100).split(b"\r\n")[0].decode()
    except OSError:
        return ""
    finally:
        s.close()


class Engine:
    def __init__(self, log, *flags):
        self.log = log
        self.out = open(log, "w")
        self.err = open(log + ".err", "w")
        self.proc = in_ns(S, BIN, "run", "-iface", "bst-s", "-json", "-obj",
                          os.path.join(ROOT, "build", "xdp_filter.o"), *flags,
                          stdout=self.out, stderr=self.err, cwd=ROOT)
        deadline = time.time() + 30
        while "protecting" not in open(log + ".err").read():
            if self.proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("engine did not start: " + open(log + ".err").read())
            time.sleep(0.1)
        time.sleep(1.0)  # let the link and neighbour tables settle

    def events(self, src=None):
        time.sleep(0.6)
        evs = [json.loads(line) for line in open(self.log) if line.endswith("}\n")]
        return [e for e in evs if src is None or e["src"] == src or e["src"].startswith((src + ":", f"[{src}]:"))]

    def has(self, src, rule=None, action=None, text=""):
        return any((rule is None or e.get("rule_id") == rule) and
                   (action is None or e["action"] == action) and text in e["message"]
                   for e in self.events(src))

    def stop(self):
        self.proc.send_signal(signal.SIGINT)
        self.proc.wait(timeout=20)
        return open(self.log + ".err").read()


def dns_query(name, qid=1):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\x01\0\x01"


def send_udp(src, payload):
    with netns(C):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    s.sendto(payload, (SERVER, 53))
    s.close()


def servers(tmp):
    """HTTP (v4 and v6), TLS and two plain TCP sinks on the protected host."""
    open(os.path.join(tmp, "index.html"), "w").write("<p>hello</p>\n")
    # A throwaway certificate, made now and deleted with the directory.
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=shop.test", "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem"],
                   check=True, capture_output=True)
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp)
    procs = [
        in_ns(S, sys.executable, "-m", "http.server", "80", "--bind", SERVER, **quiet),
        in_ns(S, sys.executable, "-m", "http.server", "8081", "--bind", "fd00:99::2", **quiet),
        # Threaded, so a client whose connection gets black-holed half way
        # through a handshake cannot stall everyone else.
        in_ns(S, sys.executable, "-c",
              "import http.server,ssl\n"
              "class H(http.server.SimpleHTTPRequestHandler):\n"
              " timeout=10\n"
              "s=http.server.ThreadingHTTPServer(('10.99.0.2',443),H)\n"
              "x=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain('cert.pem','key.pem')\n"
              "s.socket=x.wrap_socket(s.socket,server_side=True,do_handshake_on_connect=False)\n"
              "s.serve_forever()\n", **quiet),
        in_ns(S, sys.executable, "-c",
              "import socket,threading\n"
              "def serve(p):\n"
              " l=socket.create_server(('10.99.0.2',p))\n"
              " while True:\n"
              "  c,_=l.accept(); threading.Thread(target=lambda c=c: [None for _ in iter(lambda:c.recv(4096),b'')],daemon=True).start()\n"
              "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('10.99.0.2',53))\n"
              "threading.Thread(target=serve,args=(9000,),daemon=True).start()\n"
              "serve(9001)\n", **quiet),
    ]
    # Wait until each one answers; an emulated VM starts them slowly.
    for host, port in ((SERVER, 80), ("fd00:99::2", 8081), (SERVER, 443), (SERVER, 9000), (SERVER, 9001)):
        src = "fd00:99::1" if ":" in host else "10.99.0.1"
        deadline = time.time() + 60
        while not reachable(src, port, host):
            if time.time() > deadline:
                raise RuntimeError(f"server {host}:{port} did not start")
            time.sleep(0.3)
    return procs


def tls_get(src, sni):
    raw = connect(src, 443)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    try:
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            s.send(b"GET / HTTP/1.0\r\n\r\n")
            return bool(s.recv(100))
    except OSError:
        return False


def ja3_crosscheck(engine, tmp):
    """Compare our JA3 with Wireshark's for three unrelated TLS clients."""
    if not (shutil.which("tcpdump") and shutil.which("tshark")):
        print("SKIP  JA3 cross-check (tcpdump/tshark not installed)")
        return
    cap = os.path.join(tmp, "tls.pcap")
    dump = in_ns(S, "tcpdump", "-i", "bst-s", "-U", "-Z", "root", "-w", cap,
                 "tcp port 443 and src host 10.99.0.105", stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    tls_get("10.99.0.105", "shop.test")
    in_ns(C, "curl", "-sk", "--interface", "10.99.0.105", "-m", "5", "-o", "/dev/null",
          "--resolve", f"shop.test:443:{SERVER}", "https://shop.test/").wait(timeout=20)
    in_ns(C, "openssl", "s_client", "-connect", f"{SERVER}:443", "-bind", "10.99.0.105:0",
          "-servername", "shop.test", "-tls1_2", stdin=subprocess.DEVNULL,
          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).wait(timeout=20)
    time.sleep(1.5)
    dump.send_signal(signal.SIGINT)
    dump.wait()
    out = subprocess.run(["tshark", "-r", cap, "-Y", "tls.handshake.type==1", "-T", "fields",
                          "-e", "tcp.srcport", "-e", "tls.handshake.ja3"],
                         capture_output=True, text=True, check=True).stdout
    theirs = dict(line.split("\t") for line in out.split("\n") if line)
    ours = {}
    for e in engine.events("10.99.0.105"):
        if e["kind"] == "tls":
            port = e["src"].rsplit(":", 1)[1]
            ours[port] = dict(p.split("=", 1) for p in e["message"].split()[1:])
    same = [p for p in theirs if p in ours and ours[p]["ja3"] == theirs[p]]
    check("JA3 equals Wireshark's for python-ssl, curl and openssl",
          len(theirs) == 3 and len(same) == 3, f"{len(same)}/{len(theirs)} identical")
    for port in same:
        print(f"      ja3={ours[port]['ja3']} ja4={ours[port]['ja4']}")


def scenarios(tmp):
    rules = os.path.join(tmp, "e2e.rules")
    shutil.copy(os.path.join(ROOT, "rules", "default.rules"), rules)
    with open(rules, "a") as f:
        f.write('blockflow id=9001 msg="flow test" when tcp.payload contains "BASTION-TEST-FLOW"\n')
    engine = Engine(os.path.join(tmp, "events.jsonl"), "-rules", rules, "-tls-log")

    status = http_get("10.99.0.101", "/index.html")
    check("ordinary request is served", "200" in status, status)
    check("ordinary request raises nothing", not engine.events("10.99.0.101"))

    first = http_get("10.99.0.102", "/static/../../etc/passwd", pieces=6)
    check("traversal split over 6 segments is detected", engine.has("10.99.0.102", 1001, "blocked-ip"))
    check("attacker can no longer connect", not reachable("10.99.0.102"))
    check("other clients are unaffected", reachable("10.99.0.101"))
    print(f"      note: reactive design; the attacking request itself got: {first or 'no response'!r}")

    s = connect("10.99.0.103", 9000)
    for chunk in (b"xxBASTION-TE", b"ST-MAL", b"WARExx"):
        s.send(chunk)
        time.sleep(0.05)
    s.close()
    check("marker split across segments on a raw TCP port", engine.has("10.99.0.103", 2001, "blocked-ip"))
    check("that source is blocked", not reachable("10.99.0.103", 9000))

    s = connect("10.99.0.109", 9000)
    s.send(b"BASTION-TEST-FLOW")
    check("blockflow rule fires", engine.has("10.99.0.109", 9001, "blocked-flow"))
    s.send(b"more data that the filter should eat")
    time.sleep(0.8)
    with netns(C):
        pending = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)[2]  # tcpi_retransmits
    check("that one connection is black-holed", pending > 0, f"retransmits={pending}")
    check("the same source may still open others", reachable("10.99.0.109", 9001))
    s.close()

    check("ordinary TLS works", tls_get("10.99.0.105", "shop.test"))
    tls_get("10.99.0.104", "c2.bad.test")
    check("listed TLS server name is detected", engine.has("10.99.0.104", 4001, "blocked-ip"))
    check("that source is blocked", not reachable("10.99.0.104", 443))
    ja3_crosscheck(engine, tmp)

    send_udp("10.99.0.106", dns_query("c2.bad.test"))
    check("listed DNS name alerts", engine.has("10.99.0.106", 3001, "alerted"))
    for i in range(40):
        send_udp("10.99.0.107", dns_query(f"{os.urandom(16).hex()}.exfil.test", i))
        time.sleep(0.01)
    check("DNS tunnelling pattern is flagged", engine.has("10.99.0.107", text="dns-tunnel"))

    for port in range(2000, 2040):
        reachable("10.99.0.108", port)
    check("port scan is flagged", engine.has("10.99.0.108", text="port-scan"))

    check("IPv6 request is served", "200" in http_get("fd00:99::1", "/index.html", host="fd00:99::2", port=8081))
    http_get("fd00:99::1", "/a/%252e%252e/%252e%252e/etc/shadow", host="fd00:99::2", port=8081)
    check("double-encoded traversal over IPv6 is detected", engine.has("fd00:99::1", 1001, "blocked-ip"))
    check("IPv6 attacker is blocked", not reachable("fd00:99::1", 8081, "fd00:99::2"))

    link = subprocess.run(["ip", "-n", S, "link", "show", "bst-s"], capture_output=True, text=True).stdout
    check("XDP program is attached while running", "prog/xdp" in link)
    summary = engine.stop().strip().split("\n")[-1]
    stats = dict(kv.split("=") for kv in summary.replace(";", "").split()[2:] if "=" in kv)
    check("kernel dropped packets by address and by flow",
          int(stats["drop_ip"]) > 0 and int(stats["drop_flow"]) > 0, summary)
    check("capture lost no frames", stats["lost"] == "0")
    link = subprocess.run(["ip", "-n", S, "link", "show", "bst-s"], capture_output=True, text=True).stdout
    check("XDP program is gone after exit", "prog/xdp" not in link)
    check("a stopped engine leaves nothing blocked", reachable("10.99.0.102"))
    shutil.copy(engine.log, os.path.join(ROOT, "build", "e2e-events.jsonl"))


def expiry_and_allow(tmp):
    engine = Engine(os.path.join(tmp, "ttl.jsonl"), "-block-ttl", "4s", "-allow", "10.99.0.111/32")
    http_get("10.99.0.110", "/../x")
    time.sleep(0.5)
    check("block applies", not reachable("10.99.0.110"))
    time.sleep(4)
    check("block expires by itself", reachable("10.99.0.110"))
    http_get("10.99.0.111", "/../x")
    check("allow-listed source is never blocked",
          engine.has("10.99.0.111", 1001, "block-suppressed") and reachable("10.99.0.111"))
    engine.stop()


def generic_mode(tmp):
    engine = Engine(os.path.join(tmp, "generic.jsonl"), "-generic")
    http_get("10.99.0.112", "/../x")
    time.sleep(0.5)
    check("generic (driver-independent) XDP mode also blocks",
          not reachable("10.99.0.112") and reachable("10.99.0.101"))
    engine.stop()


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    guard = subprocess.run([BIN, "run", "-iface", "lo"], capture_output=True, text=True, cwd=ROOT)
    check("refuses to filter the initial network namespace",
          guard.returncode != 0 and "refusing" in guard.stderr)
    tmp = tempfile.mkdtemp(prefix="bastion-e2e-")
    procs = []
    try:
        subprocess.run([os.path.join(ROOT, "scripts", "netns-up.sh")], check=True)
        procs = servers(tmp)
        scenarios(tmp)
        expiry_and_allow(tmp)
        generic_mode(tmp)
    finally:
        for p in procs:
            p.kill()
        subprocess.run([os.path.join(ROOT, "scripts", "netns-down.sh")])
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} live checks passed")
    sys.exit(0 if results and all(results) else 1)


if __name__ == "__main__":
    main()
