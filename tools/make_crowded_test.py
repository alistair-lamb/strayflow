"""Synthetic crowded capture for the Sankey pager: an office's worth of hosts reaching hundreds of sites (with DNS, so
they have names), a beacon with no DNS lookup, 50 machines on one file server, and a port scan. Nothing in it is real.
Run from the repo root: python3 tools/make_crowded_test.py crowded.pcap
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import random, struct, sys
random.seed(11)
T0 = 1797130800.0
pk = []
def ip4(s): return bytes(int(x) for x in s.split("."))
def mac(ip): return b"\x02\x00" + ip4(ip)
def emit(ts, src, dst, proto, l4):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), random.randint(0, 65535), 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    pk.append((ts, mac(dst) + mac(src) + b"\x08\x00" + hdr + l4))
def udp(ts, s, sp, d, dp, p): emit(ts, s, d, 17, struct.pack("!HHHH", sp, dp, 8 + len(p), 0) + p)
def tcp(ts, s, sp, d, dp, seq, ack, fl, p=b""): emit(ts, s, d, 6, struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 65535, 0, 0) + p)
def name(n): return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"
def lookup(t, c, n, ip):
    sp, qid = random.randint(20000, 60000), random.randint(1, 65535)
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + name(n) + struct.pack("!HH", 1, 1)
    a = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + name(n) + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ip4(ip)
    udp(t, c, sp, "192.168.1.1", 53, q); udp(t + 0.01, "192.168.1.1", 53, c, sp, a)
def hello(host):   # a minimal TLS 1.3 ClientHello naming the site
    sni = host.encode()
    ext = struct.pack("!HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni + struct.pack("!HHB2s", 43, 3, 2, b"\x03\x04")
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
def session(t, c, s, dp, up, down, first=None):
    sp = random.randint(30000, 65000); a, b = random.getrandbits(31), random.getrandbits(31)
    tcp(t, c, sp, s, dp, a, 0, 0x02); tcp(t + .02, s, dp, c, sp, b, a + 1, 0x12); tcp(t + .03, c, sp, s, dp, a + 1, b + 1, 0x10)
    first = first or bytes(up); up = len(first)
    tcp(t + .04, c, sp, s, dp, a + 1, b + 1, 0x18, first); tcp(t + .09, s, dp, c, sp, b + 1, a + 1 + up, 0x18, bytes(down))
    tcp(t + .2, c, sp, s, dp, a + 1 + up, b + 1 + down, 0x11); tcp(t + .21, s, dp, c, sp, b + 1 + down, a + 2 + up, 0x11)

words = "alpha bravo cedar delta ember fable grove harbor indigo juniper kepler lumen maple nova orbit pixel quartz river summit tango umber vertex willow xenon yonder zephyr".split()
sites = []
for i in range(600):
    sites.append(("%s-%s%d.example" % (random.choice(words), random.choice(words), i), "198.51.%d.%d" % (100 + i // 250, 1 + i % 250)))
hosts = ["192.168.1.%d" % i for i in range(20, 45)]
# 1. everyone browsing: a lookup, then a session or a few
for h in hosts:
    for n, ip in random.sample(sites, random.randint(15, 90)):
        t = T0 + random.uniform(0, 3000)
        lookup(t, h, n, ip)
        for k in range(random.randint(1, 3)):
            session(t + 0.05 + k * random.uniform(1, 40), h, ip, 443, 0, random.randint(500, 1400), hello(n))
# 2. a beacon to an address nobody looked up, every 60 s
for i in range(40):
    session(T0 + 30 + i * 60 + random.uniform(-0.3, 0.3), "192.168.1.23", "203.0.113.66", 8443, 310, 120)
# 3. fifty machines on one file server
for i in range(50):
    session(T0 + random.uniform(0, 3000), "192.168.2.%d" % (10 + i), "192.168.1.10", 445, 900, 1400)
# 4. a port scan of the printer
for p in range(1, 70):
    tcp(T0 + 2000 + p * 0.01, "192.168.1.31", 40000 + p, "192.168.1.250", p, 1000, 0, 0x02)
    tcp(T0 + 2000 + p * 0.01 + .001, "192.168.1.250", p, "192.168.1.31", 40000 + p, 0, 1001, 0x14)
pk.sort(key=lambda x: x[0])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, fr in pk:
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr)
print(len(pk), "packets")
