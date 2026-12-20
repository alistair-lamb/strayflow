"""Synthetic capture for the network-behavior rules (dns-tunnel, nx-burst, admin-sweep, port-scan), plus a host doing
nothing unusual. Run from the repo root: python3 tools/make_rules_test.py test/rules.pcap
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import random, struct, sys
random.seed(7)
T0 = 1797130800.0
pk = []
def ip4(s): return bytes(int(x) for x in s.split("."))
def mac(ip): return b"\x02\x00" + ip4(ip)
def emit(ts, src, dst, proto, l4):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), random.randint(0, 65535), 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    f = mac(dst) + mac(src) + b"\x08\x00" + hdr + l4
    pk.append((ts, f))
def udp(ts, s, sp, d, dp, p): emit(ts, s, d, 17, struct.pack("!HHHH", sp, dp, 8 + len(p), 0) + p)
def tcp(ts, s, sp, d, dp, seq, ack, fl, p=b""): emit(ts, s, d, 6, struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 65535, 0, 0) + p)
def name(n): return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"
def q(qid, n, qt): return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + name(n) + struct.pack("!HH", qt, 1)
def r(qid, n, qt, rcode=0, ip=None, txt=None):
    ans, cnt = b"", 0
    if ip: ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip4(ip); cnt = 1
    if txt: ans += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 0, len(txt) + 1) + bytes([len(txt)]) + txt; cnt = 1
    return struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, cnt, 0, 0) + name(n) + struct.pack("!HH", qt, 1) + ans
GW = "192.168.50.1"
def lookup(t, c, n, qt=1, rcode=0, ip=None, txt=None):
    sp, qid = random.randint(20000, 60000), random.randint(1, 65535)
    udp(t, c, sp, GW, 53, q(qid, n, qt)); udp(t + 0.02, GW, 53, c, sp, r(qid, n, qt, rcode, ip, txt))
# 1. DNS tunnel: 40 TXT lookups of long hex names
for i in range(40):
    lookup(T0 + 10 + i * 3, "192.168.50.10", "%032x.t.exfil-test.net" % random.getrandbits(128), 16, txt=b"ok%04d" % i)
# 2. DGA: 15 made-up .com names, NXDOMAIN, then one hit
for i in range(15):
    lookup(T0 + 20 + i, "192.168.50.11", "".join(random.choice("bcdfghjklmnpqrstvwxz") for _ in range(14)) + ".com", rcode=3)
# 3. SMB to 10 inside machines
for h in range(10):
    c, s, sp = "192.168.50.12", "192.168.50.%d" % (100 + h), 50000 + h
    t = T0 + 40 + h
    tcp(t, c, sp, s, 445, 1000, 0, 0x02); tcp(t + .001, s, 445, c, sp, 5000, 1001, 0x12); tcp(t + .002, c, sp, s, 445, 1001, 5001, 0x10)
    tcp(t + .003, c, sp, s, 445, 1001, 5001, 0x18, b"\0" * 72); tcp(t + .004, s, 445, c, sp, 5001, 1073, 0x18, b"\0" * 64)
    tcp(t + .005, c, sp, s, 445, 1073, 5065, 0x11)
# 4. port scan: 60 ports on one server, mostly refused
for i in range(60):
    c, s, sp, dp = "192.168.50.13", "192.168.50.20", 41000 + i, 1 + i * 17
    tcp(T0 + 60 + i * .01, c, sp, s, dp, 1, 0, 0x02); tcp(T0 + 60.001 + i * .01, s, dp, c, sp, 0, 2, 0x14)
# 5. ordinary: a few lookups, two typos, SMB to the NAS only
for i, n in enumerate(["www.example.org", "mail.example.org", "api.example.org"]):
    lookup(T0 + 80 + i, "192.168.50.14", n, ip="198.51.100.%d" % (10 + i))
for i, n in enumerate(["gogle.com", "exmaple.org"]):
    lookup(T0 + 85 + i, "192.168.50.14", n, rcode=3)
pk.sort(key=lambda p: p[0])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, fr in pk:
        f.write(struct.pack("<IIII", int(ts), int(round((ts % 1) * 1e6)) % 1000000, len(fr), len(fr))); f.write(fr)
print(len(pk), "packets")
