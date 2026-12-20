"""Synthetic capture for the network-behavior rules (dns-tunnel, nx-burst, admin-sweep, port-scan, kerberoast), plus a host doing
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
# 6. Kerberoasting: TGS-REQs for three service accounts, RC4 only, each spanning two TCP segments.
#    A Windows client asking for four services the normal way (AES first) shouldn't count.
def der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body
def dint(v): return der(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))
def ctx(n, body): return der(0xA0 | n, body)
def gstr(t): return der(0x1B, t.encode())
def tgs_req(service, host, etypes):
    sname = der(0x30, ctx(0, dint(2)) + ctx(1, der(0x30, gstr(service) + gstr(host))))
    body = der(0x30, ctx(0, der(0x03, b"\x00\x40\x81\x00\x10")) + ctx(2, gstr("CORP.LOCAL")) + ctx(3, sname) +
               ctx(5, der(0x18, b"20370913024805Z")) + ctx(7, dint(123456789)) + ctx(8, der(0x30, b"".join(dint(e) for e in etypes))))
    padata = ctx(3, der(0x30, der(0x30, ctx(1, dint(1)) + ctx(2, der(0x04, bytes(1200))))))
    req = der(0x6C, der(0x30, ctx(1, dint(5)) + ctx(2, dint(12)) + padata + ctx(4, body)))
    return len(req).to_bytes(4, "big") + req
DC = "192.168.50.2"
def kerberos(t, c, sp, service, host, etypes):
    m = tgs_req(service, host, etypes)
    tcp(t, c, sp, DC, 88, 1000, 0, 0x02); tcp(t + .001, DC, 88, c, sp, 9000, 1001, 0x12); tcp(t + .002, c, sp, DC, 88, 1001, 9001, 0x10)
    tcp(t + .003, c, sp, DC, 88, 1001, 9001, 0x10, m[:700]); tcp(t + .004, c, sp, DC, 88, 1701, 9001, 0x18, m[700:])
    tcp(t + .010, DC, 88, c, sp, 9001, 1001 + len(m), 0x18, bytes(1300)); tcp(t + .011, c, sp, DC, 88, 1001 + len(m), 10301, 0x11)
for i, host in enumerate(["sql1.corp.local:1433", "web01.corp.local", "backup.corp.local"]):
    kerberos(T0 + 70 + i, "192.168.50.15", 52000 + i, "MSSQLSvc" if i == 0 else "HTTP", host, [23])
for i, host in enumerate(["dc01.corp.local", "fs01.corp.local", "print.corp.local", "web01.corp.local"]):
    kerberos(T0 + 75 + i, "192.168.50.16", 53000 + i, "cifs", host, [18, 17, 23, 24, -135])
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
