#!/usr/bin/env python3
"""
Generate strayflow's synthetic demo capture.

A 20-minute evening on a small home network: streaming, browsing, a video call,
an upload-heavy camera, background chatter, and one workstation beaconing to a
raw IP every ~60 s before pushing a few megabytes out over the same channel.

All remote servers use RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) apart from the public DNS/NTP-style resolvers.
Large data segments are written truncated (headers only, original length kept),
the way a snaplen-limited capture stores them, so the file stays small.

Usage: python3 tools/make_demo.py demo/demo.pcap [demo/demo.pcapng]
"""
import random
import struct
import sys

random.seed(1312)

T0 = 1797130800.0          # 2026-12-13 03:00:00 UTC
DURATION = 1200.0
SNAP = 96                  # bytes kept for bulk data segments
GW_MAC = bytes.fromhex("b8f853aa1001")

packets = []               # (ts, frame_bytes, orig_len)


# ---------------------------------------------------------------- frames
def mac_for(ip):
    if ip.startswith("192.168.1."):
        last = int(ip.split(".")[-1])
        return bytes([0x3c, 0x22, 0xfb, 0x10, 0x00, last])
    return GW_MAC


def ip4(s):
    return bytes(int(x) for x in s.split("."))


def eth(src, dst, payload):
    if dst.startswith("239.") or dst.startswith("224."):
        o = ip4(dst)
        dmac = bytes([0x01, 0x00, 0x5E, o[1] & 0x7F, o[2], o[3]])
    elif dst.endswith(".255"):
        dmac = b"\xff" * 6
    else:
        dmac = mac_for(dst)
    return dmac + mac_for(src) + b"\x08\x00" + payload


def ipv4(src, dst, proto, l4, total_l4_len=None):
    tl = 20 + (total_l4_len if total_l4_len is not None else len(l4))
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tl, random.randint(0, 65535), 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    return hdr + l4


def emit(ts, src, dst, proto, l4, payload_len_extra=0):
    """l4 holds header (+ any payload kept); payload_len_extra is payload that was 'on the wire' but not captured."""
    frame = eth(src, dst, ipv4(src, dst, proto, l4, len(l4) + payload_len_extra))
    orig = len(frame) + payload_len_extra
    packets.append((ts, frame, orig))


def tcp_hdr(sp, dp, seq, ack, flags):
    return struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, 0, 0)


def udp_pkt(ts, src, sp, dst, dp, payload, wire_len=None):
    wire_len = wire_len if wire_len is not None else len(payload)
    kept = payload if wire_len == len(payload) else payload[: max(0, SNAP - 42)]
    hdr = struct.pack("!HHHH", sp, dp, 8 + wire_len, 0)
    emit(ts, src, dst, 17, hdr + kept, wire_len - len(kept))


# ------------------------------------------------------------ app payloads
def client_hello(sni=None, alpn=("h2", "http/1.1")):
    exts = b""
    if sni:
        name = sni.encode()
        sn = b"\x00" + struct.pack("!H", len(name)) + name
        exts += struct.pack("!HH", 0, len(sn) + 2) + struct.pack("!H", len(sn)) + sn
    if alpn:
        lst = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
        exts += struct.pack("!HH", 16, len(lst) + 2) + struct.pack("!H", len(lst)) + lst
    exts += struct.pack("!HH", 43, 3) + b"\x02\x03\x04"           # supported_versions: TLS1.3
    exts += struct.pack("!HH", 10, 4) + b"\x00\x02\x00\x1d"       # groups: x25519
    suites = b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f"
    body = b"\x03\x03" + bytes(random.getrandbits(8) for _ in range(32))
    body += b"\x20" + bytes(random.getrandbits(8) for _ in range(32))
    body += struct.pack("!H", len(suites)) + suites + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def http_request(method, host, uri, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    return (f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n").encode()


def dns_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def dns_query(qid, name, qtype=1):
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(qid, name, ips, cname=None, rcode=0):
    answers = b""
    count = 0
    if cname:
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(dns_name(cname))) + dns_name(cname)
        count += 1
    for ip in ips:
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + ip4(ip)
        count += 1
    flags = 0x8180 | rcode
    return struct.pack("!HHHHHH", qid, flags, 1, count, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1) + answers


# ---------------------------------------------------------------- sessions
_eph = {}


def eph(client):
    _eph[client] = _eph.get(client, random.randint(49152, 52000)) + random.randint(1, 7)
    if _eph[client] > 65000:
        _eph[client] = 49152
    return _eph[client]


_dns_cache = {}
RESOLVER = {"default": "1.1.1.1", "192.168.1.49": "8.8.8.8", "192.168.1.37": "8.8.8.8"}


def resolve(t, client, name, ip, cname=None):
    """Emit a DNS lookup unless this client looked the name up in the last 5 minutes."""
    key = (client, name)
    if key in _dns_cache and t - _dns_cache[key] < 300:
        return t
    _dns_cache[key] = t
    res = RESOLVER.get(client, RESOLVER["default"])
    qid = random.randint(0, 65535)
    sp = eph(client)
    udp_pkt(t, client, sp, res, 53, dns_query(qid, name))
    rt = t + random.uniform(0.008, 0.035)
    udp_pkt(rt, res, 53, client, sp, dns_response(qid, name, [ip], cname))
    return rt + 0.001


def tcp_session(t, client, server, dport, up, down, dur, first=None, chunk=60000, rst=False, cport=None):
    """One TCP connection. `first` is the client's first payload (ClientHello / HTTP request)."""
    cp = cport or eph(client)
    cs, ss = random.getrandbits(32), random.getrandbits(32)
    rtt = random.uniform(0.012, 0.06)
    emit(t, client, server, 6, tcp_hdr(cp, dport, cs, 0, 0x02))
    emit(t + rtt / 2, server, client, 6, tcp_hdr(dport, cp, ss, cs + 1, 0x12))
    t += rtt
    emit(t, client, server, 6, tcp_hdr(cp, dport, cs + 1, ss + 1, 0x10))
    if first:
        emit(t + 0.0005, client, server, 6, tcp_hdr(cp, dport, cs + 1, ss + 1, 0x18) + first)
        up = max(0, up - len(first))
    # spread remaining payload over the session
    events = []
    n_down = max(1, -(-down // chunk)) if down else 0
    n_up = max(1, -(-up // chunk)) if up else 0
    for i in range(n_down):
        events.append((t + rtt + dur * (i + random.random() * 0.8) / max(1, n_down), 1, down // n_down))
    for i in range(n_up):
        events.append((t + rtt + dur * (i + random.random() * 0.8) / max(1, n_up), 0, up // n_up))
    events.sort()
    acks = 0
    for ts, d, size in events:
        if d == 1:
            kept = SNAP - 54
            emit(ts, server, client, 6, tcp_hdr(dport, cp, ss, cs, 0x18) + bytes(kept), max(0, size - kept))
            acks += 1
            if acks % 4 == 0:
                emit(ts + 0.0004, client, server, 6, tcp_hdr(cp, dport, cs, ss, 0x10))
        else:
            kept = SNAP - 54
            emit(ts, client, server, 6, tcp_hdr(cp, dport, cs, ss, 0x18) + bytes(kept), max(0, size - kept))
            emit(ts + rtt, server, client, 6, tcp_hdr(dport, cp, ss, cs, 0x10))
    end = t + rtt + dur
    if rst:
        emit(end, client, server, 6, tcp_hdr(cp, dport, cs, ss, 0x14))
    else:
        emit(end, client, server, 6, tcp_hdr(cp, dport, cs, ss, 0x11))
        emit(end + rtt / 2, server, client, 6, tcp_hdr(dport, cp, ss, cs + 1, 0x11))
        emit(end + rtt, client, server, 6, tcp_hdr(cp, dport, cs + 1, ss + 1, 0x10))
    return end + rtt


def https(t, client, name, ip, up, down, dur, cname=None, alpn=("h2", "http/1.1"), port=443):
    t = resolve(t, client, name, ip, cname)
    return tcp_session(t, client, ip, port, up, down, dur, first=client_hello(name, alpn))


def http(t, client, name, ip, method, uri, up, down, dur, ua=None):
    t = resolve(t, client, name, ip)
    req = http_request(method, name, uri, ua) if ua else http_request(method, name, uri)
    return tcp_session(t, client, ip, 80, up, down, dur, first=req)


def rand_t(a=0.0, b=DURATION):
    return T0 + random.uniform(a, b)


# ================================================================ the evening
DESKTOP, LAPTOP, TV, PHONE, CAMERA, WORK, PRINTER, SPEAKER = (
    "192.168.1.42", "192.168.1.40", "192.168.1.49", "192.168.1.37",
    "192.168.1.195", "192.168.1.23", "192.168.1.34", "192.168.1.33",
)

# --- desktop: long video stream + dev browsing
t = T0 + 4
https(t, DESKTOP, "www.youtube.com", "198.51.100.20", 180_000, 2_400_000, 1180)
t = T0 + 9
for i in range(24):  # video segments, ~50 s apart
    https(t, DESKTOP, "rr4---sn-a5mekn7s.googlevideo.com", "198.51.100.21", 9_000, random.randint(2_000_000, 3_200_000),
          random.uniform(6, 14), cname="rr4.sn-a5mekn7s.googlevideo.com")
    t += random.uniform(42, 56)
for _ in range(14):
    https(rand_t(), DESKTOP, "github.com", "192.0.2.30", random.randint(6_000, 30_000), random.randint(60_000, 400_000), random.uniform(1, 8))
for _ in range(9):
    https(rand_t(), DESKTOP, "api.github.com", "192.0.2.31", random.randint(3_000, 9_000), random.randint(8_000, 60_000), random.uniform(0.4, 3))
https(T0 + 30, DESKTOP, "wss-primary.slack.com", "192.0.2.40", 260_000, 900_000, 1150)

# --- laptop: video call, mail, a windows update over plain HTTP
https(T0 + 300, LAPTOP, "us05web.zoom.us", "203.0.113.80", 90_000, 140_000, 600)
zoom_sp = eph(LAPTOP)
tt = T0 + 302
while tt < T0 + 900:  # zoom media over UDP 8801, both directions
    udp_pkt(tt, LAPTOP, zoom_sp, "203.0.113.81", 8801, bytes(60), 52_000)
    udp_pkt(tt + 0.02, "203.0.113.81", 8801, LAPTOP, zoom_sp, bytes(60), 61_000)
    tt += random.uniform(0.6, 1.1)
https(T0 + 12, LAPTOP, "imap.gmail.com", "198.51.100.50", 40_000, 380_000, 1170, port=993, alpn=None)
http(T0 + 610, LAPTOP, "download.windowsupdate.com", "198.51.100.70", "GET",
     "/c/msdownload/update/software/defu/2026/12/am_delta_patch_1.421.388.0.exe", 2_000, 14_500_000, 70,
     ua="Microsoft-Delivery-Optimization/10.0")
http(T0 + 140, LAPTOP, "neverssl.com", "198.51.100.60", "GET", "/", 900, 12_000, 0.8)
http(T0 + 142, LAPTOP, "neverssl.com", "198.51.100.60", "GET", "/online/", 900, 18_000, 0.9)

# --- smart TV: streaming, NTP, SSDP
tt = T0 + 60
for i in range(18):
    https(tt, TV, "ipv4-c012-lax009-ix.1.oca.nflxvideo.net", "198.51.100.90", 12_000, random.randint(1_800_000, 2_600_000),
          random.uniform(4, 9), alpn=("http/1.1",))
    tt += random.uniform(52, 66)
tt = T0 + 20
while tt < T0 + DURATION:
    sp = 123
    udp_pkt(tt, TV, sp, "203.0.113.123", 123, bytes(48))
    udp_pkt(tt + 0.03, "203.0.113.123", 123, TV, sp, bytes(48))
    tt += 64 + random.uniform(-0.5, 0.5)
tt = T0 + 3
while tt < T0 + DURATION:
    msg = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\nNTS: ssdp:alive\r\n\r\n"
    udp_pkt(tt, TV, 1900, "239.255.255.250", 1900, msg)
    tt += 30 + random.uniform(0, 3)

# --- phone: music, social, push, QUIC
https(T0 + 200, PHONE, "audio-ak-spotify-com.akamaized.net", "198.51.100.110", 20_000, 4_600_000, 300)
for _ in range(10):
    https(rand_t(300, 1100), PHONE, "scontent.cdninstagram.com", "198.51.100.130", 8_000, random.randint(200_000, 900_000), random.uniform(1, 6))
https(T0 + 2, PHONE, "api.push.apple.com", "192.0.2.120", 14_000, 22_000, 1190, port=5223, alpn=None)
q_sp = eph(PHONE)
tt = resolve(rand_t(400, 600), PHONE, "www.google.com", "198.51.100.140")
for i in range(120):  # QUIC to www.google.com
    udp_pkt(tt, PHONE, q_sp, "198.51.100.140", 443, bytes(60), 1_250)
    udp_pkt(tt + 0.01, "198.51.100.140", 443, PHONE, q_sp, bytes(60), random.choice([1_350, 1_350, 400]))
    tt += random.uniform(0.05, 0.3)

# --- IP camera: firmware check over HTTP, steady upload to its cloud
http(T0 + 15, CAMERA, "fw.ipcam-cloud.example", "203.0.113.150", "GET", "/api/v2/firmware/check?model=IC-220&ver=4.1.7",
     600, 1_400, 0.6, ua="ipcam-agent/4.1.7")
tt = T0 + 20
while tt < T0 + DURATION - 60:
    https(tt, CAMERA, "stream.ipcam-cloud.example", "203.0.113.151", random.randint(700_000, 1_000_000), 30_000, 55, alpn=None)
    tt += 60

# --- printer and speaker chatter
tt = T0 + 1
while tt < T0 + DURATION:
    udp_pkt(tt, PRINTER, 5353, "224.0.0.251", 5353, dns_query(0, "_ipp._tcp.local", 12))
    tt += 120 + random.uniform(0, 5)
https(T0 + 5, SPEAKER, "avs-alexa-na.amazon.com", "192.0.2.170", 60_000, 85_000, 1180)
for _ in range(4):
    t2 = rand_t()
    udp_pkt(t2, SPEAKER, 123, "203.0.113.124", 123, bytes(48))
    udp_pkt(t2 + 0.04, "203.0.113.124", 123, SPEAKER, 123, bytes(48))

# --- the workstation: normal office traffic...
for _ in range(6):
    https(rand_t(), WORK, "login.microsoftonline.com", "192.0.2.160", random.randint(4_000, 9_000), random.randint(9_000, 40_000), random.uniform(0.3, 2))
https(T0 + 25, WORK, "outlook.office365.com", "192.0.2.161", 120_000, 640_000, 1150)

# ...and a beacon to a raw IP: no DNS lookup, no SNI, every ~60 s with ~4% jitter
C2 = "203.0.113.66"
tt = T0 + 17
while tt < T0 + DURATION - 5:
    tcp_session(tt, WORK, C2, 8443, random.randint(380, 460), random.randint(1_150, 1_300), random.uniform(0.4, 0.9),
                first=client_hello(None, None), chunk=2_000)
    tt += 60 * random.uniform(0.96, 1.04)
# exfil burst over the same channel at ~14 min
tcp_session(T0 + 842, WORK, C2, 8443, 6_200_000, 40_000, 28, first=client_hello(None, None), chunk=48_000)

# --- long tail of small connections (folds into "Other")
TAIL = [
    ("fonts.gstatic.com", "198.51.100.150"), ("www.googletagmanager.com", "198.51.100.151"), ("cdn.jsdelivr.net", "198.51.100.152"),
    ("i.ytimg.com", "198.51.100.153"), ("yt3.ggpht.com", "198.51.100.154"), ("avatars.githubusercontent.com", "192.0.2.32"),
    ("github.githubassets.com", "192.0.2.33"), ("collector.github.com", "192.0.2.34"), ("edge.microsoft.com", "192.0.2.162"),
    ("safebrowsing.googleapis.com", "198.51.100.155"), ("play.google.com", "198.51.100.156"), ("update.googleapis.com", "198.51.100.157"),
    ("api.spotify.com", "198.51.100.111"), ("gew1-spclient.spotify.com", "198.51.100.112"), ("graph.instagram.com", "198.51.100.131"),
    ("gateway.icloud.com", "192.0.2.121"), ("mesu.apple.com", "192.0.2.122"), ("www.reddit.com", "203.0.113.20"),
    ("styles.redditmedia.com", "203.0.113.21"), ("news.ycombinator.com", "203.0.113.22"), ("www.wikipedia.org", "203.0.113.30"),
    ("upload.wikimedia.org", "203.0.113.31"), ("duckduckgo.com", "203.0.113.40"), ("cdn.discordapp.com", "203.0.113.50"),
    ("gateway.discord.gg", "203.0.113.51"), ("mtalk.google.com", "198.51.100.158"),
]
for name, ip in TAIL:
    who = random.choice([DESKTOP, DESKTOP, LAPTOP, PHONE, PHONE])
    port = 5228 if name == "mtalk.google.com" else 443
    for _ in range(random.randint(1, 3)):
        https(rand_t(), who, name, ip, random.randint(1_500, 9_000), random.randint(5_000, 160_000), random.uniform(0.2, 4), port=port)
for _ in range(5):
    http(rand_t(), random.choice([DESKTOP, LAPTOP]), "ocsp.digicert.com", "198.51.100.159", "POST", "/", 600, 1_800, 0.2)
http(T0 + 101, PHONE, "connectivitycheck.gstatic.com", "198.51.100.160", "GET", "/generate_204", 400, 200, 0.1,
     ua="Dalvik/2.1.0 (Linux; U; Android 15)")
# a STUN check and a stray RDP attempt to round out the port column
udp_pkt(T0 + 305, LAPTOP, eph(LAPTOP), "203.0.113.82", 3478, bytes(20))
udp_pkt(T0 + 305.03, "203.0.113.82", 3478, LAPTOP, _eph[LAPTOP], bytes(32))
tcp_session(T0 + 777, DESKTOP, "203.0.113.90", 3389, 1_900, 2_400, 3, rst=True)


# --- layer 2: ARP chatter, a switch's LLDP/STP, and an ARP spoofer
GW = "192.168.1.1"
ROGUE_MAC = bytes.fromhex("021a7d660001")
BCAST = b"\xff" * 6


def arp(ts, op, sha, spa, tha, tpa, dmac):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + ip4(spa) + tha + ip4(tpa)
    frame = dmac + sha + b"\x08\x06" + body + bytes(18)
    packets.append((ts, frame, len(frame)))


for host in (DESKTOP, LAPTOP, TV, PHONE, CAMERA, WORK, PRINTER, SPEAKER):
    tt = T0 + random.uniform(0, 30)
    while tt < T0 + DURATION:
        arp(tt, 1, mac_for(host), host, bytes(6), GW, BCAST)
        arp(tt + 0.002, 2, GW_MAC, GW, mac_for(host), host, mac_for(host))
        tt += random.uniform(240, 320)
# a device at .66 claims to be the gateway for three minutes (gratuitous replies)
tt = T0 + 540
while tt < T0 + 720:
    arp(tt, 2, ROGUE_MAC, GW, BCAST, GW, BCAST)
    tt += 10
tt = T0 + 2
while tt < T0 + DURATION:
    lldp = b"\x02\x07\x04" + bytes.fromhex("b8f853aa2000") + b"\x04\x03\x05gi1\x06\x02\x00\x78\x00\x00"
    frame = bytes.fromhex("0180c200000e") + bytes.fromhex("b8f853aa2001") + b"\x88\xcc" + lldp
    packets.append((tt, frame, len(frame)))
    stp = b"\x42\x42\x03" + bytes(35)
    frame = bytes.fromhex("0180c2000000") + bytes.fromhex("b8f853aa2001") + struct.pack("!H", len(stp)) + stp
    packets.append((tt + 0.5, frame, len(frame)))
    tt += 30
# NetBIOS name broadcasts from the laptop
for k in range(6):
    udp_pkt(T0 + 33 + k * 190, LAPTOP, 137, "192.168.1.255", 137, bytes(50))


# ================================================================ write
def write_pcap(path):
    packets.sort(key=lambda p: p[0])
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame, orig in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(frame), orig))
            f.write(frame)


def write_pcapng(path):
    packets.sort(key=lambda p: p[0])

    def block(btype, body):
        body += b"\x00" * ((4 - len(body) % 4) % 4)
        ln = 12 + len(body)
        return struct.pack("<II", btype, ln) + body + struct.pack("<I", ln)

    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        opts = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)   # if_tsresol = 10^-9
        f.write(block(1, struct.pack("<HHI", 1, 0, 65535) + opts))
        for ts, frame, orig in packets:
            units = int(round(ts * 1e9))
            f.write(block(6, struct.pack("<IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(frame), orig) + frame))


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "demo/demo.pcap"
    write_pcap(out)
    if len(sys.argv) > 2:
        write_pcapng(sys.argv[2])
    print(f"{len(packets)} packets, {sum(p[2] for p in packets) / 1e6:.1f} MB on the wire")
