#!/usr/bin/env python3
"""Build lists/top-sites.txt: 10,000 popular sites that strayflow can hide as background noise.

Popular does not mean safe. A site is left out when anyone can host content or run an API on it,
when a threat feed names it (or several of its subdomains), and when it is a dynamic DNS,
link shortener, tunnel, VPN, remote-access tool, adult, gambling or piracy site. When a name merely sounds
like one of those ("cloud", "share", "paste"), it is left out too unless it was checked by hand: showing a
harmless site costs nothing, hiding a harmful one might.

  git clone --depth 1 https://github.com/MISP/misp-warninglists
  # from https://github.com/hagezi/dns-blocklists/tree/main/wildcard : the *-onlydomains.txt files in HAGEZI
  # from https://github.com/publicsuffix/list : public_suffix_list.dat
  # from https://github.com/magicsword-io/LOLRMM : the yaml folder
  python3 tools/make_sitelist.py misp-warninglists/ feeds/ LOLRMM/ lists/top-sites.txt

tools/update_lists.sh does all of that. If the output file exists, sites already on it stay as long as they qualify,
so that the list doesn't reshuffle its tail every month.
"""
import collections, json, pathlib, re, sys

N = 10_000
HAGEZI = {"threat feed": "tif", "adult": "nsfw", "gambling": "gambling", "piracy": "anti.piracy", "proxy / VPN": "doh-vpn-proxy-bypass",
          "dynamic DNS": "dyndns", "file host": "hoster", "link shortener": "urlshortener"}
MAX_BAD_SUBDOMAINS = 4   # more flagged subdomains than this means other people's content lives there

# Big names used as command channels or payload hosts that the feeds can't list outright.
ABUSED = set("""
dropbox.com dropboxusercontent.com dropboxapi.com box.com boxcdn.net mega.nz mega.co.nz mediafire.com wetransfer.com we.tl sendspace.com 4shared.com
discord.com discordapp.com discord.gg discordapp.net telegram.org telegram.me t.me slack.com slack-edge.com slack-files.com
github.com githubusercontent.com github.io githubassets.com gitlab.com gitlab.io bitbucket.org sourceforge.net gitee.com
gofile.io pcloud.com files.fm justpaste.it pastelink.net telegra.ph codesandbox.io sync.com npmjs.com toptal.com abload.de microsoftpersonalcontent.com msappproxy.net
atlassian.net zendesk.com intercom.help cloudinary.com website-files.com filesusr.com usrfiles.com docsend.com gitbook.com gitbooks.io aws.dev
pastebin.com paste.ee ghostbin.com hastebin.com rentry.co controlc.com notion.so notion.site trello.com evernote.com airtable.com
ngrok.io ngrok.com ngrok-free.app trycloudflare.com loca.lt serveo.net portmap.io
amazonaws.com awsstatic.com cloudfront.net azurewebsites.net azureedge.net azurefd.net windows.net cloudapp.net azure.com herokuapp.com workers.dev pages.dev
r2.dev digitaloceanspaces.com ondigitalocean.app linodeobjects.com backblazeb2.com wasabisys.com vercel.app netlify.app netlify.com firebaseapp.com web.app
appspot.com run.app fastly.net akamaihd.net b-cdn.net
blogspot.com wordpress.com tumblr.com weebly.com wix.com wixsite.com squarespace.com medium.com substack.com livejournal.com
googleusercontent.com sharepoint.com sharepointonline.com onedrive.com 1drv.com
steamcommunity.com reddit.com twitter.com x.com imgur.com ibb.co archive.org scribd.com slideshare.net issuu.com
anydesk.com teamviewer.com screenconnect.com logmein.com zoho.com ipinfo.io ip-api.com ipify.org icanhazip.com ifconfig.me checkip.amazonaws.com
""".split())

# Kept, but these corners are open to anyone, so they are never hidden ("!" lines in the output).
EXCEPT = {
    "google.com": "docs drive script sites sheets forms groups firebasestorage translate calendar".split(),
    "googleapis.com": "storage firebasestorage sheets docs drive script calendar-json gmail www".split(),
    "microsoft.com": "graph devtunnels login".split(),
    "live.com": "onedrive storage skydrive".split(),
    "office.com": "forms sway".split(),
    "yandex.ru": "disk cloud-api translate".split(),
    "yandex.com": "disk translate".split(),
    "baidu.com": "pan".split(),
    "naver.com": "blog cafe".split(),
}

# Names that sound like they host other people's files or machines. Held back unless listed in CHECKED.
SOUNDS_OPEN = re.compile(r"cloud|drive|file|share|upload|paste|bucket|transfer|tunnel|vpn|proxy|remote|desk|host|storage|(^|[-.])git|ftp|archive|myip|webhook|send|rmm|vnc|rdp"
                         r"|\.(cloud|link|page|site|host|space|gg|sh)$|^(com|co|net|org)\.")   # the last: "com.be" and friends sell names under them
CHECKED = set("""
icloud.com icloud.com.cn cloudflare.com cloudflareinsights.com cloudflareclient.com soundcloud.com autodesk.com samsungcloud.com samsungiotcloud.com tplinkcloud.com myq-cloud.com
cloud.microsoft caranddriver.com thedrive.com indriverapp.com pipedrive.com overdrive.com sharethis.com shareasale.com skillshare.com westerndigital.com
""".split())

# Remote-access software is the way in for a lot of ransomware, so its makers are left out (the LOLRMM catalog says who they
# are). These companies make plenty else, so only the remote-access part of theirs is marked never to be hidden.
RMM_ASIDE = set("apple.com microsoft.com google.com googleapis.com adobe.com cloudflare.com qq.com webex.com taobao.com yandex.com".split())

# Background services nobody visits or links to, so only DNS rankings know them. Checked by hand.
INFRA = set("""
windowsupdate.com msftncsi.com msedge.net a-msedge.net b-msedge.net ax-msedge.net bx-msedge.net ln-msedge.net sfx.ms bing.net bingapis.com clarity.ms gamepass.com
aaplimg.com apple-dns.net apple-cloudkit.com cdn-apple.com icloud-content.com mzstatic.com
gvt1.com gvt2.com gvt3.com googlevideo.com google-analytics.com googletagservices.com app-measurement.com crashlytics.com 2mdn.net pki.goog
facebook.net whatsapp.net nflxso.net nflxvideo.net spotifycdn.com ttvnw.net tiktokcdn.com tiktokv.com rbxcdn.com ssl-images-amazon.com hulustream.com aiv-cdn.net aiv-delivery.net amazonvideo.com amazonalexa.com amazontrust.com espncdn.com bamgrid.com jwpcdn.com opera-mini.net
lencr.org comodoca.com digicert.cn cloudflareinsights.com cookielaw.org bootstrapcdn.com cloudsink.net nr-data.net wyzecam.com
acrobat.com adobe.io adobedtm.com adobelogin.com adobesc.com demdex.net
3lift.com adnxs.com adsafeprotected.com casalemedia.com criteo.net doubleverify.com imrworldwide.com openx.net rubiconproject.com scorecardresearch.com chartbeat.net
""".split())

misp, feeds, lolrmm, out = map(pathlib.Path, sys.argv[1:5])
before = {l for l in out.read_text().splitlines() if l and l[0] not in "#!"} if out.exists() else set()
def warn(name):
    return json.loads((misp / "lists" / name / "list.json").read_text())
def names(name):
    return {d.strip().lower().strip(".") for d in warn(name)["list"]}
def feed(name):
    return {l.strip() for l in (feeds / (name + "-onlydomains.txt")).read_text().splitlines() if l and l[0] != "#"}

# ---- public suffix list: "example.co.uk" is a site, "co.uk" is not
icann, private, part = set(), set(), None
for line in (feeds / "psl.dat").read_text().splitlines():
    if "BEGIN ICANN" in line: part = icann
    elif "BEGIN PRIVATE" in line: part = private
    elif line and not line.startswith("//"): part.add(line.strip().lower().encode("idna").decode() if line.isascii() else line.strip().lower())
def site(d):
    """The registrable domain, using the ICANN rules only."""
    p = d.split(".")
    for i in range(len(p)):
        tail = ".".join(p[i:])
        if "!" + tail in icann: return tail
        if tail in icann or (i + 1 < len(p) and "*." + ".".join(p[i + 1:]) in icann): return ".".join(p[i - 1:]) if i else None
    return None
def parents(d):
    p = d.split(".")
    return (".".join(p[i:]) for i in range(1, len(p) - 1))

# ---- candidates: Majestic (links) and Umbrella (DNS volume), ranked by how many rankings agree
points = collections.Counter()
for lst, pts in [("majestic_million", 3), ("cisco_top1000", 3), ("cisco_top5k", 2), ("cisco_top10k", 1), ("cisco_top20k", 1)]:
    for s in {site(d) for d in names(lst)} - {None}: points[s] += pts
busy = {site(d) for l in ("cisco_top5k", "cisco_top10k", "cisco_top20k") for d in names(l)}
majestic = {site(d) for d in names("majestic_million")}
volume = collections.Counter(site(d) for d in names("cisco_top1m"))   # hostnames seen per site, breaks ties
tranco, tranco10k, visited = names("tranco"), names("tranco10k"), {site(d) for d in names("google-chrome-crux-1million")}
for s, n in volume.most_common(12000):   # fill the tail with busy sites below Umbrella's top 20k
    if s and s not in points: points[s] = 0
for s in before:   # a site doesn't lose its place for slipping a few ranks, only for failing the checks below
    if s not in points: points[s] = 0
candidates = len(points)
for s in list(points):
    if s in tranco10k: points[s] += 3

# ---- filters
why = collections.Counter(); dropped = {}
hosts_content = {site(d.lstrip("*.!")) for d in private} - {None}
flagged = {k: feed(v) for k, v in HAGEZI.items()}
flagged["dynamic DNS"] |= names("dynamic-dns"); flagged["link shortener"] |= names("url-shortener"); flagged["disposable mail"] = names("disposable-email")
below = collections.Counter(p for d in flagged["threat feed"] for p in parents(d))
rmm, aside = set(), set()
for f in sorted((lolrmm / "yaml").glob("*.y*ml")):
    inside = False   # only a tool's own website and the servers it talks to; the files also link to news articles
    for l in f.read_text(errors="replace").lower().splitlines():
        if re.match(r"\s*domains:", l): inside = True; continue
        m = re.match(r"\s*website:\s*(\S+)", l) or (inside and re.match(r"\s*-\s*(\S+)", l))
        if not m: inside = False; continue
        host = re.sub(r"^['\"]*(https?://)?|[/:'\"].*$", "", m[1]).lstrip("*.").replace("*", "")
        s = site(host) if re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", host) else None
        if s in RMM_ASIDE:
            if inside and host not in (s, "www." + s): aside.add(host)
        elif s: rmm.add(s)
if len(rmm) < 150: sys.exit("only %d remote-access vendors found; has LOLRMM changed?" % len(rmm))
def reason(s):
    if s not in tranco: return "not in Tranco top 1M"
    if s not in visited and s not in INFRA and s not in before:   # people visit it, or it is linked to AND busy: spam has only links
        if s not in majestic: return "DNS volume only"
        if s not in busy: return "links only"
    if s in ABUSED: return "known abused platform"
    if s in EXCEPT: return None
    if s in rmm: return "remote access"
    if s in hosts_content: return "hosts user content"
    for k, v in flagged.items():
        if s in v: return k
    if below[s] > MAX_BAD_SUBDOMAINS: return "flagged subdomains"
    if SOUNDS_OPEN.search(s) and s not in CHECKED and s not in INFRA: return "sounds open to anyone"
for s in points:
    r = reason(s)
    if r: why[r] += 1; dropped[s] = r
keep = sorted((s for s in points if s not in dropped), key=lambda s: (-points[s] - 4 * (s in before), s not in before, -volume[s], s))
picked = sorted(keep[:N])

ver = warn("majestic_million")["version"]
head = f"""# strayflow: {len(picked):,} popular sites to hide as background noise. Popular, NOT guaranteed safe.
# One site per line; subdomains match too. "!" marks a subdomain that is never hidden.
# Built by tools/make_sitelist.py from list version {ver}.
# Sources: Majestic Million (majestic.com, CC BY 3.0) and Cisco Umbrella Top 1M, via MISP warning lists; changed by filtering and merging.
# Cross-checked against Tranco, the Public Suffix List, HaGeZi's DNS blocklists and LOLRMM (used as filters only).
"""
ex = [f"!{sub}.{s}" for s in sorted(EXCEPT) if s in set(picked) for sub in EXCEPT[s]]
ex = sorted(set(ex) | {"!" + h for h in aside if site(h) in set(picked)}, key=lambda e: e[1:].split(".")[::-1])
out.parent.mkdir(exist_ok=True)
out.write_text(head + "\n".join(ex + picked) + "\n")
print(f"{candidates} candidates, {len(dropped)} dropped, {len(keep)} left, {len(picked)} written, {len(ex)} exceptions")
for k, v in why.most_common(): print(f"  {v:5}  {k:24}", ", ".join(sorted((d for d in dropped if dropped[d] == k), key=lambda d: (-points[d], d))[:9]))
if "-v" in sys.argv: print("cutoff points", points[keep[:N][-1]], "big names kept:", [s for s in "google.com microsoft.com apple.com amazon.com netflix.com facebook.com cloudflare.com youtube.com wikipedia.org office365.com gvt1.com digicert.com windowsupdate.com googleapis.com gstatic.com supertms.com spotify.com zoom.us".split() if s in picked])
