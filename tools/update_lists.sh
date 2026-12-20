#!/bin/bash
# Rebuilds the site lists from fresh sources, takes the latest threat intel, raises the version and rebuilds dist/.
# The monthly GitHub job runs this; it works the same on a Mac or Linux machine (needs git, curl, python3 and node).
#   tools/update_lists.sh <work folder> <summary file>
set -euo pipefail
cd "$(dirname "$0")/.."
work=$1 summary=$2
get() { curl -fsSL --retry 3 "https://raw.githubusercontent.com/$1" -o "$2"; }

mkdir -p "$work/feeds" "$work/before"
cp lists/top-sites.txt lists/dynamic-dns.txt "$work/before/"
[ -d "$work/misp" ] || git clone --quiet --depth 1 https://github.com/MISP/misp-warninglists "$work/misp"
[ -d "$work/lolrmm" ] || git clone --quiet --depth 1 https://github.com/magicsword-io/LOLRMM "$work/lolrmm"
for f in tif nsfw gambling anti.piracy doh-vpn-proxy-bypass dyndns hoster urlshortener; do
  get "hagezi/dns-blocklists/main/wildcard/$f-onlydomains.txt" "$work/feeds/$f-onlydomains.txt"
done
get publicsuffix/list/main/public_suffix_list.dat "$work/feeds/psl.dat"

python3 tools/make_sitelist.py "$work/misp" "$work/feeds" "$work/lolrmm" lists/top-sites.txt
python3 tools/make_dyndns.py "$work/misp" "$work/feeds/dyndns-onlydomains.txt" lists/dynamic-dns.txt
get "${INTEL_FROM:-alistair-lamb/strayflow/intel}/intel.json" lists/intel.json

node tools/list_changes.mjs "$work/before" lists > "$summary"   # stops here if something looks wrong
npm version patch --no-git-tag-version > /dev/null
node build.mjs
npm test
