# Where the threat intel comes from

`intel.json` is gathered by `tools/make_intel.mjs`. A GitHub job (`.github/workflows/intel.yml`) runs it every day and puts the result on the [`intel` branch](https://github.com/alistair-lamb/strayflow/tree/intel). The copy here is the one built into the latest release.

A source has to be checked by people or by a strict process, still maintained, and licensed so that the data can be passed on.

| Source | What's used | License |
|---|---|---|
| [abuse.ch SSLBL](https://sslbl.abuse.ch/) | certificates of malware servers | CC0 |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | networks run or hijacked by criminals | free to use with credit: (c) The Spamhaus Project |
| [ESET malware-ioc](https://github.com/eset/malware-ioc) | addresses and names from published research | BSD 2-Clause |
| [Volexity threat-intel](https://github.com/volexity/threat-intel) | the same | BSD 2-Clause |
| [Zscaler ThreatLabz iocs](https://github.com/threatlabz/iocs) | the same | MIT |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs) | the same | CC0 |
| [`verified.csv`](verified.csv) | anything added here by hand | MIT, like strayflow |

None of these organizations endorse strayflow, and a mistake in the list is more likely mine than theirs.

## What's left out

- Addresses and names older than three years. Certificates stay.
- Addresses thousands of sites share (Cloudflare, Fastly, public DNS), and the names of popular sites and hosting services as a whole.
- Anything a report describes as a legitimate site that was hacked. Where only one page on a site is listed, only that page counts.
- Reports listing over 150 addresses or 500 names. Those are raw dumps rather than lists someone checked.

## Why it's hashed

`intel.json` holds the first 12 hex digits of each address's and name's SHA-256. A page full of malware domains would set off virus scanners. It isn't meant to keep anything secret.

## Bringing your own

[ThreatFox](https://threatfox.abuse.ch/export/) is the best free source of recent C2 addresses, but its terms don't allow passing the data on, so it isn't built in. Download an export with your own free key and drop it onto strayflow. Using it at a company may need a subscription; check their terms.

## Licenses

### ESET malware-ioc

```
Copyright (c) 2014-2018 ESET spol. s r.o.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Volexity threat-intel

```
Copyright 2022 by Volexity, Inc.

The 2-Clause BSD License

Redistribution and use in source and binary forms, with or without modification, are permitted provided that
the following conditions are met:
1. Redistributions of source code must retain the above copyright notice, this list of conditions and the
following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
following disclaimer in the documentation and/or other materials provided with the distribution.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
```

### Zscaler ThreatLabz iocs

```
MIT License

Copyright (c) 2022 Zscaler ThreatLabz

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
