/* strayflow hunt — turns what made a conversation score into queries that look for the same pattern across a SIEM:
 * Splunk SPL (CIM data models, or Zeek logs), KQL for Microsoft Sentinel and Defender, and CrowdStrike Falcon
 * LogScale (CQL). No dependencies and no DOM; the viewer and the command line share it.
 * The queries are written to each product's documented syntax and checked for it, but haven't been run against a live
 * Splunk, Sentinel or LogScale. Field names vary between environments: every one can be renamed (see FIELDS).
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const T = root.StrayflowTriage || require('./triage.js');
  const L = T.LIMITS;

  const LANGS = {
    spl: 'Splunk SPL (CIM data models)',
    'spl-zeek': 'Splunk SPL (Zeek logs)',
    kql: 'KQL (Microsoft Sentinel / Defender)',
    cql: 'CrowdStrike Falcon LogScale (CQL)',
  };

  // Every field a query uses, by role, and what it's called by default. Change any of them with "role=name".
  const FIELDS = {
    spl: {
      src_ip: 'All_Traffic.src_ip', dest_ip: 'All_Traffic.dest_ip', dest_port: 'All_Traffic.dest_port', transport: 'All_Traffic.transport',
      bytes_out: 'All_Traffic.bytes_out', bytes_in: 'All_Traffic.bytes_in', duration: 'All_Traffic.duration',
      web_src: 'Web.src', web_dest: 'Web.dest', url: 'Web.url', site: 'Web.site', user_agent: 'Web.http_user_agent',
      dns_src: 'DNS.src', dns_query: 'DNS.query', dns_rcode: 'DNS.reply_code', dns_qtype: 'DNS.record_type', dns_answer: 'DNS.answer',
      cert_hash: 'All_Certificates.SSL.ssl_hash', cert_issuer: 'All_Certificates.SSL.ssl_issuer', cert_subject: 'All_Certificates.SSL.ssl_subject',
      cert_start: 'All_Certificates.SSL.ssl_start_time', cert_src: 'All_Certificates.src', cert_dest: 'All_Certificates.dest',
    },
    'spl-zeek': {
      conn: 'index=zeek sourcetype="bro:conn:json"', http: 'index=zeek sourcetype="bro:http:json"', dns: 'index=zeek sourcetype="bro:dns:json"',
      ssl: 'index=zeek sourcetype="bro:ssl:json"', x509: 'index=zeek sourcetype="bro:x509:json"',
      src_ip: 'id.orig_h', dest_ip: 'id.resp_h', dest_port: 'id.resp_p', transport: 'proto', bytes_out: 'orig_bytes', bytes_in: 'resp_bytes', duration: 'duration',
      http_host: 'host', uri: 'uri', user_agent: 'user_agent', dns_query: 'query', dns_rcode: 'rcode_name', dns_qtype: 'qtype_name', dns_answer: 'answers',
      sni: 'server_name', ja4: 'ja4', cert_hash: 'fingerprint', cert_issuer: 'certificate.issuer', cert_subject: 'certificate.subject', cert_start: 'certificate.not_valid_before',
    },
    kql: {
      net: 'DeviceNetworkEvents', time: 'Timestamp', device: 'DeviceName', src_ip: 'LocalIP', dest_ip: 'RemoteIP', dest_port: 'RemotePort', remote_url: 'RemoteUrl', protocol: 'Protocol',
      fw: 'CommonSecurityLog', fw_time: 'TimeGenerated', fw_src: 'SourceIP', fw_dest: 'DestinationIP', fw_port: 'DestinationPort', fw_url: 'RequestURL',
      fw_ua: 'RequestClientApplication', fw_out: 'SentBytes', fw_in: 'ReceivedBytes',
      dns: 'DnsEvents', dns_time: 'TimeGenerated', dns_client: 'ClientIP', dns_query: 'Name', dns_answer: 'IPAddresses', dns_rcode: 'ResultCode', dns_qtype: 'QueryType',
    },
    cql: {
      net: '#event_simpleName=NetworkConnectIP4', dns: '#event_simpleName=DnsRequest', host: 'aid',
      src_ip: 'LocalAddressIP4', dest_ip: 'RemoteAddressIP4', dest_port: 'RemotePort', dns_query: 'DomainName', dns_qtype: 'RequestType',
    },
  };

  // "role=name" pairs, one per line or separated by semicolons, to rename fields. Unknown roles are reported.
  function parseFields(text, lang) {
    const out = {}, unknown = [];
    for (const line of String(text || '').split(/[;\n]/)) {
      const m = /^\s*([a-z_]+)\s*=\s*(.+?)\s*$/i.exec(line);
      if (!m) continue;
      if (lang && !(m[1] in FIELDS[lang])) unknown.push(m[1]); else out[m[1]] = m[2];
    }
    return { fields: out, unknown };
  }

  // ------------------------------------------------------------------------------------------------ the case
  const ipLike = (s) => /^[\d.]+$/.test(s) || /^[\da-f:]+$/i.test(s);
  // What a query needs to know about one conversation: its sessions (parser flows), its triage mark, the names seen.
  function caseOf(flows, mark, names, meta, capture) {
    const f0 = flows[0];
    const doms = new Set();
    for (const n of names[f0.s] || []) if (!ipLike(n)) doms.add(n.toLowerCase());
    const http = [];
    for (const f of flows) {
      if (f.sni) doms.add(f.sni.toLowerCase());
      for (const h of f.http || []) { http.push(h); if (h.host && !ipLike(h.host.replace(/:\d+$/, ''))) doms.add(h.host.replace(/:\d+$/, '').toLowerCase()); }
    }
    const certs = new Map();
    for (const f of flows) if (f.cert && f.cert.sha256) certs.set(f.cert.sha256, f.cert);
    const uas = Array.from(new Set(http.map((h) => h.ua).filter(Boolean)));
    let bc = 0, bs = 0, first = Infinity, last = -Infinity;
    for (const f of flows) { bc += f.bc; bs += f.bs; first = Math.min(first, f.first); last = Math.max(last, f.last); }
    return {
      client: f0.c, server: f0.s, svc: f0.svc, port: f0.sp, proto: f0.pn || ({ 6: 'tcp', 17: 'udp', 1: 'icmp' }[f0.proto] || String(f0.proto)),
      domains: Array.from(doms).slice(0, 6), uas, http: http.slice(0, 5), ja4: Array.from(new Set(flows.map((f) => f.ja4).filter(Boolean))),
      certs: Array.from(certs.values()), sessions: flows.length, bytesOut: bc, bytesIn: bs, first, last,
      score: mark.score, level: mark.level, tags: mark.tags, periodic: mark.periodic, beat: mark.beat,
      capture: { name: capture || '', start: meta.start, end: meta.end },
    };
  }

  // Which patterns a case calls for: the indicators always, then one per behaviour that made it score.
  const ONLY_INSIDE = new Set(['admin-share', 'remote-service', 'remote-task', 'remote-wmi', 'remote-dcom', 'dcsync', 'dcshadow', 'dpapi-domain-key', 'log-clear',
    'printer-bug', 'spooler-callback', 'remote-pwd-reset', 'smbghost', 'rpc-scan', 'zerologon', 'kerberoast', 'kerb-spray', 'rc4-logon', 'rc4-downgrade',
    'name-poison', 'sigred', 'clear-login', 'same-path', 'ntlm-spread', 'share-enum', 'account-enum', 'remote-registry', 'remote-eventlog', 'dpapi-backup']);
  function patterns(k) {
    const ids = new Set(k.tags.map((t) => t.id));
    // an inside server's address is only worth hunting when nothing better is: everyone talks to the resolver
    const out = [];
    const inside = T.isPrivate(k.server) || T.isGroupIP(k.server);
    if (ids.has('periodic') || ids.has('jittered') || ids.has('heartbeat')) out.push('beacon');
    if (ids.has('no-ua') || ids.has('script-ua') || ids.has('old-browser')) out.push('ua');
    if (['self-signed', 'new-cert', 'long-cert', 'known-cert', 'no-sni', 'tls-port'].some((x) => ids.has(x)) || k.ja4.length) out.push('tls');
    if (ids.has('tool-port')) out.push('tool-port');
    if (ids.has('port-scan')) out.push('port-scan');
    if (ids.has('admin-sweep')) out.push('admin-sweep');
    if (ids.has('dns-tunnel')) out.push('dns-tunnel');
    if (ids.has('nx-burst')) out.push('nx-burst');
    if (ids.has('brute-force')) out.push('brute-force');
    if (ids.has('upload')) out.push('upload');
    if (ids.has('icmp-tunnel')) out.push('icmp-tunnel');
    if (!inside || !out.length) out.unshift('ioc');
    return out;
  }
  const TITLES = {
    ioc: 'the destination, from every host', beacon: 'the same check-in rhythm to this destination', ua: 'the user agent, and the rule behind it',
    tls: 'the certificate and TLS fingerprint', 'tool-port': 'the attack tool\'s default port', 'port-scan': 'port scans', 'admin-sweep': 'remote-admin sweeps',
    'dns-tunnel': 'DNS tunnelling', 'nx-burst': 'bursts of lookups for names that don\'t exist', 'brute-force': 'password guessing',
    upload: 'large uploads to this destination', 'icmp-tunnel': 'data hidden in pings',
  };

  // ------------------------------------------------------------------------------------------------ helpers
  const utc = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : '?');
  // SPL, KQL and CQL strings. Values come from the capture, so line breaks and backticks (which open SPL comments)
  // become "?": a query can't be made to end early or run something else.
  const q = (s) => '"' + String(s).replace(/[\x00-\x1f\x7f`]/g, '?').replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const kq = (s) => '@' + "'" + String(s).replace(/[\x00-\x1f\x7f]/g, '?').replace(/'/g, "''") + "'";   // KQL verbatim string
  const clean = (s) => String(s).replace(/[\x00-\x1f\x7f]/g, '?');                                  // capture text going into comments
  const reEsc = (s) => String(s).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  function scriptsRe() { return T.SCRIPTS.map(([re]) => re.source.replace(/\\\//g, '/')).join('|'); }
  const ADMIN = Array.from(T.ADMIN).sort((a, b) => a - b), LOGIN = Array.from(T.LOGIN).sort((a, b) => a - b);
  const PRIVATE_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];

  function summary(k) {
    const per = k.periodic || k.beat;
    const tags = k.tags.filter((t) => t.points).map((t) => t.id + ' +' + t.points).join(', ');
    return [
      'Seen: ' + k.client + ' -> ' + k.server + ' ' + k.svc + (k.domains.length ? ' (' + k.domains.slice(0, 3).join(', ') + ')' : '') + ', ' + k.sessions + (k.sessions === 1 ? ' session' : ' sessions') +
        (per ? ', about every ' + Math.round(per.med) + ' s' : ''),
      'Score ' + k.score + ' (' + k.level + '): ' + (tags || 'no tags'),
      'Capture: ' + (k.capture.name ? k.capture.name + ', ' : '') + utc(k.capture.start) + ' to ' + utc(k.capture.end),
    ].map(clean);
  }
  function header(lang, k, pattern, extra) {
    const lines = ['strayflow hunt: ' + TITLES[pattern], ...summary(k), ...(extra || []), 'Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).'];
    if (lang === 'spl' || lang === 'spl-zeek') return '``` ' + lines.map((l) => l.replace(/`/g, "'")).join('\n    ') + ' ```\n';
    return lines.map((l) => '// ' + l).join('\n') + '\n';
  }
  const note = (lang, text) => (lang.startsWith('spl') ? '``` ' + clean(text).replace(/`/g, "'") + ' ```\n' : '// ' + clean(text) + '\n');

  function interval(k) {
    const p = k.periodic || k.beat;
    if (!p) return null;
    const steady = k.periodic ? k.periodic.steady : true;
    return { med: Math.round(p.med * 10) / 10, tol: steady ? 0.1 : 0.6, min: steady ? 5 : 8, inside: !k.periodic && !!k.beat };
  }

  // SPL: quotes only where a name needs them, and no renames that change nothing (one stays if that's all there is)
  function rename(pairs) {
    const differ = pairs.filter(([from, to]) => from !== to);
    return '| rename ' + (differ.length ? differ : pairs.slice(0, 1)).map(([from, to]) => (/^[\w.]+$/.test(from) ? from : '"' + from + '"') + ' as ' + to).join(', ');
  }

  // ------------------------------------------------------------------------------------------------ SPL, CIM
  function splCim(k, pattern, F, o) {
    const time = 'earliest=' + o.lookback + ' latest=now';
    const tsT = 'from datamodel=Network_Traffic.All_Traffic';
    switch (pattern) {
      case 'ioc': {
        let s = '| tstats summariesonly=false count min(_time) as first_seen max(_time) as last_seen sum(' + F.bytes_out + ') as bytes_out ' + tsT + '\n' +
          '    where ' + F.dest_ip + '=' + q(k.server) + ' ' + time + '\n' +
          '    by ' + F.src_ip + ' ' + F.dest_ip + ' ' + F.dest_port + '\n| convert ctime(first_seen) ctime(last_seen)\n| sort 0 - count';
        if (k.domains.length) {
          s += '\n\n' + note('spl', 'and the names it was seen under, in DNS (run on its own)') +
            '| tstats summariesonly=false count min(_time) as first_seen max(_time) as last_seen from datamodel=Network_Resolution.DNS\n' +
            '    where (' + k.domains.map((d) => F.dns_query + '=' + q(d)).join(' OR ') + ') ' + time + '\n' +
            '    by ' + F.dns_src + ' ' + F.dns_query + '\n| convert ctime(first_seen) ctime(last_seen)';
        }
        return s;
      }
      case 'beacon': {
        const iv = interval(k);
        return (iv.inside ? note('spl', 'strayflow saw this rhythm inside one long connection. Connection logs only show it if they log each check-in, so this looks for separate connections.') : '') +
          '| tstats summariesonly=false count ' + tsT + '\n    where ' + F.dest_ip + '=' + q(k.server) + ' ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + ' ' + F.dest_port + ' _time span=1s\n' +
          '| eval interval=' + iv.med + ', tolerance=' + iv.tol + ', min_connections=' + iv.min + '\n' +
          rename([[F.src_ip, 'src_ip'], [F.dest_ip, 'dest_ip'], [F.dest_port, 'dest_port']]) + '\n' +
          '| sort 0 src_ip, dest_ip, _time\n| streamstats current=f last(_time) as previous by src_ip dest_ip\n| eval gap=_time-previous\n| where isnotnull(gap)\n' +
          '| stats count as gaps median(gap) as median_gap stdev(gap) as stdev_gap values(interval) as interval values(tolerance) as tolerance values(min_connections) as min_connections by src_ip dest_ip dest_port\n' +
          '| eval connections=gaps+1, jitter=round(stdev_gap/median_gap,3)\n' +
          '| where connections>=min_connections AND median_gap>=interval*(1-tolerance) AND median_gap<=interval*(1+tolerance)\n| sort 0 jitter';
      }
      case 'ua': {
        const ids = new Set(k.tags.map((t) => t.id));
        let s = '';
        if (k.uas.length) s += '| tstats summariesonly=false count values(' + F.url + ') as urls from datamodel=Web.Web\n    where (' + k.uas.map((u) => F.user_agent + '=' + q(u)).join(' OR ') + ') ' + time + '\n    by ' + F.web_src + ' ' + F.web_dest + ' ' + F.user_agent + '\n\n';
        const rules = [];
        if (ids.has('no-ua')) rules.push('ua="" OR ua="-"');
        if (ids.has('script-ua') || k.uas.length) rules.push('match(ua, "' + scriptsRe().replace(/"/g, '\\"') + '")');
        const old = k.tags.find((t) => t.id === 'old-browser');
        if (old && old.browser) rules.push('(browser="' + old.browser.name + '" AND version<=' + old.browser.v + ')');
        s += note('spl', 'the broader rule: ' + [ids.has('no-ua') && 'no user agent', 'a scripting tool', old && 'an old ' + old.browser.name].filter(Boolean).join(', ') + ' (run on its own)') +
          '| tstats summariesonly=false count values(' + F.url + ') as urls from datamodel=Web.Web\n    where ' + time + '\n    by ' + F.web_src + ' ' + F.web_dest + ' ' + F.user_agent + '\n' +
          rename([[F.user_agent, 'ua']]) + '\n| fillnull value="" ua\n' +
          (old ? '| rex field=ua "(?<browser>Chrome|Firefox)/(?<version>\\d+)\\."\n| eval version=tonumber(version)\n' : '') +
          '| where ' + rules.join(' OR ') + '\n| sort 0 - count';
        return s;
      }
      case 'tls': {
        const c = k.certs[0];
        let s = note('spl', 'JA4 isn\'t in the CIM Certificates model. With Zeek ssl logs, use the spl-zeek queries; strayflow saw ' + (k.ja4.join(', ') || 'no JA4') + '.');
        if (c) {
          s += '| tstats summariesonly=false count values(' + F.cert_subject + ') as subject values(' + F.cert_issuer + ') as issuer from datamodel=Certificates.All_Certificates\n' +
            '    where (' + F.cert_hash + '=' + q(c.sha256) + (c.sha1 ? ' OR ' + F.cert_hash + '=' + q(c.sha1) : '') + ') ' + time + '\n    by ' + F.cert_src + ' ' + F.cert_dest + '\n\n';
        }
        s += note('spl', 'the broader rule: self-signed certificates, or ones issued under 3 days before use (run on its own)') +
          '| tstats summariesonly=false count from datamodel=Certificates.All_Certificates\n    where ' + time + '\n    by ' + F.cert_dest + ' ' + F.cert_subject + ' ' + F.cert_issuer + ' ' + F.cert_start + ' _time span=1h\n' +
          rename([[F.cert_subject, 'subject'], [F.cert_issuer, 'issuer'], [F.cert_start, 'start']]) + '\n' +
          '``` ssl_start_time\'s format depends on the add-on; adjust the strptime pattern if age comes out empty ```\n' +
          '| eval age_days=round((_time-strptime(start, "%Y-%m-%dT%H:%M:%S"))/86400,1)\n| where subject=issuer OR (age_days>=0 AND age_days<3)';
        return s;
      }
      case 'tool-port': {
        const t = k.tags.find((x) => x.id === 'tool-port');
        return '| tstats summariesonly=false count min(_time) as first_seen max(_time) as last_seen ' + tsT + '\n    where ' + F.dest_port + '=' + t.port + ' ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + ' ' + F.dest_port + '\n' +
          note('spl', t.tool + ' uses ' + t.port + ' by default. Attackers change it, and other software may use it too.').trimEnd() + '\n| convert ctime(first_seen) ctime(last_seen)\n| sort 0 - count';
      }
      case 'port-scan':
        return '| tstats summariesonly=false dc(' + F.dest_port + ') as ports ' + tsT + '\n    where ' + F.transport + '="tcp" ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + ' _time span=1h\n| where ports>=' + L.SCAN_PORTS + '\n| sort 0 - ports';
      case 'admin-sweep':
        return '| tstats summariesonly=false dc(' + F.dest_ip + ') as hosts values(' + F.dest_port + ') as ports ' + tsT + '\n    where ' + F.transport + '="tcp" (' + ADMIN.map((p) => F.dest_port + '=' + p).join(' OR ') + ') ' + time + '\n' +
          '    by ' + F.src_ip + ' _time span=1h\n| where hosts>=' + L.SWEEP_HOSTS + ' AND (' + PRIVATE_CIDRS.map((c) => 'cidrmatch("' + c + '", \'' + F.src_ip + '\')').join(' OR ') + ')\n| sort 0 - hosts';
      case 'dns-tunnel':
      case 'nx-burst': {
        const t = k.tags.find((x) => x.id === pattern);
        const nx = pattern === 'nx-burst';
        return (t && t.domain ? note('spl', 'strayflow saw it under ' + t.domain) : '') +
          '| tstats summariesonly=false count from datamodel=Network_Resolution.DNS\n    where ' + (nx ? F.dns_rcode + '="NXDOMAIN" ' : '') + time + '\n    by ' + F.dns_src + ' ' + F.dns_query + ' ' + F.dns_qtype + ' _time span=1h\n' +
          rename([[F.dns_src, 'src'], [F.dns_query, 'query'], [F.dns_qtype, 'qtype']]) + '\n' +
          '| rex field=query "(?<domain>[^.]+\\.[^.]+)\\.?$"\n' +
          (nx ? '| stats dc(domain) as domains values(domain) as examples by _time src\n| where domains>=' + L.NX_DOMAINS + '\n| sort 0 - domains'
            : '| eval sub_len=len(query)-len(domain)-1, carrier=if(qtype="TXT" OR qtype="NULL" OR qtype="CNAME" OR qtype="MX",1,0)\n' +
              '| stats dc(query) as names median(sub_len) as median_len sum(count) as lookups sum(carrier) as carriers by src domain\n' +
              '| where (names>=' + L.TUNNEL_NAMES + ' AND median_len>=' + L.TUNNEL_LABEL + ') OR (names>=' + L.TUNNEL_TXT + ' AND carriers/lookups>=0.5)\n| sort 0 - names');
      }
      case 'brute-force':
        return '| tstats summariesonly=false count ' + tsT + '\n    where ' + F.dest_port + '=' + k.port + ' ' + F.duration + '<10 ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + ' ' + F.dest_port + ' _time span=1h\n' +
          '| where count>=' + L.GUESSES + '\n| sort 0 - count';
      case 'upload':
        return '| tstats summariesonly=false sum(' + F.bytes_out + ') as sent sum(' + F.bytes_in + ') as received ' + tsT + '\n    where ' + F.dest_ip + '=' + q(k.server) + ' ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + '\n' +
          '| where sent>=1000000 AND sent>3*received\n| sort 0 - sent';
      case 'icmp-tunnel':
        return '| tstats summariesonly=false count sum(' + F.bytes_out + ') as sent ' + tsT + '\n    where ' + F.transport + '="icmp" ' + time + '\n    by ' + F.src_ip + ' ' + F.dest_ip + ' _time span=1h\n' +
          '| eval avg_size=round(sent/count)\n| where count>=' + L.ECHOES + ' AND (avg_size>200 OR sent>50000)\n| sort 0 - sent';
    }
    return '';
  }

  // ------------------------------------------------------------------------------------------------ SPL, Zeek
  function splZeek(k, pattern, F, o) {
    const time = 'earliest=' + o.lookback + ' latest=now';
    const conn = (cond) => F.conn + ' ' + cond + ' ' + time;
    const ren = rename([[F.src_ip, 'src_ip'], [F.dest_ip, 'dest_ip'], [F.dest_port, 'dest_port']]);
    switch (pattern) {
      case 'ioc': {
        let s = conn(F.dest_ip + '=' + q(k.server)) + '\n' + ren + '\n| stats count min(_time) as first_seen max(_time) as last_seen sum(' + F.bytes_out + ') as bytes_out by src_ip dest_ip dest_port\n| convert ctime(first_seen) ctime(last_seen)\n| sort 0 - count';
        if (k.domains.length) {
          s += '\n\n' + note('spl', 'and the names it was seen under, in DNS, TLS and HTTP (run on its own)') +
            '(' + F.dns + ' (' + k.domains.map((d) => F.dns_query + '=' + q(d)).join(' OR ') + ')) OR (' + F.ssl + ' (' + k.domains.map((d) => F.sni + '=' + q(d)).join(' OR ') + ')) OR (' +
            F.http + ' (' + k.domains.map((d) => F.http_host + '=' + q(d)).join(' OR ') + ')) ' + time + '\n' +
            '| eval name=coalesce(\'' + F.dns_query + '\', \'' + F.sni + '\', \'' + F.http_host + '\')\n| stats count min(_time) as first_seen max(_time) as last_seen values(sourcetype) as seen_in by ' + F.src_ip + ' name\n| convert ctime(first_seen) ctime(last_seen)';
        }
        return s;
      }
      case 'beacon': {
        const iv = interval(k);
        return (iv.inside ? note('spl', 'strayflow saw this rhythm inside one long connection, which conn.log records as one line. This looks for separate connections.') : '') +
          conn(F.dest_ip + '=' + q(k.server)) + '\n| eval interval=' + iv.med + ', tolerance=' + iv.tol + ', min_connections=' + iv.min + '\n' + ren + '\n' +
          '| sort 0 src_ip, dest_ip, _time\n| streamstats current=f last(_time) as previous by src_ip dest_ip\n| eval gap=_time-previous\n| where isnotnull(gap)\n' +
          '| stats count as gaps median(gap) as median_gap stdev(gap) as stdev_gap values(interval) as interval values(tolerance) as tolerance values(min_connections) as min_connections by src_ip dest_ip dest_port\n' +
          '| eval connections=gaps+1, jitter=round(stdev_gap/median_gap,3)\n| where connections>=min_connections AND median_gap>=interval*(1-tolerance) AND median_gap<=interval*(1+tolerance)\n| sort 0 jitter';
      }
      case 'ua': {
        const ids = new Set(k.tags.map((t) => t.id));
        const old = k.tags.find((t) => t.id === 'old-browser');
        let s = '';
        if (k.uas.length) s += F.http + ' (' + k.uas.map((u) => F.user_agent + '=' + q(u)).join(' OR ') + ') ' + time + '\n| stats count values(' + F.http_host + ') as hosts by ' + F.src_ip + ' ' + F.user_agent + '\n\n';
        const rules = [];
        if (ids.has('no-ua')) rules.push('ua="" OR ua="-"');
        rules.push('match(ua, "' + scriptsRe().replace(/"/g, '\\"') + '")');
        if (old && old.browser) rules.push('(browser="' + old.browser.name + '" AND version<=' + old.browser.v + ')');
        return s + note('spl', 'the broader rule (run on its own)') + F.http + ' ' + time + '\n| eval ua=coalesce(\'' + F.user_agent + '\', "")\n' +
          (old ? '| rex field=ua "(?<browser>Chrome|Firefox)/(?<version>\\d+)\\."\n| eval version=tonumber(version)\n' : '') +
          '| where ' + rules.join(' OR ') + '\n| stats count values(' + F.http_host + ') as hosts by ' + F.src_ip + ' ua\n| sort 0 - count';
      }
      case 'tls': {
        const c = k.certs[0];
        let s = '';
        if (k.ja4.length) s += note('spl', 'ja4 needs the JA4 package for Zeek (FoxIO); without it ssl.log has no such field') + F.ssl + ' (' + k.ja4.map((j) => F.ja4 + '=' + q(j)).join(' OR ') + ') ' + time + '\n| stats count values(' + F.sni + ') as names dc(' + F.dest_ip + ') as servers by ' + F.src_ip + ' ' + F.ja4 + '\n\n';
        if (c) s += F.x509 + ' (' + F.cert_hash + '=' + q(c.sha1 || c.sha256) + ') ' + time + '\n| stats count values(' + F.cert_subject + ') as subject values(' + F.cert_issuer + ') as issuer by ' + F.cert_hash + '\n' +
          note('spl', 'x509.log fingerprints are SHA-1 by default; strayflow\'s SHA-256 is ' + c.sha256).trimEnd() + '\n\n';
        return s + note('spl', 'the broader rule: self-signed certificates, or ones issued under 3 days before use (run on its own)') + F.x509 + ' ' + time + '\n' +
          '| eval age_days=round((_time-\'' + F.cert_start + '\')/86400,1)\n| where \'' + F.cert_subject + '\'=\'' + F.cert_issuer + '\' OR (age_days>=0 AND age_days<3)\n| stats count by ' + F.cert_subject + ' ' + F.cert_issuer + ' age_days';
      }
      case 'tool-port': {
        const t = k.tags.find((x) => x.id === 'tool-port');
        return conn(F.dest_port + '=' + t.port) + '\n' + note('spl', t.tool + ' uses ' + t.port + ' by default. Attackers change it, and other software may use it too.').trimEnd() + '\n' + ren +
          '\n| stats count min(_time) as first_seen max(_time) as last_seen by src_ip dest_ip dest_port\n| convert ctime(first_seen) ctime(last_seen)';
      }
      case 'port-scan':
        return conn(F.transport + '="tcp"') + '\n' + ren + '\n| bin span=1h _time\n| stats dc(dest_port) as ports by _time src_ip dest_ip\n| where ports>=' + L.SCAN_PORTS + '\n| sort 0 - ports';
      case 'admin-sweep':
        return conn(F.transport + '="tcp" (' + ADMIN.map((p) => F.dest_port + '=' + p).join(' OR ') + ')') + '\n' + ren + '\n| where ' + PRIVATE_CIDRS.map((c) => 'cidrmatch("' + c + '", dest_ip)').join(' OR ') +
          '\n| bin span=1h _time\n| stats dc(dest_ip) as hosts values(dest_port) as ports by _time src_ip\n| where hosts>=' + L.SWEEP_HOSTS + '\n| sort 0 - hosts';
      case 'dns-tunnel':
      case 'nx-burst': {
        const t = k.tags.find((x) => x.id === pattern), nx = pattern === 'nx-burst';
        return (t && t.domain ? note('spl', 'strayflow saw it under ' + t.domain) : '') + F.dns + ' ' + (nx ? F.dns_rcode + '="NXDOMAIN" ' : '') + time + '\n' +
          rename([[F.src_ip, 'src'], [F.dns_query, 'query'], [F.dns_qtype, 'qtype']]) + '\n| rex field=query "(?<domain>[^.]+\\.[^.]+)\\.?$"\n' +
          (nx ? '| bin span=1h _time\n| stats dc(domain) as domains values(domain) as examples by _time src\n| where domains>=' + L.NX_DOMAINS + '\n| sort 0 - domains'
            : '| eval sub_len=len(query)-len(domain)-1, carrier=if(qtype="TXT" OR qtype="NULL" OR qtype="CNAME" OR qtype="MX",1,0)\n' +
              '| stats dc(query) as names median(sub_len) as median_len count as lookups sum(carrier) as carriers by src domain\n' +
              '| where (names>=' + L.TUNNEL_NAMES + ' AND median_len>=' + L.TUNNEL_LABEL + ') OR (names>=' + L.TUNNEL_TXT + ' AND carriers/lookups>=0.5)\n| sort 0 - names');
      }
      case 'brute-force':
        return conn(F.dest_port + '=' + k.port + ' ' + F.duration + '<10') + '\n' + ren + '\n| bin span=1h _time\n| stats count by _time src_ip dest_ip dest_port\n| where count>=' + L.GUESSES + '\n| sort 0 - count';
      case 'upload':
        return conn(F.dest_ip + '=' + q(k.server)) + '\n' + ren + '\n| stats sum(' + F.bytes_out + ') as sent sum(' + F.bytes_in + ') as received by src_ip dest_ip\n| where sent>=1000000 AND sent>3*received\n| sort 0 - sent';
      case 'icmp-tunnel':
        return conn(F.transport + '="icmp"') + '\n' + ren + '\n| bin span=1h _time\n| stats count sum(' + F.bytes_out + ') as sent by _time src_ip dest_ip\n| eval avg_size=round(sent/count)\n| where count>=' + L.ECHOES + ' AND (avg_size>200 OR sent>50000)\n| sort 0 - sent';
    }
    return '';
  }

  // ------------------------------------------------------------------------------------------------ KQL
  function kql(k, pattern, F, o) {
    const lb = 'let lookback = ' + o.lookbackKql + ';\n';
    const net = (cond) => F.net + '\n| where ' + F.time + ' > ago(lookback)\n| where ' + cond;
    switch (pattern) {
      case 'ioc': {
        let s = 'let dest_ip = ' + q(k.server) + ';\n' + (k.domains.length ? 'let dest_names = dynamic([' + k.domains.map(q).join(', ') + ']);\n' : '') + lb +
          net(F.dest_ip + ' == dest_ip' + (k.domains.length ? ' or ' + F.remote_url + ' in~ (dest_names)' : '')) + '\n' +
          '| summarize connections = count(), first_seen = min(' + F.time + '), last_seen = max(' + F.time + ') by ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', ' + F.dest_port + '\n| order by connections desc';
        if (k.domains.length) {
          s += '\n\n// and the names it was seen under, in DNS (run on its own)\nlet dest_names = dynamic([' + k.domains.map(q).join(', ') + ']);\n' + lb +
            F.dns + '\n| where ' + F.dns_time + ' > ago(lookback)\n| where ' + F.dns_query + ' in~ (dest_names)\n| summarize lookups = count(), first_seen = min(' + F.dns_time + '), last_seen = max(' + F.dns_time + ') by ' + F.dns_client + ', ' + F.dns_query;
        }
        return s;
      }
      case 'beacon': {
        const iv = interval(k);
        return (iv.inside ? '// strayflow saw this rhythm inside one long connection; this looks for separate connections\n' : '') +
          'let dest_ip = ' + q(k.server) + ';\nlet interval = ' + iv.med.toFixed(1) + ';   // seconds\nlet tolerance = ' + iv.tol + ';\nlet min_connections = ' + iv.min + ';\n' + lb +
          net(F.dest_ip + ' == dest_ip') + '\n| project ' + F.time + ', ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', ' + F.dest_port + '\n' +
          '| sort by ' + F.device + ' asc, ' + F.time + ' asc\n| extend gap = datetime_diff(\'second\', ' + F.time + ', prev(' + F.time + ')), same_host = ' + F.device + ' == prev(' + F.device + ')\n' +
          '| where same_host and isnotnull(gap)\n| summarize gaps = count(), median_gap = percentile(gap, 50), avg_gap = avg(gap), stdev_gap = stdev(gap) by ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', ' + F.dest_port + '\n' +
          '| extend connections = gaps + 1, jitter = round(stdev_gap / avg_gap, 3)\n| where connections >= min_connections and median_gap between ((interval * (1 - tolerance)) .. (interval * (1 + tolerance)))\n| order by jitter asc';
      }
      case 'ua': {
        const ids = new Set(k.tags.map((t) => t.id));
        const old = k.tags.find((t) => t.id === 'old-browser');
        let s = '// user agents come from proxies and firewalls (CommonSecurityLog); Defender\'s network events don\'t have them\n';
        if (k.uas.length) s += 'let user_agents = dynamic([' + k.uas.map(q).join(', ') + ']);\n' + lb + F.fw + '\n| where ' + F.fw_time + ' > ago(lookback)\n| where ' + F.fw_ua + ' in (user_agents)\n| summarize requests = count(), urls = make_set(' + F.fw_url + ', 20) by ' + F.fw_src + ', ' + F.fw_dest + ', ' + F.fw_ua + '\n\n// the broader rule (run on its own)\n';
        const rules = [];
        if (ids.has('no-ua')) rules.push('isempty(ua) or ua == "-"');
        rules.push('ua matches regex scripts');
        if (old && old.browser) rules.push('(browser == ' + q(old.browser.name) + ' and version <= ' + old.browser.v + ')');
        return s + 'let scripts = ' + kq(scriptsRe()) + ';\n' + lb + F.fw + '\n| where ' + F.fw_time + ' > ago(lookback)\n| extend ua = tostring(' + F.fw_ua + ')\n' +
          (old ? '| extend browser = extract(@"(Chrome|Firefox)/\\d+\\.", 1, ua), version = toint(extract(@"(?:Chrome|Firefox)/(\\d+)\\.", 1, ua))\n' : '') +
          '| where ' + rules.join(' or ') + '\n| summarize requests = count(), urls = make_set(' + F.fw_url + ', 20) by ' + F.fw_src + ', ua\n| order by requests desc';
      }
      case 'tls': {
        const c = k.certs[0];
        const names = k.domains.length ? k.domains : [];
        return '// Defender records TLS details for inspected connections (ActionType SslConnectionInspected) in AdditionalFields;\n' +
          '// which keys appear depends on the sensor version, so check yours. It has no JA4' + (k.ja4.length ? ' (strayflow saw ' + k.ja4.join(', ') + ')' : '') + ', and no certificate hash' + (c ? ' (' + c.sha256 + ')' : '') + '.\n' +
          (names.length ? 'let dest_names = dynamic([' + names.map(q).join(', ') + ']);\n' : '') + 'let dest_ip = ' + q(k.server) + ';\n' + lb +
          net(F.dest_ip + ' == dest_ip' + (names.length ? ' or tostring(AdditionalFields.server_name) in~ (dest_names)' : '')) + '\n| where ActionType == "SslConnectionInspected"\n' +
          '| extend server_name = tostring(AdditionalFields.server_name), issuer = tostring(AdditionalFields.issuer), subject = tostring(AdditionalFields.subject)\n' +
          '| summarize connections = count() by ' + F.device + ', ' + F.dest_ip + ', server_name, subject, issuer\n\n' +
          '// the broader rule: self-signed certificates (run on its own)\n' + lb + F.net + '\n| where ' + F.time + ' > ago(lookback)\n| where ActionType == "SslConnectionInspected"\n' +
          '| extend issuer = tostring(AdditionalFields.issuer), subject = tostring(AdditionalFields.subject)\n| where isnotempty(subject) and subject == issuer\n| summarize connections = count() by ' + F.dest_ip + ', subject';
      }
      case 'tool-port': {
        const t = k.tags.find((x) => x.id === 'tool-port');
        return '// ' + t.tool + ' uses ' + t.port + ' by default. Attackers change it, and other software may use it too.\nlet tool_port = ' + t.port + ';\n' + lb +
          net(F.dest_port + ' == tool_port') + '\n| summarize connections = count(), first_seen = min(' + F.time + '), last_seen = max(' + F.time + ') by ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', ' + F.dest_port + '\n| order by connections desc';
      }
      case 'port-scan':
        return 'let min_ports = ' + L.SCAN_PORTS + ';\n' + lb + net(F.protocol + ' == "Tcp"') + '\n| summarize ports = dcount(' + F.dest_port + ') by ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', bin(' + F.time + ', 1h)\n| where ports >= min_ports\n| order by ports desc';
      case 'admin-sweep':
        return 'let admin_ports = dynamic([' + ADMIN.join(', ') + ']);\nlet min_hosts = ' + L.SWEEP_HOSTS + ';\n' + lb + net(F.dest_port + ' in (admin_ports) and ipv4_is_private(' + F.dest_ip + ')') +
          '\n| summarize hosts = dcount(' + F.dest_ip + '), ports = make_set(' + F.dest_port + ') by ' + F.device + ', ' + F.src_ip + ', bin(' + F.time + ', 1h)\n| where hosts >= min_hosts\n| order by hosts desc';
      case 'dns-tunnel':
      case 'nx-burst': {
        const t = k.tags.find((x) => x.id === pattern), nx = pattern === 'nx-burst';
        const base = F.dns + '\n| where ' + F.dns_time + ' > ago(lookback)\n' + (nx ? '| where ' + F.dns_rcode + ' == 3   // NXDOMAIN\n' : '') +
          '| extend query = tolower(trim_end(@"\\.", ' + F.dns_query + '))\n| extend domain = extract(@"([^.]+\\.[^.]+)$", 1, query)\n';
        return (t && t.domain ? '// strayflow saw it under ' + t.domain + '\n' : '') +
          (nx ? 'let min_domains = ' + L.NX_DOMAINS + ';\n' + lb + base + '| summarize domains = dcount(domain), examples = make_set(domain, 5) by ' + F.dns_client + ', bin(' + F.dns_time + ', 1h)\n| where domains >= min_domains\n| order by domains desc'
            : 'let min_names = ' + L.TUNNEL_NAMES + ';\nlet min_label = ' + L.TUNNEL_LABEL + ';\nlet min_carrier_names = ' + L.TUNNEL_TXT + ';\n' + lb + base +
              '| extend sub_len = strlen(query) - strlen(domain) - 1, carrier = iff(' + F.dns_qtype + ' in ("TXT", "NULL", "CNAME", "MX"), 1, 0)\n' +
              '| summarize names = dcount(query), median_len = percentile(sub_len, 50), lookups = count(), carriers = sum(carrier) by ' + F.dns_client + ', domain\n' +
              '| where (names >= min_names and median_len >= min_label) or (names >= min_carrier_names and todouble(carriers) / lookups >= 0.5)\n| order by names desc');
      }
      case 'brute-force':
        return '// Defender logs each connection, not how long it lasted; many quick connections to a login port stand in for that\nlet login_port = ' + k.port + ';\nlet min_tries = ' + L.GUESSES + ';\n' + lb +
          net(F.dest_port + ' == login_port') + '\n| summarize tries = count() by ' + F.device + ', ' + F.src_ip + ', ' + F.dest_ip + ', bin(' + F.time + ', 1h)\n| where tries >= min_tries\n| order by tries desc';
      case 'upload':
        return '// byte counts come from firewalls (CommonSecurityLog); Defender\'s network events don\'t have them\nlet dest_ip = ' + q(k.server) + ';\n' + lb + F.fw + '\n| where ' + F.fw_time + ' > ago(lookback)\n| where ' + F.fw_dest + ' == dest_ip\n' +
          '| summarize sent = sum(' + F.fw_out + '), received = sum(' + F.fw_in + ') by ' + F.fw_src + ', ' + F.fw_dest + '\n| where sent >= 1000000 and sent > 3 * received\n| order by sent desc';
      case 'icmp-tunnel':
        return '// byte counts come from firewalls (CommonSecurityLog)\n' + lb + F.fw + '\n| where ' + F.fw_time + ' > ago(lookback)\n| where Protocol =~ "ICMP"\n' +
          '| summarize echoes = count(), sent = sum(' + F.fw_out + ') by ' + F.fw_src + ', ' + F.fw_dest + ', bin(' + F.fw_time + ', 1h)\n| extend avg_size = sent / echoes\n| where echoes >= ' + L.ECHOES + ' and (avg_size > 200 or sent > 50000)\n| order by sent desc';
    }
    return '';
  }

  // ------------------------------------------------------------------------------------------------ CQL
  function cql(k, pattern, F, o) {
    const time = '// time range: set the picker to ' + o.lookback.replace(/^-/, '') + '\n';
    const ip6 = k.server.includes(':');
    const net = F.net + (ip6 ? '   // strayflow saw IPv6: use NetworkConnectIP6 and RemoteAddressIP6' : '');
    switch (pattern) {
      case 'ioc': {
        let s = time + net + '\n| ' + F.dest_ip + '=' + q(k.server) + '\n| groupBy([' + F.host + ', ' + F.dest_ip + ', ' + F.dest_port + '], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])\n| sort(connections, order=desc)';
        if (k.domains.length) s += '\n\n// and the names it was seen under, in DNS (run on its own)\n' + time + F.dns + '\n| in(field=' + F.dns_query + ', values=[' + k.domains.map(q).join(', ') + '], ignoreCase=true)\n| groupBy([' + F.host + ', ' + F.dns_query + '], function=[count(as=lookups), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])';
        return s;
      }
      case 'beacon': {
        const iv = interval(k), lo = Math.round(iv.med * (1 - iv.tol) * 1000), hi = Math.round(iv.med * (1 + iv.tol) * 1000);
        return '// The average gap only: a steady timer and a burst followed by silence can average the same. Check jitter by eye in the events.\n' + time +
          net + '\n| ' + F.dest_ip + '=' + q(k.server) + '\n| groupBy([' + F.host + ', ' + F.dest_ip + ', ' + F.dest_port + '], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])\n' +
          '| avg_gap_ms := (last_seen - first_seen) / (connections - 1)\n| test(connections >= ' + iv.min + ')\n| test(avg_gap_ms >= ' + lo + ')   // interval ' + iv.med + ' s, less ' + Math.round(iv.tol * 100) + '%\n| test(avg_gap_ms <= ' + hi + ')   // and plus ' + Math.round(iv.tol * 100) + '%\n| sort(connections, order=desc)';
      }
      case 'ua':
        return '// Falcon\'s sensor events don\'t carry HTTP user agents. Hunt them in proxy or firewall logs, or use the SPL or KQL version.\n' +
          (k.uas.length ? '// strayflow saw: ' + k.uas.map(clean).join(' | ') + '\n' : '// strayflow saw requests with no user agent\n') + time + net + '\n| ' + F.dest_ip + '=' + q(k.server) + '\n| groupBy([' + F.host + ', ' + F.dest_port + '], function=count(as=connections))';
      case 'tls':
        return '// Falcon\'s sensor events don\'t carry certificates or JA4. strayflow saw: ' + [k.certs[0] && 'certificate SHA-256 ' + k.certs[0].sha256, k.ja4.length && 'JA4 ' + k.ja4.join(', ')].filter(Boolean).join('; ') + '\n' +
          time + net + '\n| ' + F.dest_ip + '=' + q(k.server) + '\n| groupBy([' + F.host + ', ' + F.dest_port + '], function=count(as=connections))';
      case 'tool-port': {
        const t = k.tags.find((x) => x.id === 'tool-port');
        return '// ' + t.tool + ' uses ' + t.port + ' by default. Attackers change it, and other software may use it too.\n' + time + net + '\n| ' + F.dest_port + '=' + t.port + '\n| groupBy([' + F.host + ', ' + F.dest_ip + ', ' + F.dest_port + '], function=[count(as=connections), min(@timestamp, as=first_seen)])\n| sort(connections, order=desc)';
      }
      case 'port-scan':
        return time + net + '\n| Protocol=6\n| bucket(span=1h, field=[' + F.host + ', ' + F.dest_ip + '], function=count(' + F.dest_port + ', distinct=true, as=ports))\n| test(ports >= ' + L.SCAN_PORTS + ')\n| sort(ports, order=desc)';
      case 'admin-sweep':
        return time + net + '\n| in(field=' + F.dest_port + ', values=[' + ADMIN.join(', ') + '])\n| cidr(' + F.dest_ip + ', subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])\n' +
          '| bucket(span=1h, field=' + F.host + ', function=count(' + F.dest_ip + ', distinct=true, as=hosts))\n| test(hosts >= ' + L.SWEEP_HOSTS + ')\n| sort(hosts, order=desc)';
      case 'dns-tunnel': {
        const t = k.tags.find((x) => x.id === 'dns-tunnel');
        return (t && t.domain ? '// strayflow saw it under ' + t.domain + '\n' : '') + time + F.dns + '\n| regex("(?<domain>[^.]+\\.[^.]+)\\.?$", field=' + F.dns_query + ')\n| length(' + F.dns_query + ', as=query_len)\n| length(domain, as=domain_len)\n| sub_len := query_len - domain_len - 1\n' +
          '| groupBy([' + F.host + ', domain], function=[count(' + F.dns_query + ', distinct=true, as=names), avg(sub_len, as=avg_len)])\n| test(names >= ' + L.TUNNEL_NAMES + ')\n| test(avg_len >= ' + L.TUNNEL_LABEL + ')   // strayflow uses the median; LogScale\'s avg stands in\n| sort(names, order=desc)';
      }
      case 'nx-burst':
        return '// DnsRequest doesn\'t say whether the name existed. This counts made-up-looking lookups instead: many different domains in an hour.\n' + time + F.dns + '\n| regex("(?<domain>[^.]+\\.[^.]+)\\.?$", field=' + F.dns_query + ')\n' +
          '| bucket(span=1h, field=' + F.host + ', function=count(domain, distinct=true, as=domains))\n| test(domains >= ' + L.NX_DOMAINS * 10 + ')   // ten times strayflow\'s ' + L.NX_DOMAINS + ', since these succeeded too\n| sort(domains, order=desc)';
      case 'brute-force':
        return time + net + '\n| ' + F.dest_port + '=' + k.port + '\n| bucket(span=1h, field=[' + F.host + ', ' + F.dest_ip + '], function=count(as=tries))\n| test(tries >= ' + L.GUESSES + ')\n| sort(tries, order=desc)';
      case 'upload':
      case 'icmp-tunnel':
        return '// Falcon\'s connection events don\'t count bytes or carry ICMP. Use the SPL or KQL version.\n' + time + net + '\n| ' + F.dest_ip + '=' + q(k.server) + '\n| groupBy([' + F.host + ', ' + F.dest_port + '], function=count(as=connections))';
    }
    return '';
  }

  const BUILD = { spl: splCim, 'spl-zeek': splZeek, kql, cql };
  const DIVIDER = { spl: '\n\n``` ---------------------------------------------------------------- ```\n\n', 'spl-zeek': '\n\n``` ---------------------------------------------------------------- ```\n\n', kql: '\n\n// ----------------------------------------------------------------\n\n', cql: '\n\n// ----------------------------------------------------------------\n\n' };

  // opts: { fields: { role: name }, lookback: '30d' }. Returns { text, patterns, blocks: [{ pattern, head, body }] }.
  function render(k, lang, opts) {
    if (!BUILD[lang]) throw new Error('unknown query language ' + lang + ' (spl, spl-zeek, kql or cql)');
    const o = opts || {};
    const F = { ...FIELDS[lang], ...(o.fields || {}) };
    const m = /^-?(\d+)([smhdw])$/.exec(o.lookback || '30d');
    if (!m) throw new Error('lookback is a length of time like 30d, 12h or 2w');
    const oo = { lookback: '-' + m[1] + m[2], lookbackKql: m[2] === 'w' ? Number(m[1]) * 7 + 'd' : m[1] + m[2] };
    const ps = patterns(k);
    const extra = ps.length === 1 && ps[0] === 'ioc' && k.tags.some((t) => ONLY_INSIDE.has(t.id))
      ? ['What scored (' + k.tags.filter((t) => ONLY_INSIDE.has(t.id)).map((t) => t.id).join(', ') + ') is read from SMB, RPC, Kerberos or LDAP contents, which SIEM sources rarely keep. This hunts the two machines instead.'] : [];
    const blocks = ps.map((p, i) => ({ pattern: p, head: header(lang, k, p, i === 0 ? extra : null), body: BUILD[lang](k, p, F, oo) }));
    return { text: blocks.map((b) => b.head + b.body).join(DIVIDER[lang]) + '\n', patterns: ps, blocks };
  }

  // Many conversations into one file, worst first. A query that comes out the same for several of them (a scan's
  // sixty ports, one client's sweep) appears once, saying how many it covers.
  function renderAll(cases, lang, opts) {
    const seen = new Map(), order = [];
    for (const k of cases.slice().sort((a, b) => b.score - a.score)) {
      for (const b of render(k, lang, opts).blocks) {
        const had = seen.get(b.body);
        if (had) { had.n++; continue; }
        const e = { ...b, n: 1 };
        seen.set(b.body, e);
        order.push(e);
      }
    }
    return order.map((b) => {
      if (b.n === 1) return b.head + b.body;
      const also = 'The same query covers ' + (b.n - 1) + ' more flagged ' + (b.n === 2 ? 'conversation' : 'conversations') + ' in this capture.';
      const head = lang.startsWith('spl') ? b.head.replace(/ ```\n$/, '\n    ' + also + ' ```\n') : b.head + '// ' + also + '\n';
      return head + b.body;
    }).join(DIVIDER[lang]) + '\n';
  }

  const api = { LANGS, FIELDS, parseFields, caseOf, patterns, render, renderAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowHunt = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
