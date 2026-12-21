  /* strayflow viewer: Shared helpers and the state everything else reads: D (the capture), S (the view), VIEW (what is drawn).
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtInt = d3.format(',');
  const VERSION = ((document.querySelector('meta[name=version]') || {}).content || '').replace(/^<!--.*-->$/, '');
  const IN_FRAME = (() => { try { return window.self !== window.top; } catch (e) { return true; } })();

  function fmtBytes(v) {
    if (v < 1000) return Math.round(v) + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { v /= 1000; i++; } while (v >= 1000 && i < u.length - 1);
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  function fmtDur(s) {
    if (s < 1) return (s * 1000).toFixed(0) + ' ms';
    if (s < 59.5) return s.toFixed(s < 10 ? 1 : 0) + ' s';
    const r = Math.round(s);
    const m = Math.floor(r / 60), sec = r % 60;
    if (m < 60) return m + 'm ' + String(sec).padStart(2, '0') + 's';
    return Math.floor(m / 60) + 'h ' + String(m % 60).padStart(2, '0') + 'm';
  }
  // Times show in UTC unless you switch to this computer's clock (S.tz, remembered in this browser): captures, Zeek and
  // SIEMs keep UTC, so a time read off the page matches the logs and means the same to a colleague in another zone.
  const FMT = { utc: { clock: d3.utcFormat('%H:%M:%S'), stamp: d3.utcFormat('%Y-%m-%d %H:%M:%S') }, local: { clock: d3.timeFormat('%H:%M:%S'), stamp: d3.timeFormat('%Y-%m-%d %H:%M:%S') } };
  const fmtClock = (d) => FMT[S.tz].clock(d);
  const fmtStamp = (d) => FMT[S.tz].stamp(d);
  const isUTC = () => S.tz === 'utc';
  // the zone the page shows, for labels: UTC, or this computer's offset at the capture's start
  function zoneName() {
    if (isUTC()) return 'UTC';
    const m = -new Date((D ? D.t0 : Date.now() / 1000) * 1000).getTimezoneOffset();
    return 'local, UTC' + (m < 0 ? '−' : '+') + String(Math.floor(Math.abs(m) / 60)).padStart(2, '0') + ':' + String(Math.abs(m) % 60).padStart(2, '0');
  }

  const SERVICES = {
    20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 80: 'http', 81: 'http-alt',
    88: 'kerberos', 110: 'pop3', 123: 'ntp', 135: 'msrpc', 137: 'netbios-ns', 138: 'netbios-dgm', 139: 'netbios', 143: 'imap', 161: 'snmp',
    389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps', 500: 'ike', 514: 'syslog', 554: 'rtsp', 587: 'submission', 636: 'ldaps', 853: 'dns-tls',
    993: 'imaps', 995: 'pop3s', 1194: 'openvpn', 1433: 'mssql', 1883: 'mqtt', 1900: 'ssdp', 3306: 'mysql', 3389: 'rdp', 3478: 'stun',
    4500: 'ipsec-nat', 5060: 'sip', 5222: 'xmpp', 5223: 'apns', 5228: 'gcm', 5353: 'mdns', 5432: 'postgres', 5900: 'vnc', 6379: 'redis',
    8080: 'http-alt', 8443: 'https-alt', 8801: 'zoom', 8883: 'mqtts', 9200: 'elastic', 27017: 'mongodb', 51820: 'wireguard',
  };
  function svcName(f) {
    if (f.proto === 17 && f.sp === 443) return 'quic';
    return SERVICES[f.sp] || '';
  }
  const { convKey, isPrivate, isGroupIP } = StrayflowTriage;
  let DYN_DNS = StrayflowTriage.parseDomains($('#list-dyndns').textContent);
  function isMulticast(ip) {   // broadcast or multicast as seen in this capture
    return isGroupIP(ip) || (!!D && D.groupIPs.has(ip));
  }

  // ------------------------------------------------------------ state
  let D = null;
  const S = { tz: (() => { try { return localStorage.getItem('strayflow-tz') === 'local' ? 'local' : 'utc'; } catch (e) { return 'utc'; } })(), metric: 'bytes', scale: 'sqrt', colorBy: 'src', query: '', win: null, page: 0, expanded: new Set(), lastClick: null, cap: 0, anchor: null, sel: null, hover: null, playing: false, hideGroup: false, hideList: false };
  const LISTS = { builtin: null, own: null, ownName: '', owners: StrayflowExclude.parseList($('#list-networks').textContent) };   // what "Hide popular sites" works from
  const INTEL = { builtin: null, own: null, ownName: '' };   // certificates, addresses and names known to be malicious
  let VIEW = null;  // last computed view: { convs, convMap, graph, mask }
