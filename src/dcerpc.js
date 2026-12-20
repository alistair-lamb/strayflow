/* strayflow DCE/RPC — reads which Windows RPC services a client binds to, and which operations it calls.
 * Works the same over plain TCP (port 135 and the ports it hands out) and inside SMB named pipes.
 * Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  // Interface UUIDs, as Microsoft's protocol docs and Impacket define them.
  const INTERFACES = {
    'e3514235-4b06-11d1-ab04-00c04fc2dcd2': 'drsuapi',      // directory replication (DCSync, DCShadow)
    '367abb81-9844-35f1-ad32-98f038001003': 'svcctl',       // service control manager
    '86d35949-83c9-4044-b424-db363231fd0c': 'tsch',         // task scheduler 2.0
    '1ff70682-0a51-30e8-076d-740be8cee98b': 'atsvc',        // task scheduler 1.0
    '12345778-1234-abcd-ef00-0123456789ac': 'samr',         // users and groups
    '12345778-1234-abcd-ef00-0123456789ab': 'lsarpc',       // local security authority
    '4b324fc8-1670-01d3-1278-5a47bf6ee188': 'srvsvc',       // shares and sessions
    '338cd001-2244-31f1-aaaa-900038001003': 'winreg',       // remote registry
    '12345678-1234-abcd-ef00-01234567cffb': 'netlogon',
    'e1af8308-5d1f-11c9-91a4-08002b14a0fa': 'epm',          // endpoint mapper
    '6bffd098-a112-3610-9833-46c3f87e345a': 'wkssvc',       // workstation service
    'f6beaff7-1e19-4fbb-9f8f-b89e2018337c': 'eventlog6',    // event log, Vista and later
    '82273fdc-e32a-18c3-3f78-827929dc23ea': 'eventlog',     // event log, original
    '12345678-1234-abcd-ef00-0123456789ab': 'spoolss',      // print spooler
    '3dde7c30-165d-11d1-ab8f-00805f14db40': 'backupkey',    // DPAPI domain backup key
    '000001a0-0000-0000-c000-000000000046': 'dcom-activate', // IRemoteSCMActivator
    '4d9f4ab8-7d1c-11cf-861e-0020af6e7c57': 'dcom-activate', // IActivation
    '00020400-0000-0000-c000-000000000046': 'idispatch',
    'f309ad18-d86a-11d0-a075-00c04fb68820': 'wmi-login',    // IWbemLevel1Login
    '9556dc99-828c-11cf-a37e-00aa003240c7': 'wmi',          // IWbemServices
  };

  // DCOM classes used for lateral movement, as they appear on the wire (first three fields little-endian).
  // MMC20.Application, ShellWindows and ShellBrowserWindow, per Impacket's dcomexec.
  const LATERAL_CLSIDS = {
    '1a79b249aeb1904c9b8ee860ba07f889': 'MMC20.Application',
    '7259a09ba8f6cf11a44200a0c90a8f39': 'ShellWindows',
    '90fd8ac0a1f2d111845500a0c91f3880': 'ShellBrowserWindow',
  };

  const hex = (b, o, n, rev) => { let s = ''; for (let i = 0; i < n; i++) s += b[rev ? o + n - 1 - i : o + i].toString(16).padStart(2, '0'); return s; };
  const uuid = (b, o) => hex(b, o, 4, true) + '-' + hex(b, o + 4, 2, true) + '-' + hex(b, o + 6, 2, true) + '-' + hex(b, o + 8, 2) + '-' + hex(b, o + 10, 6);

  // One PDU at o: { bind: [[ctxId, name], …] } for a bind or alter-context, { ctx, opnum } for a request, or null.
  function readPDU(b, o, end) {
    if (end - o < 24 || b[o] !== 5 || b[o + 1] !== 0 || !(b[o + 4] & 0x10)) return null;   // version 5.0, little-endian
    const type = b[o + 2];
    if (type === 0) return { ctx: b[o + 20] | (b[o + 21] << 8), opnum: b[o + 22] | (b[o + 23] << 8) };
    if (type !== 11 && type !== 14) return null;
    const n = b[o + 24], bind = [];
    for (let i = 0, p = o + 28; i < n && i < 16 && p + 24 <= end; i++) {
      const id = b[p] | (b[p + 1] << 8), trans = b[p + 2];
      bind.push([id, INTERFACES[uuid(b, p + 4)] || null]);
      p += 24 + 20 * trans;
    }
    return { bind };
  }

  // A lateral-movement DCOM class named anywhere in o..end (an activation request carries it in the clear), or null.
  function lateralClass(b, o, end) {
    for (let i = o; i + 16 <= end; i++) {
      if (b[i] !== 0x1a && b[i] !== 0x72 && b[i] !== 0x90) continue;
      const name = LATERAL_CLSIDS[hex(b, i, 16)];
      if (name) return name;
    }
    return null;
  }

  const api = { readPDU, lateralClass, INTERFACES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowRPC = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
