import { emptyConfig, type NormalizedConfig } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports, zoneFrom } from './helpers';
function maskToPrefix(mask: string): number | undefined {
  const octets = mask.split('.').map(Number);
  if (octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return undefined;
  const bits = octets.map(value => value.toString(2).padStart(8, '0')).join('');
  if (!/^1*0*$/.test(bits)) return undefined;
  return bits.indexOf('0') < 0 ? 32 : bits.indexOf('0');
}
export function parseFortigate(raw: string): NormalizedConfig {
  const c = emptyConfig('fortigate', raw); const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  const stack: Array<{ name: string; edit?: string; start: number; values: Map<string, string> }> = [];
  let order = 0;
  const snmpCommunities = new Set<string>();
  const snmpRestrictions = new Set<string>();
  let snmpLineStart = Number.MAX_SAFE_INTEGER;
  let snmpV3Configured = false;
  const commit = (lineEnd: number) => {
    const ctx = stack[stack.length - 1]; if (!ctx) return;
    const path = stack.map(x => x.name).join(' '); const v = ctx.values;
    if (/system global/.test(path)) c.hostname = v.get('hostname') ?? c.hostname;
    if (/system interface/.test(path) && ctx.edit) {
      const name = ctx.edit ?? v.get('name') ?? `interface-${c.interfaces.length + 1}`;
      const ipParts = (v.get('ip') ?? '').split(/\s+/);
      const prefix = ipParts[0] ? maskToPrefix(ipParts[1] ?? '255.255.255.255') : undefined;
      const ip = ipParts[0] && prefix !== undefined ? `${ipParts[0]}/${prefix}` : undefined;
      if (ipParts[0] && prefix === undefined) c.parseWarnings.push({ line: ctx.start, code: 'INVALID_INTERFACE_NETMASK', message: `Invalid FortiGate netmask on interface ${name}; address omitted from normalized data.` });
      const access = (v.get('allowaccess') ?? '').split(/\s+/).filter(Boolean);
      c.interfaces.push({ name, address: ip, zone: zoneFrom(name), managementServices: access, status: v.get('status') === 'down' ? 'down' : 'up', lineStart: ctx.start, lineEnd });
      for (const svc of access) c.services.push({ name: svc, enabled: true, listenAddresses: [ip ?? name], lineStart: ctx.start, lineEnd });
    }
    if (/firewall policy/.test(path) && ctx.edit) {
      const src = v.get('srcaddr') ?? 'all', dst = v.get('dstaddr') ?? 'all', svc = v.get('service') ?? 'ALL';
      c.firewallRules.push(makeRule({ id: ctx.edit, order: ++order, name: v.get('name'), enabled: v.get('status') !== 'disable', srcZone: zoneFrom(v.get('srcintf')), dstZone: zoneFrom(v.get('dstintf')), srcAddresses: addresses(src), dstAddresses: addresses(dst), services: ports(svc), action: normalizeAction(v.get('action')), loggingEnabled: /all|utm|enable/i.test(v.get('logtraffic') ?? ''), ipsOrUtmAttached: /enable/i.test(v.get('utm-status') ?? '') || !!v.get('ips-sensor') || !!v.get('profile-protocol-options'), rateLimitAttached: !!v.get('traffic-shaper') || !!v.get('per-ip-shaper'), comment: v.get('comments'), lineStart: ctx.start, lineEnd }));
    }
    if (/firewall vip/.test(path) && ctx.edit) c.natRules.push({ id: ctx.edit, type: 'dnat', externalInterface: v.get('extintf'), externalPort: ports(v.get('extport') ?? 'all')[0], internalAddress: v.get('mappedip')?.replace(/[\[\]]/g, ''), internalPort: Number(v.get('mappedport')) || undefined, lineStart: ctx.start, lineEnd });
    if (/system admin/.test(path) && ctx.edit) c.users.push({ username: ctx.edit, privilege: v.get('accprofile'), passwordHash: v.has('password') ? (/^ENC\s+/i.test(v.get('password') ?? '') ? 'unknown' : 'plaintext') : 'unknown', trustedHosts: [...v.entries()].filter(([k]) => k.startsWith('trusthost')).map(([, x]) => x), lineStart: ctx.start, lineEnd });
    if (/system snmp community hosts/.test(path)) {
      const ipParts = (v.get('ip') ?? '').split(/\s+/);
      const prefix = ipParts[0] ? maskToPrefix(ipParts[1] ?? '255.255.255.255') : undefined;
      if (ipParts[0] && prefix !== undefined) snmpRestrictions.add(`${ipParts[0]}/${prefix}`);
      else if (ipParts[0]) c.parseWarnings.push({ line: ctx.start, code: 'INVALID_SNMP_HOST_NETMASK', message: 'Invalid FortiGate SNMP host netmask; source restriction was not assumed.' });
    }
    if (/system snmp community$/.test(path) && ctx.edit) {
      const community = v.get('name') ?? ctx.edit;
      if (community) snmpCommunities.add(community);
      snmpLineStart = Math.min(snmpLineStart, ctx.start);
    }
    if (/system snmp user$/.test(path) && ctx.edit) {
      snmpV3Configured = true;
      snmpLineStart = Math.min(snmpLineStart, ctx.start);
    }
    if (/vpn ipsec phase1/.test(path) && ctx.edit) c.vpnTunnels.push({ name: ctx.edit, type: 'ipsec', encryption: (v.get('proposal') ?? '').split(/\s+/).filter(Boolean), hashes: [], dhGroup: v.get('dhgrp'), pfs: v.get('pfs') === 'enable', lineStart: ctx.start, lineEnd });
    if (/log syslogd setting/.test(path)) c.loggingAndTime.syslogConfigured = v.get('status') === 'enable' || !!v.get('server');
    if (/system ntp/.test(path)) c.loggingAndTime.ntpConfigured = v.get('ntpsync') === 'enable' || !!v.get('server');
  };
  lines.forEach((source, i) => {
    const line = source.trim(); if (!line || line.startsWith('#')) return;
    let m = line.match(/^config\s+(.+)$/i); if (m) { stack.push({ name: m[1].toLowerCase(), start: i + 1, values: new Map() }); return; }
    m = line.match(/^edit\s+["']?(.+?)["']?$/i); if (m && stack.length) { const parent = stack[stack.length - 1]; stack.push({ name: parent.name, edit: m[1], start: i + 1, values: new Map() }); return; }
    if (/^set\s+/i.test(line) && stack.length) { const current = stack[stack.length - 1]; const pair = line.replace(/^set\s+/i, '').match(/^(\S+)\s+(.+)$/); if (pair) current.values.set(pair[1], pair[2].replace(/^"|"$/g, '')); return; }
    if (/^next$/i.test(line)) { commit(i + 1); if (stack.length > 1) stack.pop(); return; }
    if (/^end$/i.test(line)) { if (stack.length) { commit(i + 1); stack.pop(); } return; }
  });
  if (snmpCommunities.size || snmpV3Configured) {
    c.snmp = { enabled: true, version: snmpCommunities.size ? 'v2c' : 'v3', communities: [...snmpCommunities], accessRestrictions: [...snmpRestrictions], lineStart: Number.isFinite(snmpLineStart) ? snmpLineStart : 1, lineEnd: lines.length };
  }
  addGenericSecrets(c, raw); return c;
}
