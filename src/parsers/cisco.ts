import { emptyConfig, type NormalizedConfig, type Zone } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports, zoneFrom } from './helpers';
import { ipv4ToUint32, uint32ToIPv4 } from '../core/ipMath';

function ciscoAddress(value: string): string {
  const clean = value.trim().replace(/^host\s+/i, '');
  if (/^(any|any4|all)$/i.test(clean)) return 'all';
  const parts = clean.split(/\s+/);
  if (parts.length >= 2 && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(parts[0]) && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(parts[1])) {
    try {
      const wildcard = ipv4ToUint32(parts[1]);
      if (((wildcard + 1) & wildcard) !== 0) return clean;
      const suffix = wildcard.toString(2).padStart(32, '0');
      const hostBits = suffix.match(/1*$/)?.[0].length ?? 0;
      const prefix = 32 - hostBits;
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      return `${uint32ToIPv4((ipv4ToUint32(parts[0]) & mask) >>> 0)}/${prefix}`;
    } catch { return clean; }
  }
  return clean;
}

function maskToPrefix(mask: string): number | undefined {
  try {
    const bits = mask.split('.').map(Number).map(x => {
      if (!Number.isInteger(x) || x < 0 || x > 255) throw new Error('mask');
      return x.toString(2).padStart(8, '0');
    }).join('');
    if (!/^1*0*$/.test(bits)) return undefined;
    return bits.replace(/0/g, '').length;
  } catch { return undefined; }
}

function readAclAddress(tokens: string[], start: number): { value: string; next: number } | null {
  const token = tokens[start];
  if (!token) return null;
  if (/^(any|any4|all)$/i.test(token)) return { value: 'all', next: start + 1 };
  if (/^host$/i.test(token)) return tokens[start + 1] ? { value: `${tokens[start + 1]}/32`, next: start + 2 } : null;
  if (/^object-group$/i.test(token)) return tokens[start + 1] ? { value: tokens[start + 1], next: start + 2 } : null;
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(token) && tokens[start + 1] && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(tokens[start + 1])) {
    return { value: ciscoAddress(`${token} ${tokens[start + 1]}`), next: start + 2 };
  }
  return { value: token, next: start + 1 };
}

interface ParsedAcl { action: string; protocol: string; src: string; dst: string; port: string; line: number; acl: string }
function parseExtendedAcl(line: string, acl: string, lineNumber: number): ParsedAcl | null {
  const tokens = line.trim().split(/\s+/);
  if (/^\d+$/.test(tokens[0] ?? '')) tokens.shift();
  const action = tokens.shift();
  if (!action || !/^(permit|deny)$/i.test(action)) return null;
  const protocol = tokens.shift();
  if (!protocol || !/^(ip|tcp|udp|icmp|icmp6)$/i.test(protocol)) return null;
  const src = readAclAddress(tokens, 0);
  if (!src) return null;
  const dst = readAclAddress(tokens, src.next);
  if (!dst) return null;
  const tail = tokens.slice(dst.next);
  let port = 'all';
  const eq = tail.findIndex(x => /^eq$/i.test(x));
  const range = tail.findIndex(x => /^range$/i.test(x));
  if (range >= 0 && tail[range + 1] && tail[range + 2]) port = `${tail[range + 1]}-${tail[range + 2]}`;
  else if (eq >= 0 && tail[eq + 1]) port = tail[eq + 1];
  return { action, protocol: protocol.toLowerCase() === 'icmp6' ? 'ip' : protocol.toLowerCase(), src: src.value, dst: dst.value, port, line: lineNumber, acl };
}

function parseStandardAcl(line: string, acl: string, lineNumber: number): ParsedAcl | null {
  const tokens = line.trim().split(/\s+/);
  if (/^\d+$/.test(tokens[0] ?? '')) tokens.shift();
  const action = tokens.shift();
  if (!action || !/^(permit|deny)$/i.test(action)) return null;
  const src = readAclAddress(tokens, 0);
  if (!src) return null;
  return { action, protocol: 'ip', src: src.value, dst: 'all', port: 'all', line: lineNumber, acl };
}

export function parseCisco(raw: string, vendor: 'cisco' | 'ruijie' = 'cisco'): NormalizedConfig {
  const c = emptyConfig(vendor, raw);
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  let context = '', contextStart = 1, order = 0, vtyAcl: string | undefined;
  let snmpV2c = false, snmpV3 = false;
  let snmpStart = Number.MAX_SAFE_INTEGER, snmpEnd = 1;
  const snmpCommunities = new Set<string>();
  const snmpRestrictions = new Set<string>();
  const aclRules: ParsedAcl[] = [];
  let currentInterface: { name: string; address?: string; vlanId?: number; zone: Zone; managementServices: string[]; status: 'up' | 'down' | 'unknown'; lineStart: number; lineEnd: number } | undefined;
  const flushInterface = (end: number) => {
    if (currentInterface) { currentInterface.lineEnd = Math.max(currentInterface.lineStart, end); c.interfaces.push(currentInterface); currentInterface = undefined; }
  };

  lines.forEach((source, index) => {
    const n = index + 1;
    const line = source.trim();
    if (!line || line.startsWith('!') || line.startsWith('#')) return;

    if (!/^\s/.test(source) && /^(interface|line|ip access-list|router|policy-map|class-map)\b/i.test(line)) {
      flushInterface(n - 1);
      context = line;
      contextStart = n;
      if (/^line vty/i.test(line)) vtyAcl = undefined;
      const im = line.match(/^interface\s+(.+)$/i);
      if (im) currentInterface = { name: im[1], zone: zoneFrom(im[1]), vlanId: im[1].match(/^Vlan(\d+)$/i) ? Number(im[1].match(/^Vlan(\d+)$/i)?.[1]) : undefined, managementServices: [], status: 'unknown', lineStart: n, lineEnd: n };
      return;
    }

    if (/^interface\s/i.test(context)) {
      if (/^description\s+/i.test(line) && currentInterface) {
        const descZone = zoneFrom(line.replace(/^description\s+/i, ''));
        if (descZone !== 'unknown') currentInterface.zone = descZone;
      }
      const ipm = line.match(/^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/i);
      if (ipm && currentInterface) {
        const prefix = maskToPrefix(ipm[2]);
        if (prefix !== undefined) currentInterface.address = `${ipm[1]}/${prefix}`;
        else c.parseWarnings.push({ line: n, code: 'INVALID_INTERFACE_MASK', message: `Non-contiguous IPv4 mask on ${currentInterface.name}.` });
      }
      const vm = line.match(/^switchport access vlan\s+(\d+)/i);
      if (vm && currentInterface) currentInterface.vlanId = Number(vm[1]);
      if (/^shutdown$/i.test(line) && currentInterface) currentInterface.status = 'down';
      if (/^no shutdown$/i.test(line) && currentInterface) currentInterface.status = 'up';
      const acl = line.match(/^ip access-group\s+(\S+)/i)?.[1];
      if (acl && currentInterface) currentInterface.managementServices.push(`acl:${acl}`);
    }

    const namedAcl = context.match(/^ip access-list\s+(extended|standard)\s+(\S+)/i);
    if (namedAcl) {
      const aclName = namedAcl[2];
      const parsed = namedAcl[1].toLowerCase() === 'standard' ? parseStandardAcl(line, aclName, n) : parseExtendedAcl(line, aclName, n);
      if (parsed) aclRules.push(parsed);
    }

    const numberedExtended = line.match(/^access-list\s+(\d+)\s+(.+)$/i);
    if (numberedExtended) {
      const aclNumber = Number(numberedExtended[1]);
      const type = (aclNumber >= 100 && aclNumber <= 199) || (aclNumber >= 2000 && aclNumber <= 2699) ? 'extended' : 'standard';
      const parsed = type === 'extended' ? parseExtendedAcl(numberedExtended[2], numberedExtended[1], n) : parseStandardAcl(numberedExtended[2], numberedExtended[1], n);
      if (parsed) aclRules.push(parsed);
    }

    const uname = line.match(/^username\s+(\S+).*?(?:secret|password)\s+(\d+)\s+(\S+)/i);
    if (uname) c.users.push({ username: uname[1], passwordHash: uname[2] === '0' ? 'plaintext' : uname[2] === '7' ? 'type7' : uname[2] === '5' ? 'md5' : 'unknown', trustedHosts: [], lineStart: n, lineEnd: n });
    if (/^hostname\s+/i.test(line)) c.hostname = line.split(/\s+/)[1];
    if (/^version\s+/i.test(line)) c.osVersion = line.split(/\s+/)[1];

    const snmpCommunity = line.match(/^snmp-server community\s+(\S+)(?:\s+(RO|RW))?(?:\s+(\S+))?/i);
    if (snmpCommunity) {
      snmpV2c = true;
      snmpCommunities.add(snmpCommunity[1]);
      if (snmpCommunity[3] && !/^(?:RO|RW)$/i.test(snmpCommunity[3])) snmpRestrictions.add(snmpCommunity[3]);
      snmpStart = Math.min(snmpStart, n); snmpEnd = n;
    }
    if (/^snmp-server group\s+\S+\s+v3/i.test(line)) {
      snmpV3 = true;
      const acl = line.match(/\baccess\s+(\S+)/i)?.[1];
      if (acl) snmpRestrictions.add(acl);
      snmpStart = Math.min(snmpStart, n); snmpEnd = n;
    }

    if (/^ip http server$/i.test(line)) c.services.push({ name: 'http', enabled: true, listenAddresses: ['0.0.0.0/0'], lineStart: n, lineEnd: n });
    if (/^ip http secure-server$/i.test(line)) c.services.push({ name: 'https', enabled: true, listenAddresses: ['0.0.0.0/0'], lineStart: n, lineEnd: n });
    if (/^access-class\s+(\S+)\s+in/i.test(line) && /^line vty/i.test(context)) vtyAcl = line.match(/^access-class\s+(\S+)\s+in/i)?.[1];
    const transport = line.match(/^transport input\s+(.+)$/i);
    if (transport && /^line vty/i.test(context)) {
      const allowed = transport[1].toLowerCase().split(/\s+/);
      for (const proto of ['ssh', 'telnet']) if (allowed.includes(proto) || allowed.includes('all')) {
        c.services.push({ name: proto, enabled: true, listenAddresses: ['0.0.0.0/0'], sourceRestriction: vtyAcl ? [{ kind: 'address', value: `acl:${vtyAcl}` }] : undefined, lineStart: contextStart, lineEnd: n });
      }
    }
    if (/^ip ssh version\s+1/i.test(line)) c.services.push({ name: 'ssh', enabled: true, version: 'SSHv1', listenAddresses: ['vty'], lineStart: n, lineEnd: n });
    if (/^logging\s+(?:host\s+)?\d+\.\d+\.\d+\.\d+/i.test(line)) c.loggingAndTime.syslogConfigured = true;
    if (/^ntp server\s+/i.test(line)) c.loggingAndTime.ntpConfigured = true;
    if (/^no logging(?:\s|$)/i.test(line)) c.loggingAndTime.localLoggingEnabled = false;

    const crypto = line.match(/(?:encryption|hash|transform-set)\s+(.*)/i);
    if (crypto && /crypto/i.test(context)) c.vpnTunnels.push({ name: context, type: 'ipsec', encryption: crypto[1].split(/\s+/), hashes: crypto[1].split(/\s+/).filter(x => /md5|sha/i.test(x)), lineStart: contextStart, lineEnd: n });
  });

  flushInterface(lines.length);
  if (snmpV2c || snmpV3) c.snmp = { enabled: true, version: snmpV2c ? 'v2c' : 'v3', communities: [...snmpCommunities], accessRestrictions: [...snmpRestrictions], lineStart: Number.isFinite(snmpStart) ? snmpStart : 1, lineEnd: snmpEnd };

  const resolveAclSources = (aclName: string): ReturnType<typeof addresses> | undefined => {
    const permitted = aclRules.filter(entry => entry.acl === aclName && entry.action.toLowerCase() === 'permit');
    if (!permitted.length) return undefined;
    if (permitted.some(entry => /^(?:all|any)$/i.test(entry.src))) return [{ kind: 'any', value: '0.0.0.0/0' }];
    const values = permitted.map(entry => entry.src);
    if (values.some(value => !/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(value))) return undefined;
    return values.flatMap(value => addresses(value));
  };
  for (const service of c.services) {
    const aclRef = service.sourceRestriction?.find(entry => entry.value.startsWith('acl:'))?.value.slice(4);
    if (aclRef) service.sourceRestriction = resolveAclSources(aclRef);
  }
  if (c.snmp?.accessRestrictions.length) {
    const references = c.snmp.accessRestrictions.filter(value => !/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(value));
    for (const reference of references) {
      const resolved = resolveAclSources(reference);
      if (resolved) {
        c.snmp.accessRestrictions = c.snmp.accessRestrictions.filter(value => value !== reference).concat(resolved.map(value => value.value));
      } else {
        c.parseWarnings.push({ line: c.snmp.lineStart, code: 'UNRESOLVED_SNMP_ACL', message: `SNMP access-list ${reference} could not be resolved to explicit permitted source networks.` });
        c.snmp.accessRestrictions = c.snmp.accessRestrictions.filter(value => value !== reference);
      }
    }
  }

  for (const acl of aclRules) {
    const nameParts = acl.acl.split(/-to-|-|_/i);
    c.firewallRules.push(makeRule({
      id: `${acl.acl}-${order + 1}`, order: ++order, name: acl.acl, chain: acl.acl,
      srcAddresses: addresses(acl.src), dstAddresses: addresses(acl.dst), services: ports(acl.port, acl.protocol),
      action: normalizeAction(acl.action), srcZone: zoneFrom(nameParts[0]), dstZone: zoneFrom(nameParts[1]),
      lineStart: acl.line, lineEnd: acl.line, comment: `Parsed from ${vendor.toUpperCase()} access-list`,
    }));
  }
  addGenericSecrets(c, raw);
  return c;
}
