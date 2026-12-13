import { emptyConfig, type NormalizedConfig } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports, splitLogicalLines, zoneFrom } from './helpers';

const serviceNames: Record<string, string> = {
  www: 'http', 'www-ssl': 'https', 'api-ssl': 'api', ftp: 'ftp', ssh: 'ssh', telnet: 'telnet', winbox: 'winbox', api: 'api',
};

export function parseMikrotik(raw: string): NormalizedConfig {
  const c = emptyConfig('mikrotik', raw);
  let section = '';
  let order = 0;
  let snmpEnabled = false;
  let snmpConfigured = false;
  let snmpLineStart = Number.MAX_SAFE_INTEGER;
  const snmpCommunities = new Set<string>();
  const snmpRestrictions = new Set<string>();

  for (const item of splitLogicalLines(raw)) {
    const line = item.text;
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('/')) { section = line.toLowerCase(); continue; }

    const vals: Record<string, string> = {};
    const re = /([\w.-]+)=((?:"[^"]*")|(?:'[^']*')|[^\s]+)/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(line))) vals[match[1].toLowerCase()] = match[2].replace(/^['"]|['"]$/g, '');

    if (/\/system identity/.test(section) && vals.name) c.hostname = vals.name;

    if (/\/ip firewall filter/.test(section)) {
      const currentOrder = ++order;
      c.firewallRules.push(makeRule({
        id: vals['.id'] ?? `rule-${currentOrder}`,
        order: currentOrder,
        name: vals.comment,
        enabled: vals.disabled !== 'yes',
        srcZone: zoneFrom(vals['in-interface']),
        dstZone: zoneFrom(vals['out-interface']),
        srcAddresses: addresses(vals['src-address']),
        dstAddresses: addresses(vals['dst-address']),
        services: ports(vals['dst-port'] ?? 'all', vals.protocol ?? 'ip'),
        action: normalizeAction(vals.action),
        loggingEnabled: vals.log === 'yes',
        rateLimitAttached: !!vals.limit,
        comment: vals.comment,
        lineStart: item.lineStart,
        lineEnd: item.lineEnd,
      }));
    }

    if (/\/ip firewall nat/.test(section)) {
      c.natRules.push({
        id: vals['.id'] ?? `nat-${c.natRules.length + 1}`,
        type: vals.action === 'masquerade' ? 'masquerade' : vals.action === 'src-nat' ? 'snat' : 'dnat',
        externalInterface: vals['in-interface'],
        externalPort: vals['dst-port'] ? ports(vals['dst-port'], vals.protocol ?? 'tcp')[0] : undefined,
        internalAddress: vals['to-addresses'],
        internalPort: Number(vals['to-ports']) || undefined,
        sourceRestriction: vals['src-address'] ? addresses(vals['src-address']) : undefined,
        lineStart: item.lineStart,
        lineEnd: item.lineEnd,
        comment: vals.comment,
      });
    }

    if (/\/ip address/.test(section) && vals.address) {
      const iface = vals.interface ?? `interface-${c.interfaces.length + 1}`;
      const existing = c.interfaces.find(x => x.name === iface);
      if (existing) existing.address = vals.address;
      else c.interfaces.push({ name: iface, address: vals.address, zone: zoneFrom(iface), managementServices: [], status: 'up', lineStart: item.lineStart, lineEnd: item.lineEnd });
    }

    if (/\/ip service/.test(section)) {
      const direct = line.match(/^set\s+(ftp|ssh|telnet|www|www-ssl|winbox|api|api-ssl)\b/i)?.[1]?.toLowerCase();
      // In `set [find name=telnet] ...`, the generic key/value tokenizer also
      // sees `name=telnet]`. Prefer the selector capture, which excludes `]`.
      const selectorName = line.match(/\[\s*find(?:\s+where)?\s+name\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\]\s]+))/i);
      const rawName = (direct ?? selectorName?.[1] ?? selectorName?.[2] ?? selectorName?.[3] ?? vals.name ?? '')
        .replace(/[\]\s]+$/, '')
        .toLowerCase();
      const name = serviceNames[rawName];
      if (name) {
        const allowedSources = vals.address ? addresses(vals.address) : undefined;
        const parsedService = {
          name,
          enabled: vals.disabled !== 'yes',
          // RouterOS `address=` on /ip service is a source allow-list, not a bind address.
          listenAddresses: ['0.0.0.0/0'],
          sourceRestriction: allowedSources,
          version: vals.port,
          lineStart: item.lineStart,
          lineEnd: item.lineEnd,
        };
        // RouterOS exports can contain repeated `set` statements for one service.
        // Update the normalized entry instead of creating duplicate services.
        const existing = c.services.find(service => service.name === name);
        if (existing) Object.assign(existing, parsedService);
        else c.services.push(parsedService);
      }
    }

    if (/\/interface vlan/.test(section) && vals.name) {
      c.interfaces.push({
        name: vals.name,
        vlanId: Number(vals['vlan-id']) || undefined,
        zone: zoneFrom(vals.name),
        managementServices: [],
        status: 'up',
        lineStart: item.lineStart,
        lineEnd: item.lineEnd,
      });
    }

    if (/\/user$/.test(section)) {
      c.users.push({ username: vals.name ?? 'unknown', privilege: vals.group, passwordHash: vals.password ? 'plaintext' : 'unknown', trustedHosts: vals['allowed-address'] ? [vals['allowed-address']] : [], lineStart: item.lineStart, lineEnd: item.lineEnd });
    }

    if (/\/snmp$/.test(section) && (vals.enabled !== undefined || vals.community !== undefined)) {
      snmpConfigured = true;
      if (vals.enabled !== undefined) snmpEnabled = vals.enabled === 'yes';
      if (vals.community) snmpCommunities.add(vals.community);
      snmpLineStart = Math.min(snmpLineStart, item.lineStart);
    }
    if (/\/snmp community$/.test(section) && (vals.name !== undefined || vals.addresses !== undefined || vals['security'] !== undefined)) {
      snmpConfigured = true;
      if (vals.name) snmpCommunities.add(vals.name);
      const allowed = vals.addresses ?? vals['src-address'];
      if (allowed) snmpRestrictions.add(allowed);
      snmpLineStart = Math.min(snmpLineStart, item.lineStart);
    }

    if (/\/system ntp client/.test(section)) c.loggingAndTime.ntpConfigured = vals.enabled === 'yes' || !!vals.servers || !!vals['primary-ntp'] || !!vals['secondary-ntp'];
    if (/\/system logging action/.test(section) && vals.target === 'remote') c.loggingAndTime.syslogConfigured = !!vals.remote;
  }

  if (snmpConfigured) c.snmp = { enabled: snmpEnabled, version: 'v2c', communities: [...snmpCommunities], accessRestrictions: [...snmpRestrictions], lineStart: Number.isFinite(snmpLineStart) ? snmpLineStart : 1, lineEnd: c.rawLineCount };
  addGenericSecrets(c, raw);
  return c;
}
