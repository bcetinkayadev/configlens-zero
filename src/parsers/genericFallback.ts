import { emptyConfig, type NormalizedConfig } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports } from './helpers';

const SERVICE_MAP: Record<string, string> = { www: 'http', 'www-ssl': 'https', 'ssh-server': 'ssh', 'telnet-server': 'telnet' };

export function parseGeneric(raw: string): NormalizedConfig {
  const c = emptyConfig('generic', raw);
  const lines = raw.split(/\r?\n/);
  let order = 0;
  const sshSettings: Record<string, string> = {};

  lines.forEach((line, i) => {
    const l = line.trim();
    if (!l || /^(#|\/\/|;|\[)/.test(l)) return;

    const directive = l.match(/^([\w.-]+)\s*(?:=|\s)\s*(.*?)\s*$/);
    if (directive && /^(PermitRootLogin|PasswordAuthentication|Protocol|Ciphers|MACs|KexAlgorithms|MaxAuthTries|ListenAddress)$/i.test(directive[1])) {
      sshSettings[directive[1].toLowerCase()] = directive[2].replace(/^['"]|['"]$/g, '');
    }

    const serviceMatch = l.match(/\b(telnet|ftp|http|https|ssh|snmp|winbox|api|smb|www|www-ssl|ssh-server|telnet-server)\b/i);
    if (serviceMatch && /enable|enabled|allow|listen|bind|service|server|port|disable|disabled|no\s+/i.test(l)) {
      const rawName = serviceMatch[1].toLowerCase();
      const name = SERVICE_MAP[rawName] ?? rawName;
      const disabled = /\b(?:disable|disabled|off|false|no)\b/i.test(l);
      const addressesMatch = l.match(/(?:listen|bind|address|host|interface)\s*[=:]?\s*(0\.0\.0\.0(?:\/0)?|\*|any|all|(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)/i);
      const sourceMatch = l.match(/(?:source|trusted|allow-from|acl)\s*[=:]?\s*((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)/i);
      c.services.push({
        name,
        enabled: !disabled,
        listenAddresses: [addressesMatch?.[1] ?? '0.0.0.0/0'],
        sourceRestriction: sourceMatch ? addresses(sourceMatch[1]) : undefined,
        version: /\bsshv?1\b/i.test(l) ? 'SSHv1' : undefined,
        lineStart: i + 1,
        lineEnd: i + 1,
      });
    }

    const actionMatch = l.match(/\b(allow|permit|accept|pass|deny|drop|reject)\b/i);
    if (actionMatch) {
      const tail = l.slice((actionMatch.index ?? 0) + actionMatch[0].length);
      const normalized = tail
        .replace(/\b(?:from|source|src)\s*[=:]?\s*/i, '')
        .replace(/\b(?:to|destination|dst)\s*[=:]?\s*/i, ' ');
      const addressTokens = normalized.match(/(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|\b(?:any|all|anywhere)\b/gi) ?? [];
      const hasWildcard = /0\.0\.0\.0\/0|\bany\b|\ball\b|\banywhere\b/i.test(normalized);
      if (addressTokens.length >= 2 || hasWildcard && /\b(?:port|dport|tcp|udp|ip)\b/i.test(tail)) {
        const src = addressTokens[0] ?? 'any';
        const dst = addressTokens[1] ?? 'any';
        const protocol = tail.match(/\b(tcp|udp|icmp|ip)\b/i)?.[1] ?? 'ip';
        const port = tail.match(/(?:--dport|dport|port|eq)\s*[=:]?\s*(\d+(?:[-:]\d+)?|[a-z][\w-]*)/i)?.[1] ?? 'all';
        c.firewallRules.push(makeRule({
          id: `generic-${++order}`,
          order,
          chain: 'GENERIC',
          srcAddresses: addresses(src),
          dstAddresses: addresses(dst),
          services: ports(port, protocol),
          action: normalizeAction(actionMatch[1]),
          loggingEnabled: /\blog\b/i.test(tail),
          lineStart: i + 1,
          lineEnd: i + 1,
          comment: l,
        }));
      }
    }

    if (/\bsnmp\b/i.test(l) && /\b(public|private|v1|v2c|v3)\b/i.test(l)) {
      const community = l.match(/\b(public|private)\b/i)?.[1] ?? '';
      const version = /\bv1\b/i.test(l) ? 'v1' : /\bv3\b/i.test(l) ? 'v3' : 'v2c';
      c.snmp = { enabled: !/\b(?:disable|disabled|off|false|no)\b/i.test(l), version, communities: community ? [community] : [], accessRestrictions: [], lineStart: i + 1, lineEnd: i + 1 };
    }

    if (/^\s*(?:hostname|system-name)\s*[=: ]\s*\S+/i.test(l)) c.hostname = l.match(/(?:hostname|system-name)\s*[=: ]\s*(\S+)/i)?.[1] ?? c.hostname;
    if (/\bsyslog\b/i.test(l) && !/\b(?:disable|disabled|off|false|no)\b/i.test(l)) c.loggingAndTime.syslogConfigured = true;
    if (/\bntp\b/i.test(l) && !/\b(?:disable|disabled|off|false|no)\b/i.test(l)) c.loggingAndTime.ntpConfigured = true;
    if (/^\s*no\s+logging\b/i.test(l)) c.loggingAndTime.localLoggingEnabled = false;

    const weakCrypto = l.match(/\b(des|3des|triple-des|md5|sha1|rc4|arcfour|dh[-_ ]?group[-_ ]?(?:1|2|5))\b/ig);
    if (weakCrypto?.length) {
      c.vpnTunnels.push({ name: `generic-crypto-line-${i + 1}`, type: 'ipsec', encryption: weakCrypto, hashes: weakCrypto.filter(x => /md5|sha1/i.test(x)), lineStart: i + 1, lineEnd: i + 1 });
    }

    if (/^\s*#?\s*PermitRootLogin\s+yes\b/i.test(l)) c.services.push({ name: 'ssh-root-login', enabled: true, listenAddresses: [sshSettings.listenaddress ?? '0.0.0.0/0'], lineStart: i + 1, lineEnd: i + 1 });
    if (/^\s*#?\s*PasswordAuthentication\s+yes\b/i.test(l)) c.services.push({ name: 'ssh-password-auth', enabled: true, listenAddresses: [sshSettings.listenaddress ?? '0.0.0.0/0'], lineStart: i + 1, lineEnd: i + 1 });
    if (/^\s*#?\s*Protocol\s+1\b/i.test(l)) c.services.push({ name: 'ssh', enabled: true, version: 'SSHv1', listenAddresses: ['sshd_config'], lineStart: i + 1, lineEnd: i + 1 });
    if (/^\s*#?\s*(?:Ciphers|MACs|KexAlgorithms)\s+.*\b(?:des|3des|rc4|arcfour|sha1|diffie-hellman-group1)\b/i.test(l)) {
      c.services.push({ name: 'ssh-weak-crypto', enabled: true, listenAddresses: ['sshd_config'], encryption: l.split(/\s+/).slice(1), lineStart: i + 1, lineEnd: i + 1 });
    }

    if (/^\s*(?:allow|permit|accept|pass).*0\.0\.0\.0\/0/i.test(l)) c.parseWarnings.push({ line: i + 1, code: 'GENERIC_WILDCARD_ALLOW', message: 'Potential unrestricted allow statement found; verify parser interpretation.' });
  });

  addGenericSecrets(c, raw);
  return c;
}
