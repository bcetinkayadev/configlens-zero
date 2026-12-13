import { emptyConfig, type NormalizedConfig } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports, splitLogicalLines } from './helpers';
export function parseLinux(raw: string): NormalizedConfig {
  const c = emptyConfig('linux', raw); let order = 0; let ssh: Record<string, string> = {}; let sshLineStart = Number.MAX_SAFE_INTEGER; let sshLineEnd = 1;
  for (const item of splitLogicalLines(raw)) {
    const line = item.text; if (!line || line.startsWith('#')) continue;
    const sshm = line.match(/^([A-Za-z][\w]+)\s+(.+)$/);
    if (sshm && /^(PermitRootLogin|PasswordAuthentication|Protocol|Ciphers|MACs|KexAlgorithms|MaxAuthTries|Port|ListenAddress)$/i.test(sshm[1])) { ssh[sshm[1].toLowerCase()] = sshm[2].trim(); sshLineStart = Math.min(sshLineStart, item.lineStart); sshLineEnd = Math.max(sshLineEnd, item.lineEnd); }
    if (/^-A\s+(INPUT|FORWARD|OUTPUT)\b/.test(line)) {
      const chain = line.match(/^-A\s+(\S+)/)?.[1] ?? 'INPUT'; const src = line.match(/(?:^|\s)-s\s+(\S+)/)?.[1] ?? 'all';
      const dst = line.match(/(?:^|\s)-d\s+(\S+)/)?.[1] ?? 'all'; const proto = line.match(/(?:^|\s)-p\s+(tcp|udp|icmp)/)?.[1] ?? 'ip';
      const port = line.match(/--dport\s+(\S+)/)?.[1] ?? 'all'; const target = line.match(/(?:^|\s)-j\s+(ACCEPT|DROP|REJECT)/i)?.[1] ?? 'ACCEPT';
      const log = /-j\s+LOG\b/.test(line); const rate = /--limit\b/.test(line);
      c.firewallRules.push(makeRule({ id: `iptables-${++order}`, order, name: line.match(/--comment\s+"([^"]+)"/)?.[1], chain, srcAddresses: addresses(src), dstAddresses: addresses(dst), services: ports(port, proto), action: normalizeAction(target), loggingEnabled: log, rateLimitAttached: rate, lineStart: item.lineStart, lineEnd: item.lineEnd, comment: line }));
    }
    if (/^\s*Status:\s+active/i.test(line)) c.parseWarnings.push({ line: item.lineStart, code: 'UFW_ACTIVE', message: 'UFW status is active; review individual rule lines in the imported output.' });
    const ufw = line.match(/^\s*(\d+(?::\d+)?\/(?:tcp|udp))\s+(ALLOW|DENY|REJECT)\s+(IN|OUT)\s+(.*)$/i);
    if (ufw) c.firewallRules.push(makeRule({ id: `ufw-${++order}`, order, srcZone: 'unknown', dstZone: 'unknown', srcAddresses: addresses(ufw[4]), dstAddresses: [{ kind: 'any', value: '0.0.0.0/0' }], services: ports(ufw[1].split('/')[0], ufw[1].split('/')[1]), action: normalizeAction(ufw[2]), lineStart: item.lineStart, lineEnd: item.lineEnd, name: `UFW ${ufw[3]}` }));
    if (/^\s*#?\s*server\s+/i.test(line) || /^\s*#?\s*pool\s+/i.test(line)) c.loggingAndTime.ntpConfigured = true;
    if (/^\s*\*\.\*\s+@/i.test(line)) c.loggingAndTime.syslogConfigured = true;
  }
  if (Object.keys(ssh).length) {
    const allowRoot = ssh.permitrootlogin?.toLowerCase();
    const sshVersion = ssh.protocol === '1' ? 'SSHv1' : ssh.protocol === '2' ? 'SSHv2' : ssh.protocol;
    if (allowRoot === 'yes') c.services.push({ name: 'ssh-root-login', enabled: true, listenAddresses: [ssh.listenaddress ?? '0.0.0.0/0'], version: sshVersion, encryption: [...(ssh.ciphers ?? '').split(',')], lineStart: sshLineStart, lineEnd: sshLineEnd });
    if (ssh.passwordauthentication?.toLowerCase() === 'yes') c.services.push({ name: 'ssh-password-auth', enabled: true, listenAddresses: [ssh.listenaddress ?? '0.0.0.0/0'], version: sshVersion, encryption: [...(ssh.ciphers ?? '').split(',')], lineStart: sshLineStart, lineEnd: sshLineEnd });
    const ciphers = `${ssh.ciphers ?? ''} ${ssh.macs ?? ''} ${ssh.kexalgorithms ?? ''}`;
    if (/\b(?:3des|des|arcfour|hmac-sha1|diffie-hellman-group1-sha1)\b/i.test(ciphers)) c.services.push({ name: 'ssh-weak-crypto', enabled: true, listenAddresses: ['sshd_config'], version: sshVersion, encryption: ciphers.split(/[ ,]+/), lineStart: sshLineStart, lineEnd: sshLineEnd });
  }
  addGenericSecrets(c, raw); return c;
}
