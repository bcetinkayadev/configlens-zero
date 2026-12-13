import { emptyConfig, type Action, type FirewallRule, type PortRange, type SourceRange, type Zone } from '../core/schema';
export function zoneFrom(value?: string): Zone {
  const s = (value ?? '').toLowerCase();
  if (/wan|outside|internet|untrust|external/.test(s)) return 'wan';
  if (/guest|visitor/.test(s)) return 'guest';
  if (/dmz/.test(s)) return 'dmz';
  if (/mgmt|management|admin/.test(s)) return 'mgmt';
  if (/iot|camera|sensor/.test(s)) return 'iot';
  if (/lan|inside|trust|internal|corp/.test(s)) return 'lan';
  return 'unknown';
}
function tokens(value: string): string[] {
  const out: string[] = []; const re = /"([^"]+)"|'([^']+)'|([^,\s]+)/g; let match: RegExpExecArray | null;
  while ((match = re.exec(value))) out.push(match[1] ?? match[2] ?? match[3]);
  return out;
}
export function addresses(value?: string): SourceRange[] {
  if (!value || /^(all|any|anywhere|0\.0\.0\.0(?:\/0)?|\*)$/i.test(value.trim())) return [{ kind: 'any', value: '0.0.0.0/0' }];
  return tokens(value).filter(Boolean).map(v => ({ kind: v.includes('/') ? 'cidr' : 'address', value: v } as SourceRange));
}
export function ports(value?: string, protocol = 'tcp'): PortRange[] {
  if (!value || /^(all|any|ip)$/i.test(value.trim())) return [{ protocol: 'ip', start: 0, end: 65535 }];
  const names: Record<string, number> = { all: 0, ftp: 21, ssh: 22, telnet: 23, smtp: 25, dns: 53, domain: 53, http: 80, www: 80, https: 443, snmp: 161, ldap: 389, smb: 445, rdp: 3389, winbox: 8291, mysql: 3306, postgres: 5432, mssql: 1433, radius: 1812, radacct: 1813, tacacs: 49, ntp: 123, 'tcp-80': 80 };
  return tokens(value).map(part => {
    const [a, b] = part.split('-');
    const knownA = names[a.toLowerCase()]; const knownB = b ? names[b.toLowerCase()] : undefined;
    const start = knownA ?? Number(a); const end = b ? (knownB ?? Number(b)) : start;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end > 65535 || start > end) {
      return { protocol: 'unknown' as PortRange['protocol'], start: 0, end: 65535, name: part };
    }
    return { protocol: protocol.toLowerCase() as PortRange['protocol'], start, end };
  });
}
export function normalizeAction(value?: string): Action {
  const s = (value ?? '').toLowerCase();
  if (/deny|drop|block/.test(s)) return 'deny';
  if (/reject/.test(s)) return 'reject';
  return 'allow';
}
export function makeRule(input: Partial<FirewallRule> & Pick<FirewallRule, 'id' | 'order' | 'lineStart' | 'lineEnd'>): FirewallRule {
  return { enabled: true, srcZone: 'unknown', dstZone: 'unknown', srcAddresses: [{ kind: 'any', value: '0.0.0.0/0' }], dstAddresses: [{ kind: 'any', value: '0.0.0.0/0' }], services: [{ protocol: 'ip', start: 0, end: 65535 }], action: 'allow', loggingEnabled: false, ipsOrUtmAttached: false, rateLimitAttached: false, ...input };
}
export function splitLogicalLines(raw: string): Array<{ text: string; lineStart: number; lineEnd: number }> {
  const out: Array<{ text: string; lineStart: number; lineEnd: number }> = [];
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  let pending = '', start = 1;
  lines.forEach((line, i) => {
    const trimmed = line.trimEnd();
    if (!pending) start = i + 1;
    if (/\\\s*$/.test(trimmed)) pending += trimmed.replace(/\\\s*$/, ' ') + ' ';
    else { out.push({ text: (pending + trimmed).trim(), lineStart: start, lineEnd: i + 1 }); pending = ''; }
  });
  if (pending) out.push({ text: pending.trim(), lineStart: start, lineEnd: lines.length });
  return out;
}
export function addGenericSecrets(config: ReturnType<typeof emptyConfig>, raw: string): void {
  const seen = new Set<string>();
  const patterns: Array<{ kind: 'private-key' | 'psk' | 'token' | 'api-key' | 'plaintext-password'; label: RegExp }> = [
    { kind: 'private-key', label: /-----BEGIN [A-Z ]*PRIVATE KEY-----/i },
    { kind: 'psk', label: /(?:pre-shared-key|ipsec-psk|psk)\s*(?:=|:|\s)\s*["']?([^\s"']+)/i },
    { kind: 'token', label: /(?:token|secret|api[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token|authorization\s*:\s*Bearer)\s*[=:]?\s*["']?([A-Za-z0-9_\-./+=]{16,})/i },
    { kind: 'api-key', label: /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,})/ },
    { kind: 'plaintext-password', label: /(?:password|passwd|secret)\s*[=:]\s*["']?([^\s"']{4,})/i },
  ];
  const entropy = (value: string): number => {
    const counts = new Map<string, number>();
    for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
    return [...counts.values()].reduce((sum, count) => {
      const probability = count / value.length;
      return sum - probability * Math.log2(probability);
    }, 0);
  };
  raw.split(/\r?\n/).forEach((line, index) => {
    let matched = false;
    for (const pattern of patterns) {
      const match = line.match(pattern.label);
      if (!match) continue;
      const value = pattern.kind === 'private-key' ? 'PRIVATE KEY MATERIAL' : (match[1] ?? match[0]);
      const key = `${pattern.kind}:${value}`;
      if (!seen.has(key)) {
        seen.add(key);
        config.secretsFound.push({ kind: pattern.kind, label: pattern.kind.replace('-', ' '), value, lineStart: index + 1, lineEnd: index + 1, fingerprint: hashText(key) });
      }
      matched = true;
      break;
    }
    if (!matched) {
      const candidate = line.match(/(?:^|[\s"'])(?:key|credential|token|secret|client[_-]?secret)\s*[=:]\s*["']?([A-Za-z0-9_+\-/=]{24,})/i)?.[1];
      if (candidate && entropy(candidate) >= 3.5) {
        const key = `high-entropy:${candidate}`;
        if (!seen.has(key)) {
          seen.add(key);
          config.secretsFound.push({ kind: 'token', label: 'high entropy secret candidate', value: candidate, lineStart: index + 1, lineEnd: index + 1, fingerprint: hashText(key) });
        }
      }
    }
  });
}
export function hashText(input: string): string {
  let h1 = 0x811c9dc5, h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) { const code = input.charCodeAt(i); h1 ^= code; h1 = Math.imul(h1, 0x01000193); h2 ^= code + 0x9e3779b9 + (h2 << 6) + (h2 >>> 2); h2 = Math.imul(h2, 0x85ebca6b); }
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}
export function commentless(line: string): string { return line.replace(/\s+#.*$/, '').trim(); }
