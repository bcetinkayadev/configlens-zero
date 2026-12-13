import { parseCisco } from './cisco';

export function parseRuijie(raw: string) {
  const c = parseCisco(raw, 'ruijie');
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  lines.forEach((line, index) => {
    const n = index + 1;
    if (/^\s*enable service telnet-server\b/i.test(line)) {
      c.services.push({ name: 'telnet', enabled: true, listenAddresses: ['0.0.0.0/0'], lineStart: n, lineEnd: n });
    }
    if (/^\s*enable service web-server\b/i.test(line)) {
      c.services.push({ name: 'http', enabled: true, listenAddresses: ['0.0.0.0/0'], lineStart: n, lineEnd: n });
    }
    const webmaster = line.match(/^\s*webmaster level\s+(\d+)\s+(?:password|secret)\s+(\S+)/i);
    if (webmaster) {
      c.users.push({ username: 'webmaster', privilege: webmaster[1], passwordHash: /\bpassword\b/i.test(line) ? 'plaintext' : 'unknown', trustedHosts: [], lineStart: n, lineEnd: n });
    }
    if (/^\s*nfpp\s+(?:enable|.*)/i.test(line)) {
      c.parseWarnings.push({ line: n, code: 'RUIJIE_NFPP', message: 'Ruijie NFPP protection configuration detected; validate the configured thresholds and coverage.' });
    }
    if (/\bport-security\b/i.test(line)) {
      c.parseWarnings.push({ line: n, code: 'PORT_SECURITY', message: 'Port-security configuration detected; validate its violation action and interface scope.' });
    }
    if (/^\s*vlan\s+(\d+)/i.test(line)) {
      const id = Number(line.match(/^\s*vlan\s+(\d+)/i)?.[1]);
      if (Number.isInteger(id)) c.parseWarnings.push({ line: n, code: 'VLAN_DECLARATION', message: `VLAN ${id} declared; interface membership is evaluated separately.` });
    }
  });
  return c;
}
