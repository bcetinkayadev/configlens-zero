import type { Vendor } from './schema';
export interface Detection { vendor: Vendor; confidence: number; evidence: string[] }

const signatures: Array<{ vendor: Vendor; tests: RegExp[] }> = [
  { vendor: 'fortigate', tests: [/^\s*config\s+(?:system\s+(?:global|interface|admin|snmp)|firewall\s+(?:policy|vip|address)|vpn\s+ipsec)\b/im, /^\s*set\s+(?:srcintf|dstintf|allowaccess|logtraffic)\b/im, /^\s*next\s*$/im] },
  { vendor: 'mikrotik', tests: [/^\s*\/(?:ip|interface|system|user)\s+(?:firewall|service|address|vlan|identity|ntp|client)\b/im, /^\s*(?:add|set)\s+(?:chain|action|address-list|disabled|name)=/im, /^\s*\/ip\s+service\b/im] },
  { vendor: 'ruijie', tests: [/^\s*enable\s+service\s+(?:web-server|telnet-server)/im, /^\s*webmaster\s+level\s+/im, /^\s*nfpp\s+/im] },
  { vendor: 'cisco', tests: [/^\s*interface\s+(?:GigabitEthernet|FastEthernet|TenGig|Ethernet|Vlan)/im, /^\s*(?:ip\s+access-list\s+(?:extended|standard)|access-list\s+\d+\s+(?:permit|deny))/im, /^\s*(?:snmp-server|line\s+vty|transport\s+input)\s+/im] },
  { vendor: 'pfsense', tests: [/<\s*pfsense\s*>/i, /<\s*opnsense\s*>/i, /<filter>\s*<rule>/i] },
  { vendor: 'linux', tests: [/^\s*#?\s*PermitRootLogin\s+/im, /^\s*#?\s*PasswordAuthentication\s+/im, /^\s*(?:-A\s+(?:INPUT|FORWARD)|-P\s+INPUT|\*filter)/m, /^\s*Status:\s+active/im] },
];

export function detectVendor(raw: string, _filename = ''): Detection {
  const text = raw.slice(0, 2_000_000);
  const scored = signatures.map(signature => {
    const evidence = signature.tests.filter(pattern => pattern.test(text)).map(pattern => pattern.source.replace(/\\s\+/g, ' '));
    return { vendor: signature.vendor, confidence: evidence.length / signature.tests.length, evidence };
  }).sort((a, b) => b.confidence - a.confidence);
  const winner = scored[0];
  if (winner && winner.confidence >= 0.34) return { ...winner, confidence: Math.min(0.99, winner.confidence * 0.72 + 0.25) };
  return { vendor: 'generic', confidence: 0.15, evidence: ['No sufficiently strong content signature; generic fallback selected. File extension is not trusted.'] };
}
