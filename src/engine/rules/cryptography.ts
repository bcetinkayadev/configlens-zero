import type { Finding, NormalizedConfig, Severity } from '../../core/schema';
import { hashText } from '../../parsers/helpers';
import { complianceFor } from './complianceMap';
const weak = /\b(des|3des|triple-des|md5|sha1|rc4|arcfour|dh[-_ ]?group[-_ ]?(?:1|2|5)|group1|group2|group5)\b/i;
export function cryptographyRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  const add = (id: string, title: string, evidence: string[], lineStart: number, lineEnd: number, description: string) => {
    const fingerprint = hashText(`${id}|${evidence.join('|')}`);
    out.push({ id: `${id}-${fingerprint}`, fingerprint, ruleId: id, title, description, recommendation: 'Replace legacy algorithms with currently approved cryptographic suites; validate interoperability and plan a controlled migration before enforcement.', severity: 'high', originalSeverity: 'high', layer: 1, category: 'crypto', lineStart, lineEnd, evidence, compliance: complianceFor('CRYPTO_WEAK'), confidence: 0.88, compensatingControls: [] });
  };
  for (const vpn of c.vpnTunnels) { const found = [...vpn.encryption, ...vpn.hashes, ...(vpn.dhGroup && /^(1|2|5)$/.test(vpn.dhGroup) ? [`DH Group ${vpn.dhGroup}`] : vpn.dhGroup ? [vpn.dhGroup] : [])].filter(x => weak.test(x)); if (found.length) add('WEAK_VPN_CRYPTO', `Weak VPN cryptography in ${vpn.name}`, found, vpn.lineStart, vpn.lineEnd, `VPN tunnel ${vpn.name} references legacy cryptographic algorithms or weak DH groups.`); }
  for (const svc of c.services) { const found = (svc.encryption ?? []).filter(x => weak.test(x)); if (found.length || (svc.name.toLowerCase().startsWith('ssh') && /v1/i.test(svc.version ?? ''))) add('WEAK_SERVICE_CRYPTO', `Weak cryptography in ${svc.name}`, found.length ? found : [svc.version ?? 'SSHv1'], svc.lineStart, svc.lineEnd, `Service ${svc.name} advertises a legacy protocol or cryptographic primitive.`); }
  return out;
}
