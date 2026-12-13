import type { Finding, NormalizedConfig } from '../../core/schema';
import { hashText } from '../../parsers/helpers';
import { complianceFor } from './complianceMap';
export function credentialRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  const add = (id: string, title: string, evidence: string[], lineStart: number, lineEnd: number, description: string, severity: Finding['severity'] = 'critical') => {
    const fingerprint = hashText(`${id}|${evidence.join('|')}`);
    out.push({ id: `${id}-${fingerprint}`, fingerprint, ruleId: id, title, description, recommendation: 'Remove embedded credentials from configuration backups; rotate exposed secrets, use a managed secret store, and restrict administrator accounts to trusted hosts.', severity, originalSeverity: severity, layer: 1, category: 'credentials', lineStart, lineEnd, evidence, compliance: complianceFor('CREDENTIALS'), confidence: 0.93, compensatingControls: [] });
  };
  for (const u of c.users) {
    const unrestrictedHosts = u.trustedHosts.length === 0 || u.trustedHosts.some(host => /^(?:all|any|0\.0\.0\.0(?:\/0)?|\*)$/i.test(host.trim()));
    if (['plaintext', 'type7', 'md5'].includes(u.passwordHash)) add('WEAK_PASSWORD_STORAGE', `Weak credential storage for ${u.username}`, [u.username, u.passwordHash], u.lineStart, u.lineEnd, `Account ${u.username} uses ${u.passwordHash} password representation, which is unsuitable for secure credential storage.`);
    if (/^(admin|root|administrator|ubnt)$/i.test(u.username) && unrestrictedHosts) add('DEFAULT_ADMIN_UNRESTRICTED', `Privileged default-style account ${u.username} has no trusted-host restriction`, [u.username], u.lineStart, u.lineEnd, `A privileged or common administrator account has no visible source IP restriction.`, 'high');
  }
  for (const s of c.secretsFound) {
    const masked = s.value.length > 6 ? `${s.value.slice(0, 2)}••••${s.value.slice(-2)}` : '••••';
    add(s.kind === 'private-key' ? 'PRIVATE_KEY_IN_CONFIG' : s.kind === 'plaintext-password' ? 'PLAINTEXT_SECRET' : 'EMBEDDED_TOKEN', `Potential ${s.label} in configuration`, [masked, `line:${s.lineStart}`], s.lineStart, s.lineEnd, `A value matching a ${s.label} pattern was found. Pattern matches may include benign text; verify locally before sharing the report.`);
  }
  return out;
}
