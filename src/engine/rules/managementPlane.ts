import type { Finding, NormalizedConfig, Severity } from '../../core/schema';
import { hashText } from '../../parsers/helpers';
import { complianceFor } from './complianceMap';

const clearTextServices = new Set(['telnet', 'http', 'ftp']);
const broadRiskyServices = new Set(['winbox', 'api', 'ftp']);

export function managementPlaneRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  const add = (ruleId: string, title: string, desc: string, severity: Severity, lineStart: number, lineEnd: number, evidence: string[], recommendation: string) => {
    const fingerprint = hashText(`${ruleId}|${evidence.join('|')}`);
    out.push({
      id: `${ruleId}-${fingerprint}`, fingerprint, ruleId, title, description: desc, recommendation,
      severity, originalSeverity: severity, layer: 1, category: 'management', lineStart, lineEnd,
      evidence, compliance: complianceFor(ruleId === 'SNMP_LEGACY' ? 'SNMP_LEGACY' : 'MANAGEMENT_TELNET'),
      confidence: 0.9, compensatingControls: [],
    });
  };

  for (const intf of c.interfaces.filter(i => i.zone === 'wan' && i.status !== 'down')) {
    for (const svc of intf.managementServices) {
      const normalized = svc.toLowerCase();
      if (clearTextServices.has(normalized)) {
        add('WAN_CLEAR_MGMT', `WAN interface exposes ${normalized.toUpperCase()} management`, `${intf.name} permits ${normalized} management from a WAN-designated interface. This is a clear-text or legacy management path.`, 'critical', intf.lineStart, intf.lineEnd, [intf.name, normalized], 'Disable the clear-text service on WAN. Use a dedicated management network and encrypted administrative access.');
      } else if (normalized === 'ssh') {
        add('WAN_SSH_MGMT', 'SSH management is enabled on a WAN interface', `${intf.name} permits SSH management on a WAN-designated interface. SSH is encrypted, but public exposure increases brute-force and credential-stuffing risk.`, 'high', intf.lineStart, intf.lineEnd, [intf.name, normalized], 'Prefer a VPN or dedicated management plane; otherwise restrict SSH to explicit trusted source addresses, enforce MFA where supported, and monitor authentication events.');
      } else if (normalized === 'snmp') {
        add('WAN_SNMP_MGMT', 'SNMP management is enabled on a WAN interface', `${intf.name} permits SNMP management from a WAN-designated interface.`, 'high', intf.lineStart, intf.lineEnd, [intf.name, normalized], 'Remove SNMP from WAN interfaces and permit it only from trusted monitoring collectors using SNMPv3 with authentication and privacy.');
      }
    }
  }

  for (const svc of c.services.filter(s => s.enabled)) {
    const name = svc.name.toLowerCase();
    const sourceRestricted = (svc.sourceRestriction ?? []).length > 0 && !(svc.sourceRestriction ?? []).some(x => x.kind === 'any' || /^(?:all|any|0\.0\.0\.0\/0|\*)$/i.test(x.value));
    const broad = svc.listenAddresses.some(a => /^(?:0\.0\.0\.0(?:\/0)?|::|all|\*)$/i.test(a)) && !sourceRestricted;
    if (name === 'telnet' && broad) add('TELNET_BROAD', 'Telnet management listener is broadly bound', 'Telnet carries credentials and sessions without transport encryption; the listener has no visible source restriction.', 'critical', svc.lineStart, svc.lineEnd, [svc.name, ...svc.listenAddresses], 'Disable Telnet and use SSHv2 restricted to trusted management hosts.');
    if (name === 'http' && broad) add('HTTP_BROAD', 'Plain HTTP management listener is broadly bound', 'HTTP management is not protected in transit and appears bound to all interfaces.', 'high', svc.lineStart, svc.lineEnd, [svc.name, ...svc.listenAddresses], 'Disable HTTP management or restrict it to a dedicated management subnet; prefer HTTPS with current TLS.');
    if (name === 'ftp' && broad) add('FTP_BROAD', 'FTP service is broadly bound', 'Traditional FTP does not protect credentials or file contents in transit.', 'high', svc.lineStart, svc.lineEnd, [svc.name, ...svc.listenAddresses], 'Disable FTP or replace it with a secure file-transfer protocol and restrict access to trusted source networks.');
    if (name === 'ssh' && /v1/i.test(svc.version ?? '')) add('SSHV1', 'SSHv1 is enabled', 'The parsed SSH protocol version indicates SSHv1, which should not be used.', 'high', svc.lineStart, svc.lineEnd, [svc.version ?? 'SSHv1'], 'Require SSH protocol version 2 and modern key exchange, cipher and MAC algorithms.');
    if (name === 'ssh-root-login') add('SSH_ROOT_LOGIN', 'SSH root login is permitted', 'The SSH daemon configuration permits direct root authentication. This increases the impact of password or key compromise.', broad ? 'critical' : 'high', svc.lineStart, svc.lineEnd, [svc.name, svc.version ?? 'unknown'], 'Disable direct root login and use a named administrator account with least privilege and audited privilege elevation.');
    if (name === 'ssh-password-auth') add('SSH_PASSWORD_AUTH', 'SSH password authentication is enabled', 'Password-based SSH authentication is enabled; enforce key-based authentication or a centrally managed MFA-backed access path where supported.', broad ? 'high' : 'medium', svc.lineStart, svc.lineEnd, [svc.name, svc.version ?? 'unknown'], 'Prefer modern public-key authentication and restrict SSH access to approved management sources; retain password access only with a documented business reason and compensating controls.');
    if (broadRiskyServices.has(name) && broad) add('MGMT_BROAD_LISTENER', `${svc.name} listener has no visible source restriction`, `The ${svc.name} management/service listener is bound broadly.`, 'high', svc.lineStart, svc.lineEnd, [svc.name, ...svc.listenAddresses], 'Restrict the listener to trusted administrative addresses and disable it when unused.');
  }

  if (c.snmp?.enabled) {
    const hasWeakCommunity = c.snmp.communities.some(x => /^(public|private)$/i.test(x));
    const legacyVersion = c.snmp.version === 'v1' || c.snmp.version === 'v2c';
    const unrestricted = c.snmp.accessRestrictions.length === 0 || c.snmp.accessRestrictions.some(x => /^(?:all|any|0\.0\.0\.0\/0|\*)$/i.test(x));
    if (legacyVersion || hasWeakCommunity || unrestricted) {
      const reasons = [legacyVersion ? `SNMP ${c.snmp.version}` : '', hasWeakCommunity ? 'default community' : '', unrestricted ? 'no source restriction' : ''].filter(Boolean);
      add('SNMP_LEGACY', 'SNMP uses a legacy or weakly restricted configuration', `SNMP is enabled with ${reasons.join(', ')}. Management data or device control may be exposed to unauthorized clients.`, 'high', c.snmp.lineStart, c.snmp.lineEnd, [c.snmp.version, ...c.snmp.communities], 'Migrate to SNMPv3 with authentication and privacy, unique credentials, and explicit manager source ACLs.');
    }
  }
  return out;
}
