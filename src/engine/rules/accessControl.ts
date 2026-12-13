import type { Finding, FirewallRule, NormalizedConfig, Severity } from '../../core/schema';
import { hashText } from '../../parsers/helpers';
import { complianceFor } from './complianceMap';

const sensitivePorts = new Map([[3389, 'RDP'], [445, 'SMB'], [1433, 'Microsoft SQL Server'], [3306, 'MySQL'], [5432, 'PostgreSQL'], [8291, 'MikroTik Winbox'], [2375, 'Docker API'], [22, 'SSH']]);
const anyAddress = (list: FirewallRule['srcAddresses']) => !list.length || list.some(a => a.kind === 'any' || /^(all|any|0\.0\.0\.0\/0|\*)$/i.test(a.value));
const fullServiceSet = (rule: FirewallRule) => !rule.services.length || rule.services.some(p => p.protocol === 'ip' || (p.start === 0 && p.end === 65535));

export function accessControlRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  const add = (ruleId: string, title: string, desc: string, severity: Severity, rule: FirewallRule, recommendation: string, controls: string[] = []) => {
    const evidence = [
      `rule:${rule.id}`,
      `source:${rule.srcAddresses.map(x => x.value).join(',') || 'implicit-any'}`,
      `destination:${rule.dstAddresses.map(x => x.value).join(',') || 'implicit-any'}`,
      `services:${rule.services.map(x => `${x.protocol}:${x.start}-${x.end}`).join(',') || 'implicit-any'}`,
    ];
    let final = severity;
    if (controls.length >= 2) final = severity === 'critical' ? 'medium' : severity === 'high' ? 'low' : severity;
    else if (controls.length === 1 && severity === 'critical') final = 'high';
    const fingerprint = hashText(`${ruleId}|${evidence.join('|')}`);
    out.push({
      id: `${ruleId}-${fingerprint}`, fingerprint, ruleId, title, description: desc, recommendation,
      severity: final, originalSeverity: severity, layer: 1, category: 'access',
      lineStart: rule.lineStart, lineEnd: rule.lineEnd, evidence, compliance: complianceFor('ACCESS_WILDCARD'),
      confidence: 0.92, compensatingControls: controls, ruleRef: rule.id,
    });
  };

  for (const r of c.firewallRules.filter(r => r.enabled)) {
    const srcAny = anyAddress(r.srcAddresses), dstAny = anyAddress(r.dstAddresses);
    const controls: string[] = [];
    if (!srcAny) controls.push('Source network is explicitly restricted');
    if (r.ipsOrUtmAttached) controls.push('IPS/UTM profile attached');
    if (r.rateLimitAttached) controls.push('Rate limiting attached');
    if (r.loggingEnabled) controls.push('Rule logging enabled');

    const fullAny = srcAny && dstAny && fullServiceSet(r);
    if (r.action === 'allow' && fullAny) {
      add('ANY_TO_ANY_ALLOW', 'Allow rule permits any source to any destination', 'An enabled allow rule uses wildcard source, destination and service scope. This can defeat segmentation and least-privilege controls.', 'critical', r, 'Replace broad scope with named source and destination subnets and only required protocols/ports. Confirm application dependencies before changing the rule.', controls);
    }

    if (r.action === 'allow' && srcAny) {
      for (const p of r.services) {
        const names = [...sensitivePorts.entries()].filter(([port]) => port >= p.start && port <= p.end && (p.protocol === 'tcp' || p.protocol === 'ip'));
        if (names.length) {
          add('SENSITIVE_PORT_EXPOSED', `Sensitive service exposed: ${names.map(x => x[1]).join(', ')}`, `Rule ${r.id} allows ${names.map(x => `${x[1]} (${x[0]})`).join(', ')} from an unrestricted source scope. Destination and service context should be validated against the operational design.`, 'critical', r, 'Restrict source addresses to approved management/application hosts; add MFA or bastion controls where applicable. If business-required, retain a documented exception and expiry.', controls.filter(x => x !== 'Source network is explicitly restricted'));
        }
      }
    }

    const sensitiveOrBroad = fullAny || r.services.some(p => [...sensitivePorts.keys()].some(port => port >= p.start && port <= p.end));
    if (!r.loggingEnabled && (sensitiveOrBroad || r.action === 'deny' && (srcAny || dstAny))) {
      add('RULE_LOGGING_DISABLED', 'Important firewall rule has logging disabled', `Rule ${r.id} is an enabled ${r.action} rule with broad or sensitive traffic scope, but logging is not enabled. This limits auditability and incident investigation.`, 'medium', r, 'Enable appropriately filtered rule logging and centralized retention. Consider volume and sensitive-data exposure before enabling verbose logs.');
    }
  }

  for (const r of c.firewallRules.filter(x => !x.enabled)) {
    const fingerprint = hashText(`disabled|${r.id}`);
    out.push({ id: `DISABLED_RULE-${fingerprint}`, fingerprint, ruleId: 'DISABLED_RULE', title: 'Disabled firewall rule retained in configuration', description: `Rule ${r.id} is disabled. Stale rules can create operational ambiguity and may be re-enabled unintentionally.`, recommendation: 'Confirm the rule is no longer required and remove it under change control.', severity: 'info', originalSeverity: 'info', layer: 3, category: 'hygiene', lineStart: r.lineStart, lineEnd: r.lineEnd, evidence: [r.id], compliance: complianceFor('ACCESS_WILDCARD'), confidence: 0.8, compensatingControls: [], ruleRef: r.id });
  }
  return out;
}
