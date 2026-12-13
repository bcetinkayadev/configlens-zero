import type { Finding, NormalizedConfig } from '../../core/schema';
import { hashText } from '../../parsers/helpers';
import { complianceFor } from './complianceMap';
export function loggingHygieneRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  const add = (id: string, title: string, desc: string, severity: Finding['severity']) => {
    const fingerprint = hashText(`${id}|${c.vendor}|${c.hostname ?? ''}`);
    out.push({ id: `${id}-${fingerprint}`, fingerprint, ruleId: id, title, description: desc, recommendation: 'Configure centralized, access-controlled logging and reliable time synchronization; verify retention, alerting and clock drift.', severity, originalSeverity: severity, layer: 1, category: 'logging', lineStart: 1, lineEnd: Math.max(1, c.rawLineCount), evidence: [id], compliance: complianceFor('LOGGING'), confidence: 0.72, compensatingControls: [] });
  };
  if (!c.loggingAndTime.syslogConfigured) add('SYSLOG_MISSING', 'Centralized syslog destination not detected', 'No syslog destination was parsed. Local logs alone may be lost during device compromise or failure.', 'medium');
  if (!c.loggingAndTime.ntpConfigured) add('NTP_MISSING', 'NTP time synchronization not detected', 'No NTP source was parsed; inconsistent timestamps reduce forensic correlation quality.', 'medium');
  if (!c.loggingAndTime.localLoggingEnabled) add('LOCAL_LOGGING_DISABLED', 'Local logging appears disabled', 'The configuration contains an explicit local logging disable directive.', 'high');
  return out;
}
