import { describe, expect, it } from 'vitest';
import { emptyConfig } from '../core/schema';
import { makeRule } from '../parsers/helpers';
import { analyzeShadowedRules } from '../engine/shadowAnalyzer';
import { compareAudits } from '../engine/driftEngine';
import { runAudit } from '../engine';
import { applyBaseline, importBaseline } from '../core/baseline';
const rule = (id: string, order: number, action: 'allow' | 'deny' = 'allow') => makeRule({ id, order, action, chain: 'INPUT', srcAddresses: [{ kind: 'cidr', value: '10.0.0.0/8' }], dstAddresses: [{ kind: 'any', value: '0.0.0.0/0' }], services: [{ protocol: 'tcp', start: 1, end: 65535 }], lineStart: order, lineEnd: order });
describe('shadow and drift analysis', () => {
  it('identifies a later rule covered by an earlier opposite-action rule', () => { const c = emptyConfig(); c.firewallRules = [rule('A', 1, 'deny'), rule('B', 2, 'allow')]; expect(analyzeShadowedRules(c)[0]?.ruleId).toBe('SHADOWED_RULE'); });
  it('reports added and resolved fingerprints between audits', () => {
    const beforeConfig = emptyConfig(), afterConfig = emptyConfig(); beforeConfig.firewallRules = [rule('A', 1)];
    const before = runAudit(beforeConfig), after = runAudit(afterConfig); const drift = compareAudits(before, after); expect(drift.resolved.length).toBeGreaterThan(0);
  });
});

describe('baseline exceptions', () => {
  it('validates imported exception records and applies them by fingerprint', () => {
    const fingerprint = '0123456789abcdef';
    const entry = { fingerprint, reason: 'Approved maintenance path', expiresAt: '2099-01-01T00:00:00.000Z', createdAt: '2026-01-01T00:00:00.000Z' };
    const baseline = importBaseline(JSON.stringify({ [fingerprint]: entry }));
    const result = applyBaseline([{ fingerprint, status: undefined as string | undefined }], baseline);
    expect(result[0]?.status).toBe('accepted');
  });
  it('rejects malformed and unbounded exception dates', () => {
    expect(() => importBaseline(JSON.stringify({ abcdef1234567890: { fingerprint: 'abcdef1234567890', reason: 'x', expiresAt: 'never', createdAt: '2026-01-01' } }))).toThrow();
  });
});

import { accessControlRules } from '../engine/rules/accessControl';
import { analyzeVlanLeaks } from '../engine/vlanLeakAnalyzer';

describe('audit rule context and parser coverage', () => {
  it('finds any-to-any and sensitive port exposure with compensating-control severity reduction', () => {
    const c = emptyConfig();
    c.firewallRules = [makeRule({ id: 'wide', order: 1, lineStart: 12, lineEnd: 12 })];
    const findings = accessControlRules(c);
    expect(findings.map(f => f.ruleId)).toContain('ANY_TO_ANY_ALLOW');
    expect(findings.map(f => f.ruleId)).toContain('SENSITIVE_PORT_EXPOSED');
    expect(findings.map(f => f.ruleId)).toContain('RULE_LOGGING_DISABLED');
    c.firewallRules[0].ipsOrUtmAttached = true;
    c.firewallRules[0].rateLimitAttached = true;
    const compensated = accessControlRules(c).find(f => f.ruleId === 'SENSITIVE_PORT_EXPOSED');
    expect(compensated?.severity).toBe('medium');
  });

  it('does not infer a source zone from an any-address wildcard', () => {
    const c = emptyConfig();
    c.interfaces = [
      { name: 'guest0', address: '10.20.0.0/24', zone: 'guest', managementServices: [], status: 'up', lineStart: 1, lineEnd: 1 },
      { name: 'lan0', address: '10.30.0.0/24', zone: 'lan', managementServices: [], status: 'up', lineStart: 2, lineEnd: 2 },
    ];
    c.firewallRules = [makeRule({ id: 'any', order: 1, lineStart: 3, lineEnd: 3, srcZone: 'unknown', dstZone: 'unknown', srcAddresses: [{ kind: 'any', value: '0.0.0.0/0' }], dstAddresses: [{ kind: 'cidr', value: '10.30.0.0/24' }] })];
    expect(analyzeVlanLeaks(c)).toHaveLength(0);
  });

  it('surfaces parser warnings as review findings and attaches remediation guidance', () => {
    const c = emptyConfig();
    c.parseWarnings.push({ line: 9, code: 'INVALID_BLOCK', message: 'Unexpected end marker.' });
    const result = runAudit(c);
    const warning = result.findings.find(f => f.ruleId === 'PARSE_WARNING_INVALID_BLOCK');
    expect(warning?.severity).toBe('medium');
    expect(warning?.fix?.[0]).toContain('REVIEW REQUIRED');
    expect(warning?.rollback?.length).toBeGreaterThan(0);
  });
});
