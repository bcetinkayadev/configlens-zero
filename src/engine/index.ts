import type { AuditResult, EnvironmentProfile, Finding, NormalizedConfig } from '../core/schema';
import { managementPlaneRules } from './rules/managementPlane';
import { accessControlRules } from './rules/accessControl';
import { cryptographyRules } from './rules/cryptography';
import { credentialRules } from './rules/credentials';
import { loggingHygieneRules } from './rules/loggingHygiene';
import { analyzeShadowedRules } from './shadowAnalyzer';
import { analyzeVlanLeaks } from './vlanLeakAnalyzer';
import { calculateScore } from './scoring';
import { attachRemediation } from './remediation';
import { hashText } from '../parsers/helpers';
import { complianceFor } from './rules/complianceMap';
export function runAudit(config: NormalizedConfig, profile: EnvironmentProfile = 'enterprise'): AuditResult {
  const parseFindings: Finding[] = config.parseWarnings.map(warning => {
    const ruleId = `PARSE_WARNING_${warning.code.replace(/[^A-Z0-9_]/gi, '_').toUpperCase()}`;
    const fingerprint = hashText(`${ruleId}|${warning.line}|${warning.message}`);
    const severity = /INVALID|MALFORMED|ERROR/i.test(warning.code) ? 'medium' as const : 'low' as const;
    return { id: `${ruleId}-${fingerprint}`, fingerprint, ruleId, title: `Parser review: ${warning.code}`, description: 'The parser reported a format or interpretation warning. Review the highlighted source lines; incomplete parsing can hide additional risks.', recommendation: 'Inspect the raw configuration around the reported line and verify that all relevant sections were parsed before relying on this assessment.', severity, originalSeverity: severity, layer: 3 as const, category: 'configuration' as const, lineStart: warning.line, lineEnd: warning.line, evidence: [`line:${warning.line}`, `warning:${warning.code}`], compliance: complianceFor('CONFIG_REVIEW'), confidence: 0.7, compensatingControls: [] };
  });
  const findings: Finding[] = [
    ...managementPlaneRules(config), ...accessControlRules(config), ...cryptographyRules(config),
    ...credentialRules(config), ...loggingHygieneRules(config), ...analyzeShadowedRules(config), ...analyzeVlanLeaks(config), ...parseFindings,
  ];
  const enriched = attachRemediation(config, findings);
  const { score, categoryScores } = calculateScore(enriched, profile);
  return { config, findings: enriched, score, categoryScores, generatedAt: new Date().toISOString(), profile };
}
export * from './driftEngine';
