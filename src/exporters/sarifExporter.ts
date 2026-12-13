import type { AuditResult } from '../core/schema';
const level = (s: string) => s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note';
export function exportSarif(result: AuditResult): string {
  const rules = [...new Map(result.findings.map(f => [f.ruleId, { id: f.ruleId, name: f.title, shortDescription: { text: f.title }, fullDescription: { text: f.description }, help: { text: f.recommendation }, defaultConfiguration: { level: level(f.severity) } }])).values()];
  const results = result.findings.map(f => ({ ruleId: f.ruleId, ruleIndex: rules.findIndex(r => r.id === f.ruleId), level: level(f.severity), message: { text: `${f.title}: ${f.description}` }, locations: [{ physicalLocation: { artifactLocation: { uri: 'uploaded-config.txt' }, region: { startLine: Math.max(1, f.lineStart), endLine: Math.max(f.lineStart, f.lineEnd) } } }], fingerprints: { 'configlens/fingerprint/v1': f.fingerprint }, properties: { severity: f.severity, recommendation: f.recommendation, compliance: f.compliance } }));
  return JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'ConfigLens Zero', rules } }, results }] }, null, 2);
}
