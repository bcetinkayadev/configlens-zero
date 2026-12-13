import type { AuditResult, Finding } from '../core/schema';
export interface DriftResult { findings: Finding[]; added: Finding[]; resolved: Finding[]; unchanged: Finding[]; scoreDelta: number }
export function compareAudits(before: AuditResult, after: AuditResult): DriftResult {
  const oldMap = new Map(before.findings.map(f => [f.fingerprint, f])); const newMap = new Map(after.findings.map(f => [f.fingerprint, f]));
  const added = [...newMap.values()].filter(f => !oldMap.has(f.fingerprint)).map(f => ({ ...f, status: 'new' as const }));
  const resolved = [...oldMap.values()].filter(f => !newMap.has(f.fingerprint)).map(f => ({ ...f, status: 'resolved' as const }));
  const unchanged = [...newMap.values()].filter(f => oldMap.has(f.fingerprint)).map(f => ({ ...f, status: 'unchanged' as const }));
  return { findings: [...added, ...unchanged, ...resolved], added, resolved, unchanged, scoreDelta: after.score - before.score };
}
