import type { AuditResult } from '../core/schema';
export function exportCliBundle(result: AuditResult, selectedIds: string[]): string {
  const chosen = result.findings.filter(f => selectedIds.includes(f.id));
  return [`# ConfigLens Zero — REVIEW-ONLY remediation bundle`, `# Vendor: ${result.config.vendor}; Host: ${result.config.hostname ?? 'unknown'}`, `# Generated: ${result.generatedAt}`, `# Never paste without reviewing and testing in a maintenance window.`, '', '# === PROPOSED FIXES ===', ...chosen.flatMap(f => [`# ${f.title} (lines ${f.lineStart}-${f.lineEnd})`, ...(f.fix?.length ? f.fix : ['# No safe automatic CLI template exists for this finding; follow the recommendation manually.']), '']), '# === ROLLBACK / RESTORE NOTES ===', ...chosen.flatMap(f => [`# ${f.title}`, ...(f.rollback?.length ? f.rollback : ['# Restore the verified pre-change configuration backup.']), ''])].join('\n');
}
