import type { AuditResult } from '../core/schema';
export function exportJson(result: AuditResult): string { return JSON.stringify(result, null, 2); }
function csvCell(value: unknown): string {
  const text = Array.isArray(value) ? value.join('; ') : String(value ?? '');
  // Prefix formula-like values so spreadsheet software treats untrusted config text as data.
  const safe = /^[\s\u0000-\u001f]*[=+@-]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}
export function exportCsv(result: AuditResult): string {
  const headers = ['id', 'fingerprint', 'ruleId', 'severity', 'title', 'description', 'recommendation', 'lineStart', 'lineEnd', 'evidence', 'compliance', 'status'];
  return [headers.join(','), ...result.findings.map(f => headers.map(h => csvCell((f as unknown as Record<string, unknown>)[h])).join(','))].join('\r\n');
}
