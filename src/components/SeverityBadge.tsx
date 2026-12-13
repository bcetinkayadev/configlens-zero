import type { Severity } from '../core/schema';
export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severity-badge sev-${severity}`}>{severity}</span>;
}
