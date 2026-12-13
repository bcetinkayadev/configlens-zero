import type { FirewallRule, Finding, NormalizedConfig } from '../core/schema';
import { addressSetContains, portSetContains } from '../core/ipMath';
import { hashText } from '../parsers/helpers';
import { complianceFor } from './rules/complianceMap';
function sameScope(a: FirewallRule, b: FirewallRule): boolean {
  if ((a.chain ?? '') !== (b.chain ?? '')) return false;
  return a.srcZone === b.srcZone && a.dstZone === b.dstZone;
}
function covers(a: FirewallRule, b: FirewallRule): boolean {
  try { return sameScope(a, b) && addressSetContains(a.srcAddresses, b.srcAddresses) && addressSetContains(a.dstAddresses, b.dstAddresses) && portSetContains(a.services, b.services); }
  catch { return false; }
}
export function analyzeShadowedRules(c: NormalizedConfig): Finding[] {
  const out: Finding[] = []; const rules = c.firewallRules.filter(r => r.enabled).sort((a, b) => a.order - b.order);
  for (let i = 0; i < rules.length; i++) for (let j = i + 1; j < rules.length; j++) {
    const first = rules[i], later = rules[j]; if (!covers(first, later)) continue;
    const sameAction = first.action === later.action;
    const ruleId = sameAction ? 'REDUNDANT_RULE' : 'SHADOWED_RULE';
    const fingerprint = hashText(`${ruleId}|${first.id}|${later.id}`);
    out.push({ id: `${ruleId}-${fingerprint}`, fingerprint, ruleId, title: sameAction ? `Rule ${later.id} is redundant` : `Rule ${later.id} is shadowed by ${first.id}`, description: `Earlier rule ${first.id} (order ${first.order}, ${first.action}) mathematically covers the source, destination and service sets of later rule ${later.id} (order ${later.order}, ${later.action}) in the same chain/scope.`, recommendation: sameAction ? `Confirm intent, then remove duplicate rule ${later.id} under change control.` : `Review ordering: rule ${later.id} is not reachable for the covered traffic while rule ${first.id} remains earlier. Do not reorder without validating policy intent.`, severity: sameAction ? 'low' : 'high', originalSeverity: sameAction ? 'low' : 'high', layer: 3, category: 'hygiene', lineStart: later.lineStart, lineEnd: later.lineEnd, evidence: [`earlier:${first.id}#${first.order}`, `later:${later.id}#${later.order}`, `same-action:${sameAction}`], compliance: complianceFor('ACCESS_WILDCARD'), confidence: 0.96, compensatingControls: [], ruleRef: later.id });
  }
  return out;
}
