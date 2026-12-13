import type { Finding, NormalizedConfig } from '../core/schema';
import { addressSetsOverlap, cidrOverlaps } from '../core/ipMath';
import { hashText } from '../parsers/helpers';
import { complianceFor } from './rules/complianceMap';
const untrusted = new Set(['guest', 'iot', 'dmz', 'wan']); const protectedZones = new Set(['lan', 'mgmt']);
function inferredZone(ranges: NormalizedConfig['firewallRules'][number]['srcAddresses'], interfaces: NormalizedConfig['interfaces'], allowed: Set<string>): string {
  if (!ranges.length || ranges.some(range => range.kind === 'any' || /^(?:all|any|0\.0\.0\.0\/0|\*)$/i.test(range.value))) return 'unknown';
  const zones = new Set<string>();
  for (const intf of interfaces) if (intf.address && allowed.has(intf.zone)) {
    try { if (addressSetsOverlap(ranges, [{ kind: 'cidr', value: intf.address }])) zones.add(intf.zone); }
    catch { /* Ignore malformed interface prefixes and preserve the unknown zone. */ }
  }
  return zones.size === 1 ? [...zones][0] : 'unknown';
}
export function analyzeVlanLeaks(c: NormalizedConfig): Finding[] {
  const out: Finding[] = [];
  for (const original of c.firewallRules.filter(x => x.enabled && x.action === 'allow')) {
    const srcZone = original.srcZone !== 'unknown' ? original.srcZone : inferredZone(original.srcAddresses, c.interfaces, untrusted);
    const dstZone = original.dstZone !== 'unknown' ? original.dstZone : inferredZone(original.dstAddresses, c.interfaces, protectedZones);
    if (!untrusted.has(srcZone) || !protectedZones.has(dstZone)) continue;
    const r = original;
    const fp = hashText(`zone-leak|${r.id}|${srcZone}|${dstZone}`);
    out.push({ id: `ZONE_LEAK-${fp}`, fingerprint: fp, ruleId: 'ZONE_LEAK', title: `${srcZone.toUpperCase()} to ${dstZone.toUpperCase()} traffic is allowed`, description: `Rule ${r.id} permits traffic from a less-trusted zone to a protected internal or management zone. Zone context is ${r.srcZone === 'unknown' || r.dstZone === 'unknown' ? 'partly inferred from interface subnets' : 'explicit in the parsed rule'}.`, recommendation: 'Deny by default between trust zones. Add narrowly scoped application exceptions with source/destination objects, logging and explicit ownership.', severity: srcZone === 'wan' || dstZone === 'mgmt' ? 'critical' : 'high', originalSeverity: srcZone === 'wan' || dstZone === 'mgmt' ? 'critical' : 'high', layer: 3, category: 'segmentation', lineStart: r.lineStart, lineEnd: r.lineEnd, evidence: [`${srcZone} -> ${dstZone}`, `rule:${r.id}`], compliance: complianceFor('SEGMENTATION'), confidence: r.srcZone !== 'unknown' && r.dstZone !== 'unknown' ? 0.9 : 0.78, compensatingControls: [], ruleRef: r.id });
  }
  const protectedInterfaces = c.interfaces.filter(i => protectedZones.has(i.zone) && i.address);
  for (const nat of c.natRules.filter(n => n.type === 'dnat' && n.internalAddress)) {
    const match = protectedInterfaces.find(i => { try { return cidrOverlaps(nat.internalAddress!, i.address!); } catch { return i.address === nat.internalAddress; } });
    if (match) {
      const fp = hashText(`nat-zone-leak|${nat.id}|${nat.internalAddress}|${match.name}`);
      out.push({ id: `DNAT_TO_PROTECTED_ZONE-${fp}`, fingerprint: fp, ruleId: 'DNAT_TO_PROTECTED_ZONE', title: 'Inbound NAT maps traffic into a protected network', description: `DNAT rule ${nat.id} targets ${nat.internalAddress}, which overlaps interface ${match.name} (${match.zone}).`, recommendation: 'Validate the business need, restrict external source ranges and destination ports, and place published services in a dedicated DMZ where feasible.', severity: 'high', originalSeverity: 'high', layer: 3, category: 'segmentation', lineStart: nat.lineStart, lineEnd: nat.lineEnd, evidence: [nat.id, nat.internalAddress!, match.name], compliance: complianceFor('SEGMENTATION'), confidence: 0.84, compensatingControls: [] });
    }
  }
  return out;
}
