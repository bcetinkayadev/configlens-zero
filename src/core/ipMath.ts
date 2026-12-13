export interface IPv4Range { start: number; end: number }
export interface NumericRange { start: number; end: number }
const UINT32_MAX = 0xffffffff;

export function ipv4ToUint32(ip: string): number {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) throw new Error(`Invalid IPv4 address: ${ip}`);
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) throw new Error(`Invalid IPv4 octet: ${part}`);
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) throw new Error(`IPv4 octet out of range: ${part}`);
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

export function uint32ToIPv4(value: number): string {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) throw new Error('IPv4 integer must be an unsigned 32-bit integer');
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

export function cidrToRange(cidr: string): IPv4Range {
  const [ip, prefixText, extra] = cidr.trim().split('/');
  if (!ip || extra !== undefined) throw new Error(`Invalid CIDR: ${cidr}`);
  const address = ipv4ToUint32(ip);
  const prefix = prefixText === undefined ? 32 : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) throw new Error(`Invalid CIDR prefix: ${prefixText}`);
  const mask = prefix === 0 ? 0 : (UINT32_MAX << (32 - prefix)) >>> 0;
  const start = (address & mask) >>> 0;
  const size = 2 ** (32 - prefix);
  return { start, end: start + size - 1 };
}

export function isSubnetOf(child: string, parent: string): boolean {
  const a = cidrToRange(child), b = cidrToRange(parent);
  return a.start >= b.start && a.end <= b.end;
}

export function rangesOverlap(a: IPv4Range, b: IPv4Range): boolean {
  return a.start <= b.end && b.start <= a.end;
}

export function cidrOverlaps(a: string, b: string): boolean {
  return rangesOverlap(cidrToRange(a), cidrToRange(b));
}

export function parseIPv4Wildcard(address: string, wildcard: string): IPv4Range {
  const ip = ipv4ToUint32(address), wc = ipv4ToUint32(wildcard);
  const mask = (~wc) >>> 0;
  // IOS wildcard masks are the inverse of a contiguous network mask.
  if (((wc + 1) & wc) !== 0) throw new Error(`Non-contiguous wildcard mask: ${wildcard}`);
  const start = (ip & mask) >>> 0;
  return { start, end: (start | wc) >>> 0 };
}

export function parsePortRange(value: string | number, protocol: string = 'tcp'): NumericRange & { protocol: string } {
  const text = String(value).trim().toLowerCase();
  const match = text.match(/^(\d+)(?:\s*[-:]\s*(\d+))?$/);
  if (!match) throw new Error(`Invalid port range: ${value}`);
  const start = Number(match[1]), end = Number(match[2] ?? match[1]);
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end > 65535 || start > end) {
    throw new Error(`Port range out of bounds: ${value}`);
  }
  return { start, end, protocol: protocol.toLowerCase() };
}

export function numericRangeContains(a: NumericRange, b: NumericRange): boolean {
  return a.start <= b.start && a.end >= b.end;
}

export function numericRangesOverlap(a: NumericRange, b: NumericRange): boolean {
  return a.start <= b.end && b.start <= a.end;
}

function coveredByUnion(target: NumericRange, candidates: NumericRange[]): boolean {
  let cursor = target.start;
  for (const range of candidates.slice().sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (range.end < cursor) continue;
    if (range.start > cursor) return false;
    if (range.end >= target.end) return true;
    cursor = range.end + 1;
  }
  return false;
}

export function portSetContains(
  parent: Array<{ protocol: string; start: number; end: number }>,
  child: Array<{ protocol: string; start: number; end: number }>,
): boolean {
  const normalizedParent = parent.map(p => ({ ...p, protocol: p.protocol.toLowerCase() }));
  const normalizedChild = child.map(p => ({ ...p, protocol: p.protocol.toLowerCase() }));
  if (normalizedChild.some(p => p.protocol === 'ip')) return normalizedParent.some(p => p.protocol === 'ip');
  if (!normalizedChild.length) return normalizedParent.some(p => p.protocol === 'ip');
  return normalizedChild.every(c => {
    const compatible = normalizedParent.filter(p => p.protocol === 'ip' || p.protocol === c.protocol);
    return coveredByUnion(c, compatible);
  });
}

function addressRange(value: string): IPv4Range | null {
  try { return cidrToRange(value.includes('/') ? value : `${value}/32`); }
  catch { return null; }
}

export function addressSetContains(
  parent: Array<{ kind: string; value: string }>,
  child: Array<{ kind: string; value: string }>,
): boolean {
  if (parent.some(p => p.kind === 'any' || /^(all|any|0\.0\.0\.0\/0|\*)$/i.test(p.value))) return true;
  if (!child.length || child.some(c => c.kind === 'any' || /^(all|any|0\.0\.0\.0\/0|\*)$/i.test(c.value))) return false;
  return child.every(c => {
    const target = addressRange(c.value);
    if (!target) return parent.some(p => p.value === c.value);
    const ranges = parent.filter(p => p.kind !== 'any').map(p => addressRange(p.value)).filter((x): x is IPv4Range => x !== null);
    return coveredByUnion(target, ranges);
  });
}

export function addressSetsOverlap(
  a: Array<{ kind: string; value: string }>,
  b: Array<{ kind: string; value: string }>,
): boolean {
  if (a.some(x => x.kind === 'any' || /^(all|any|0\.0\.0\.0\/0|\*)$/i.test(x.value))
    || b.some(x => x.kind === 'any' || /^(all|any|0\.0\.0\.0\/0|\*)$/i.test(x.value))) return true;
  return a.some(x => b.some(y => {
    const xr = addressRange(x.value), yr = addressRange(y.value);
    return xr && yr ? rangesOverlap(xr, yr) : x.value === y.value;
  }));
}
