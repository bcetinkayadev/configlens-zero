import { describe, expect, it } from 'vitest';
import { ipv4ToUint32, uint32ToIPv4, cidrToRange, isSubnetOf, cidrOverlaps, parseIPv4Wildcard, parsePortRange, portSetContains, addressSetContains } from '../core/ipMath';
describe('IPv4 and CIDR math', () => {
  it('round-trips IPv4 values', () => { expect(uint32ToIPv4(ipv4ToUint32('192.168.1.10'))).toBe('192.168.1.10'); });
  it('computes /24 and /0 ranges', () => { expect(cidrToRange('192.168.1.9/24')).toEqual({ start: ipv4ToUint32('192.168.1.0'), end: ipv4ToUint32('192.168.1.255') }); expect(cidrToRange('0.0.0.0/0').end).toBe(0xffffffff); });
  it('checks subnet containment and overlap', () => { expect(isSubnetOf('10.0.1.0/24', '10.0.0.0/16')).toBe(true); expect(cidrOverlaps('10.0.0.0/24', '10.0.0.128/25')).toBe(true); expect(cidrOverlaps('10.0.0.0/24', '10.0.1.0/24')).toBe(false); });
  it('supports IOS wildcard masks', () => { expect(parseIPv4Wildcard('10.1.2.0', '0.0.0.255')).toEqual({ start: ipv4ToUint32('10.1.2.0'), end: ipv4ToUint32('10.1.2.255') }); expect(() => parseIPv4Wildcard('10.0.0.0', '0.0.5.255')).toThrow(); });
  it('validates port ranges', () => { expect(parsePortRange('80-443')).toMatchObject({ start: 80, end: 443 }); expect(() => parsePortRange('65536')).toThrow(); });
  it('checks address and service set coverage', () => { expect(addressSetContains([{ kind: 'cidr', value: '10.0.0.0/8' }], [{ kind: 'cidr', value: '10.1.2.0/24' }])).toBe(true); expect(portSetContains([{ protocol: 'tcp', start: 1, end: 65535 }], [{ protocol: 'tcp', start: 443, end: 443 }])).toBe(true); });
});

it('checks union coverage across adjacent address and port ranges', () => {
  expect(addressSetContains(
    [{ kind: 'cidr', value: '10.0.0.0/9' }, { kind: 'cidr', value: '10.128.0.0/9' }],
    [{ kind: 'cidr', value: '10.0.0.0/8' }],
  )).toBe(true);
  expect(portSetContains(
    [{ protocol: 'tcp', start: 1, end: 50 }, { protocol: 'tcp', start: 51, end: 100 }],
    [{ protocol: 'tcp', start: 1, end: 100 }],
  )).toBe(true);
});

it('rejects malformed IPv4, invalid wildcard masks and inverted port ranges', () => {
  expect(() => ipv4ToUint32('256.0.0.1')).toThrow();
  expect(() => parseIPv4Wildcard('10.0.0.0', '0.0.5.255')).toThrow();
  expect(() => parsePortRange('100-80')).toThrow();
});
