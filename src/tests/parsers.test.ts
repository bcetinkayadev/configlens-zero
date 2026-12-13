import { describe, expect, it } from 'vitest';
import fortigate from '../samples/fortigate.conf?raw';
import mikrotik from '../samples/mikrotik.rsc?raw';
import cisco from '../samples/cisco-ios.conf?raw';
import ruijie from '../samples/ruijie-rgos.conf?raw';
import linux from '../samples/linux-server.conf?raw';
import pfsense from '../samples/pfsense.xml?raw';
import ruijieSample from '../samples/ruijie-rgos.conf?raw';
import { parseFortigate, parseMikrotik, parseCisco, parseRuijie, parseLinux, parsePfsense, parseGeneric } from '../parsers';
import { detectVendor } from '../core/detector';
describe('vendor parsers', () => {
  it('parses nested FortiGate policy and interfaces', () => { const c = parseFortigate(fortigate); expect(c.firewallRules.length).toBe(2); expect(c.interfaces.some(x => x.name === 'wan1')).toBe(true); expect(c.snmp?.version).toBe('v2c'); });
  it('parses RouterOS filter and service commands', () => { const c = parseMikrotik(mikrotik); expect(c.firewallRules.length).toBe(2); expect(c.services.some(x => x.name === 'telnet')).toBe(true); expect(c.natRules.length).toBe(1); });
  it('parses Cisco interfaces, ACLs and Type 7 credentials', () => { const c = parseCisco(cisco); expect(c.interfaces.length).toBeGreaterThan(1); expect(c.firewallRules.length).toBeGreaterThan(0); expect(c.users[0].passwordHash).toBe('type7'); });
  it('parses Ruijie management service commands', () => { const c = parseRuijie(ruijie); expect(c.services.some(x => x.name === 'telnet')).toBe(true); expect(c.parseWarnings.length).toBeGreaterThan(0); });
  it('parses Linux SSH and iptables rules', () => { const c = parseLinux(linux); expect(c.firewallRules.length).toBe(3); expect(c.services.some(x => x.name === 'ssh-root-login' && x.version === 'SSHv1')).toBe(true); expect(c.services.some(x => x.name === 'ssh-password-auth')).toBe(true); });
  it('parses pfSense XML inside a worker-compatible XML fallback', () => { const c = parsePfsense(pfsense); expect(c.firewallRules.length).toBe(2); expect(c.interfaces.length).toBe(2); expect(c.snmp?.communities).toContain('public'); });
  it('detects encrypted private-key blocks and high-entropy key assignments', () => { const c = parseGeneric('-----BEGIN ENCRYPTED PRIVATE KEY-----\nkey=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==\n'); expect(c.secretsFound.some(x => x.kind === 'private-key')).toBe(true); expect(c.secretsFound.some(x => x.label.includes('high entropy'))).toBe(true); });
  it('normalizes Cisco wildcard masks and detects Ruijie before Cisco-like signatures', () => { const c = parseCisco('ip access-list extended TEST\n permit tcp 10.9.0.0 0.0.0.255 any eq 22\n'); expect(c.firewallRules[0].srcAddresses[0].value).toBe('10.9.0.0/24'); expect(detectVendor(ruijieSample).vendor).toBe('ruijie'); });
});

it('treats RouterOS service address as a source restriction, not a bind address', () => {
  const c = parseMikrotik('/ip service\nset [find name=telnet] disabled=no address=10.20.30.0/24\n');
  const telnet = c.services.find(service => service.name === 'telnet');
  expect(telnet?.enabled).toBe(true);
  expect(telnet?.listenAddresses).toEqual(['0.0.0.0/0']);
  expect(telnet?.sourceRestriction?.[0]?.value).toBe('10.20.30.0/24');
});

it('supports quoted RouterOS find selectors and updates an existing service entry', () => {
  const c = parseMikrotik([
    '/ip service',
    'set [find where name="www"] disabled=yes',
    'set [find where name="www"] disabled=no address=192.0.2.0/24',
  ].join('\n'));
  const http = c.services.find(service => service.name === 'http');
  expect(c.services.filter(service => service.name === 'http')).toHaveLength(1);
  expect(http?.enabled).toBe(true);
  expect(http?.sourceRestriction?.[0]?.value).toBe('192.0.2.0/24');
});

it('uses content signatures rather than trusting a file extension', () => {
  expect(detectVendor('unknown vendor configuration\nsecret=not-a-real-secret', 'fortigate.conf').vendor).toBe('generic');
});

it('detects broad wildcard ACLs and weak crypto in generic configuration', () => {
  const c = parseGeneric('permit tcp any any eq 3389\nsnmp-server community public\nCiphers aes128-cbc,3des-cbc\n');
  expect(c.firewallRules.length).toBe(1);
  expect(c.snmp?.communities).toContain('public');
  expect(c.vpnTunnels.some(tunnel => tunnel.encryption.some(value => /3des/i.test(value)))).toBe(true);
});

it('resolves Cisco VTY and SNMP ACL references before treating them as source restrictions', () => {
  const c = parseCisco([
    'line vty 0 4',
    ' access-class MGMT in',
    ' transport input ssh',
    'snmp-server community private RO MGMT',
    'ip access-list standard MGMT',
    ' permit 10.0.0.0 0.0.0.255',
  ].join('\n'));
  const ssh = c.services.find(service => service.name === 'ssh');
  expect(ssh?.sourceRestriction?.[0]?.value).toBe('10.0.0.0/24');
  expect(c.snmp?.accessRestrictions).toContain('10.0.0.0/24');
  expect(c.parseWarnings.some(warning => warning.code === 'UNRESOLVED_SNMP_ACL')).toBe(false);
});

it('aggregates FortiGate SNMP communities and validates host netmasks', () => {
  const c = parseFortigate([
    'config system snmp community',
    ' edit 1',
    '  set name "public"',
    '  config hosts',
    '   edit 1',
    '    set ip 10.8.0.0 255.255.255.0',
    '   next',
    '  end',
    ' next',
    ' edit 2',
    '  set name "private"',
    ' next',
    'end',
  ].join('\n'));
  expect(c.snmp?.communities).toEqual(['public', 'private']);
  expect(c.snmp?.accessRestrictions).toContain('10.8.0.0/24');
});

it('does not invent a public SNMP community when RouterOS omits it', () => {
  const c = parseMikrotik('/snmp\nset enabled=yes\n');
  expect(c.snmp?.enabled).toBe(true);
  expect(c.snmp?.communities).toEqual([]);
});

it('parses FortiGate SNMPv3 users when no v2c community is configured', () => {
  const c = parseFortigate([
    'config system snmp user',
    ' edit "monitoring"',
    '  set security-level auth-priv',
    '  set auth-proto sha256',
    '  set priv-proto aes',
    ' next',
    'end',
  ].join('\n'));
  expect(c.snmp?.version).toBe('v3');
  expect(c.snmp?.communities).toEqual([]);
});

it('parses RouterOS SNMP community source restrictions and enabled state', () => {
  const c = parseMikrotik([
    '/snmp',
    'set enabled=yes',
    '/snmp community',
    'add name=monitoring addresses=10.4.0.0/24',
  ].join('\n'));
  expect(c.snmp?.enabled).toBe(true);
  expect(c.snmp?.communities).toContain('monitoring');
  expect(c.snmp?.accessRestrictions).toContain('10.4.0.0/24');
});

it('keeps legacy SNMP visible when Cisco has both v2c and v3 configured', () => {
  const c = parseCisco([
    'snmp-server group SECURE v3 priv',
    'snmp-server community public RO',
  ].join('\n'));
  expect(c.snmp?.version).toBe('v2c');
  expect(c.snmp?.communities).toContain('public');
});

it('retains the legacy RouterOS root SNMP community directive', () => {
  const c = parseMikrotik('/snmp\nset enabled=yes community=private\n');
  expect(c.snmp?.communities).toContain('private');
});
