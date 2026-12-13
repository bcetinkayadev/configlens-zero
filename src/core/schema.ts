export type Vendor = 'fortigate' | 'mikrotik' | 'cisco' | 'ruijie' | 'pfsense' | 'linux' | 'generic';
export type Zone = 'wan' | 'lan' | 'dmz' | 'guest' | 'mgmt' | 'iot' | 'unknown';
export type Action = 'allow' | 'deny' | 'reject';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Layer = 1 | 2 | 3;
export interface SourceRange { kind: 'any' | 'cidr' | 'address'; value: string }
export interface PortRange { protocol: 'tcp' | 'udp' | 'icmp' | 'ip' | 'unknown'; start: number; end: number; name?: string }
export interface SourceLocation { lineStart: number; lineEnd: number }
export interface NetworkInterface extends SourceLocation {
  name: string; address?: string; vlanId?: number; zone: Zone; managementServices: string[]; status: 'up' | 'down' | 'unknown';
}
export interface FirewallRule extends SourceLocation {
  order: number; id: string; name?: string; enabled: boolean; srcZone: Zone; dstZone: Zone;
  srcAddresses: SourceRange[]; dstAddresses: SourceRange[]; services: PortRange[]; action: Action;
  loggingEnabled: boolean; ipsOrUtmAttached: boolean; rateLimitAttached: boolean; comment?: string; chain?: string;
}
export interface NatRule extends SourceLocation {
  id: string; type: 'dnat' | 'snat' | 'masquerade'; externalInterface?: string; externalPort?: PortRange;
  internalAddress?: string; internalPort?: number; sourceRestriction?: SourceRange[]; comment?: string;
}
export interface ServiceConfig extends SourceLocation {
  name: string; enabled: boolean; listenAddresses: string[]; version?: string; encryption?: string[]; sourceRestriction?: SourceRange[];
}
export interface UserConfig extends SourceLocation {
  username: string; privilege?: string; passwordHash: 'plaintext' | 'md5' | 'type7' | 'sha256' | 'bcrypt' | 'unknown';
  trustedHosts: string[];
}
export interface SnmpConfig extends SourceLocation {
  enabled: boolean; version: 'v1' | 'v2c' | 'v3' | 'unknown'; communities: string[]; accessRestrictions: string[];
}
export interface VpnTunnel extends SourceLocation {
  name: string; type: 'ipsec' | 'ssl' | 'openvpn' | 'wireguard'; encryption: string[]; hashes: string[];
  dhGroup?: string; pfs?: boolean;
}
export interface LoggingAndTime { syslogConfigured: boolean; ntpConfigured: boolean; localLoggingEnabled: boolean }
export interface SecretFinding extends SourceLocation { kind: 'plaintext-password' | 'private-key' | 'psk' | 'token' | 'api-key'; label: string; value: string; fingerprint: string }
export interface ParseWarning { line: number; message: string; code: string }
export interface NormalizedConfig {
  vendor: Vendor; hostname?: string; osVersion?: string; rawLineCount: number; parseWarnings: ParseWarning[];
  interfaces: NetworkInterface[]; firewallRules: FirewallRule[]; natRules: NatRule[]; services: ServiceConfig[];
  users: UserConfig[]; snmp?: SnmpConfig; vpnTunnels: VpnTunnel[]; loggingAndTime: LoggingAndTime; secretsFound: SecretFinding[];
}
export interface ComplianceRef { framework: 'CIS' | 'NIST 800-53' | 'ISO 27001:2022' | 'KVKK'; control: string }
export interface Finding {
  id: string; fingerprint: string; ruleId: string; title: string; description: string; recommendation: string;
  severity: Severity; originalSeverity: Severity; layer: Layer; category: 'management' | 'access' | 'crypto' | 'credentials' | 'logging' | 'hygiene' | 'segmentation' | 'configuration';
  lineStart: number; lineEnd: number; evidence: string[]; compliance: ComplianceRef[]; confidence: number;
  compensatingControls: string[]; ruleRef?: string; fix?: string[]; rollback?: string[]; exception?: RiskException;
  status?: 'new' | 'resolved' | 'unchanged' | 'accepted' | 'expired';
}
export interface RiskException { fingerprint: string; reason: string; expiresAt: string; createdAt: string }
export type EnvironmentProfile = 'enterprise' | 'datacenter' | 'smb' | 'homelab';
export interface AuditResult {
  config: NormalizedConfig; findings: Finding[]; score: number;
  categoryScores: Record<'management' | 'access' | 'crypto' | 'logging' | 'hygiene', number>;
  generatedAt: string; profile: EnvironmentProfile;
}
export function emptyConfig(vendor: Vendor = 'generic', raw = ''): NormalizedConfig {
  return { vendor, rawLineCount: raw.length ? raw.split(/\r?\n/).length : 0, parseWarnings: [], interfaces: [], firewallRules: [], natRules: [], services: [], users: [], vpnTunnels: [], loggingAndTime: { syslogConfigured: false, ntpConfigured: false, localLoggingEnabled: true }, secretsFound: [] };
}
