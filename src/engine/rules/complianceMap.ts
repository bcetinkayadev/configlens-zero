import type { ComplianceRef } from '../../core/schema';
export const COMPLIANCE: Record<string, ComplianceRef[]> = {
  MANAGEMENT_TELNET: [{ framework: 'CIS', control: 'Secure management protocols' }, { framework: 'NIST 800-53', control: 'AC-17 / SC-8' }, { framework: 'ISO 27001:2022', control: '8.20 / 8.24' }, { framework: 'KVKK', control: 'Teknik tedbirler: erişim güvenliği' }],
  SNMP_LEGACY: [{ framework: 'CIS', control: 'Network device management plane' }, { framework: 'NIST 800-53', control: 'CM-6 / SC-8' }, { framework: 'ISO 27001:2022', control: '8.20 / 8.24' }, { framework: 'KVKK', control: 'Teknik tedbirler: ağ güvenliği' }],
  ACCESS_WILDCARD: [{ framework: 'CIS', control: 'Firewall and access control rules' }, { framework: 'NIST 800-53', control: 'AC-4 / SC-7' }, { framework: 'ISO 27001:2022', control: '8.20 / 8.22' }, { framework: 'KVKK', control: 'Teknik tedbirler: erişim kontrolü' }],
  CREDENTIALS: [{ framework: 'CIS', control: 'Account and credential management' }, { framework: 'NIST 800-53', control: 'IA-5 / AC-6' }, { framework: 'ISO 27001:2022', control: '5.17 / 8.5' }, { framework: 'KVKK', control: 'Teknik tedbirler: kullanıcı hesap yönetimi' }],
  CRYPTO_WEAK: [{ framework: 'CIS', control: 'Cryptographic mechanisms' }, { framework: 'NIST 800-53', control: 'SC-8 / SC-13' }, { framework: 'ISO 27001:2022', control: '8.24' }, { framework: 'KVKK', control: 'Teknik tedbirler: iletişim güvenliği' }],
  LOGGING: [{ framework: 'CIS', control: 'Audit logging and time synchronization' }, { framework: 'NIST 800-53', control: 'AU-2 / AU-8 / AU-12' }, { framework: 'ISO 27001:2022', control: '8.15 / 8.17' }, { framework: 'KVKK', control: 'Teknik tedbirler: kayıt ve izleme' }],
  SEGMENTATION: [{ framework: 'CIS', control: 'Network segmentation' }, { framework: 'NIST 800-53', control: 'AC-4 / SC-7' }, { framework: 'ISO 27001:2022', control: '8.22' }, { framework: 'KVKK', control: 'Teknik tedbirler: ağ güvenliği' }],
  CONFIG_REVIEW: [{ framework: 'CIS', control: 'Secure configuration management' }, { framework: 'NIST 800-53', control: 'CM-6 / CM-8' }, { framework: 'ISO 27001:2022', control: '8.9 / 8.32' }, { framework: 'KVKK', control: 'Teknik tedbirler: güvenli yapılandırma' }],
};
export const complianceFor = (key: string): ComplianceRef[] => COMPLIANCE[key] ?? COMPLIANCE.ACCESS_WILDCARD;
