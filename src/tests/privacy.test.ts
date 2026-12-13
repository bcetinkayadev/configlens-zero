import { describe, expect, it } from 'vitest';
import { maskSensitiveText } from '../exporters/privacy';

describe('privacy masking', () => {
  it('masks credentials, IPv4 addresses and encrypted private key contents', () => {
    const source = 'api_key=AbCdEf1234567890\nkey=long-random-credential-0123456789\n10.0.0.12/24\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nSECRET-BLOCK\n-----END ENCRYPTED PRIVATE KEY-----';
    const result = maskSensitiveText(source);
    expect(result).not.toContain('AbCdEf1234567890');
    expect(result).not.toContain('10.0.0.12');
    expect(result).not.toContain('SECRET-BLOCK');
  });
});

import { exportCsv } from '../exporters/jsonCsvExporter';
import { emptyConfig } from '../core/schema';
import { runAudit } from '../engine';

it('neutralizes spreadsheet formula prefixes in exported CSV cells', () => {
  const result = runAudit(emptyConfig());
  result.findings = [{
    id: 'test', fingerprint: '0123456789abcdef', ruleId: 'TEST', title: '=HYPERLINK("https://example.invalid")',
    description: '+1+1', recommendation: '@SUM(A1:A2)', severity: 'low', originalSeverity: 'low',
    layer: 1, category: 'access', lineStart: 1, lineEnd: 1, evidence: ['-1+2'], compliance: [], confidence: 1,
    compensatingControls: [],
  }];
  const csv = exportCsv(result);
  expect(csv).toContain("'=HYPERLINK");
  expect(csv).toContain("'+1+1");
  expect(csv).toContain("'@SUM");
});

it('masks Cisco type-7 secrets and vendor-specific PSK directives', () => {
  const result = maskSensitiveText('username admin secret 7 070C285F4D06\nset psksecret ENC 6qXr9mF0ExampleValue\ncommunity private');
  expect(result).not.toContain('070C285F4D06');
  expect(result).not.toContain('6qXr9mF0ExampleValue');
  expect(result).not.toContain('community private');
});
