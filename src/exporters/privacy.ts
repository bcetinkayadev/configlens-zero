/** Redacts common credential forms and network identifiers for display/export. */
export function maskSensitiveText(raw: string): string {
  return raw
    .replace(/\bauthorization\s*:\s*Bearer\s+[^\s;]+/gi, 'authorization: Bearer [REDACTED]')
    // Cisco IOS commonly writes `secret 7 <type-7-value>`; FortiOS and RouterOS
    // also use whitespace-separated `set password`, `psksecret` and `community` forms.
    .replace(/\b(password|passwd|secret|psksecret|pre-shared-key|psk|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token|credential|key|community)\b\s*(?:=\s*|:\s*|\s+)(?:(?:ENC|\d{1,2})\s+)?(?:"[^"\n]*"|'[^'\n]*'|[^\s;#]+)/gi, '$1 [REDACTED]')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g, '[IP-REDACTED]')
    .replace(/\b(?:[A-F0-9]{1,4}:){2,7}[A-F0-9]{0,4}(?:\/\d{1,3})?\b/gi, '[IP-REDACTED]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gi, '-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----');
}
