# Security Policy

## Scope

ConfigLens Zero is a local-first defensive configuration review tool. It is not designed to connect to, scan, authenticate to, or change live network devices. It reads user-selected text files in the browser and emits review artifacts.

## Data handling

- Configuration content is processed in browser memory and a dedicated Web Worker.
- No application backend, database, analytics SDK, remote parser, or telemetry collector is included.
- Production CSP includes `connect-src 'none'` and disallows object embedding.
- Baseline exceptions are stored in this browser's `localStorage` only. They may contain user-entered business justification and should be treated as local sensitive data.
- The service worker caches same-origin application assets. It does not persist uploaded configuration files, audit results, or reports.
- Exported files may contain sensitive configuration details. Review and mask them before sharing.

## Reporting a vulnerability

Please do not publish sensitive configuration samples, real credentials, private keys, or customer device exports in a public issue. For a security issue in the application itself, contact the repository maintainers through a private GitHub Security Advisory. Include the affected version, browser/runtime, reproduction steps, and impact. Redact all secrets and network identifiers.

## Operational limitations

Parser coverage is intentionally documented as a subset of vendor syntax. A successful parse is not proof that every active rule or implicit platform default was understood. Line mapping for XML is approximate. Generic secret and service matches can be false positives. Findings and CLI templates require human validation against the target software release and approved change process.

## Release hygiene

Before releasing, maintainers should run `npm run test`, `npm run build`, inspect the production bundle for unexpected network-capable dependencies, review the CSP, and validate offline behavior in a clean browser profile. Any dependency update should be reviewed for install scripts, runtime network calls, and license changes.
