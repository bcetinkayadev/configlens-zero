# ConfigLens Zero

**Browser-local security review for network and server configuration files.** ConfigLens Zero parses supported configuration formats, normalizes key objects, runs defensive configuration checks, identifies selected rule shadowing and zone leaks, compares two snapshots, and exports findings — without uploading configuration content.

> **Privacy boundary:** The application has no application backend, database, analytics SDK, remote parser API, or configuration upload endpoint. The production Content Security Policy sets `connect-src 'none'`. Initial website/static-asset downloads still occur when opening the hosted app; configuration text is kept in browser memory and is not sent with those requests. For offline use, open the app once and then disconnect.

## Features

- **Local-only analysis:** parsers and audit engine execute in a dedicated Web Worker. No configuration is sent through a request body or remote API. The service worker performs same-origin GET requests only to cache static application assets for offline use; there are no analytics or telemetry calls. Single-file and multi-file audits are supported (up to 10 files, 20 MiB per file, 60 MiB total).
- **Normalized model:** interfaces, firewall rules, NAT, services, accounts, SNMP, VPN, logging/time settings, parse warnings and secret-pattern matches share a normalized TypeScript model.
- **Parsers:** FortiGate hierarchical `config/edit/set/next/end`, RouterOS sections and line continuations, Cisco IOS-style interface/ACL/user/service statements, Ruijie extensions, pfSense/OPNsense XML, Linux SSHD/iptables/UFW text, and a generic pattern scanner.
- **Defensive analysis:** clear-text management listeners, legacy SNMP, SSHv1, weak credential representations, broad administrative listeners, high-risk network services, wildcard permits, logging/NTP gaps, weak VPN/service algorithms, mathematically covered rules, and selected trust-zone/NAT paths.
- **Context-aware review:** source restrictions, logging, IPS/UTM and rate limiting are surfaced as compensating controls. They can reduce finding severity but do not silently suppress evidence.
- **Drift and baseline:** compare before/after findings by stable fingerprint; store accepted-risk exceptions locally with a reason and expiry; import/export `baseline.json`.
- **Review-first remediation:** generates vendor-oriented CLI templates and rollback notes where the parsed context supports a safe template. Templates may contain placeholders and must be checked against the exact OS release and change plan; they are never executed by the app.
- **Exports:** Markdown, JSON, CSV, SARIF 2.1.0, and a print-ready report (use the browser print dialog to save as PDF).
- **Privacy view:** mask IPv4 addresses and credential-like values in the source pane and exported report data.
- **Profiles and interface:** Enterprise / Factory, Data Center, SMB / Office and HomeLab weighting profiles; English/Turkish; dark/light themes.
- **Offline-capable PWA:** service worker caches the application shell and same-origin static assets after the first visit.

## Architecture

```mermaid
flowchart TD
  A[User-selected local file or pasted text] --> B[Main thread: file handling and UI]
  B -->|postMessage| C[Dedicated Web Worker]
  C --> D[Vendor detector]
  D --> E[Vendor parser]
  E --> F[NormalizedConfig AST]
  F --> G[Rule checks]
  F --> H[Shadow analyzer]
  F --> I[Zone and NAT analyzer]
  F --> J[Drift engine]
  G --> K[Risk scoring and remediation templates]
  H --> K
  I --> K
  J --> K
  K -->|structured result| B
  B --> L[Local UI, baseline, exports]
```

### Project layout

```text
src/
  core/       schema, IPv4/CIDR/port math, detector, baseline
  parsers/    FortiGate, MikroTik, Cisco, Ruijie, pfSense, Linux, generic
  engine/     audit orchestration, defensive rules, shadow/drift/zone/scoring/remediation
  exporters/  Markdown, JSON/CSV, SARIF, CLI review bundle, print report, masking
  workers/    audit.worker.ts
  samples/    six synthetic device samples and before/after drift pair
  tests/      Vitest parser, math, shadow and drift tests
  components/ reusable UI components
  i18n/       English and Turkish strings
```

## Supported parser coverage

| Family | Input patterns currently parsed | Notes |
|---|---|---|
| FortiGate / FortiOS | `system global`, interfaces, admin, SNMP communities, firewall policy, VIP, IPsec phase 1, syslog and NTP settings | Object names are retained as references; address objects are not recursively resolved from every FortiOS release. |
| MikroTik RouterOS | `/ip address`, `/ip service`, `/ip firewall filter`, `/ip firewall nat`, `/interface vlan`, `/user`, `/snmp`, NTP and remote logging action | RouterOS exports vary by version; unrecognized properties remain in raw source. |
| Cisco IOS / IOS-XE | interfaces, IPv4 addresses, access-list entries, VTY Telnet, HTTP, SSH version, usernames, SNMP, NTP/logging and selected crypto statements | ACL parsing focuses on common extended/standard forms. Complex object-groups, IPv6 ACLs, named service objects and platform-specific policy constructs require additional adapters. |
| Ruijie RGOS | Cisco-like interfaces/ACLs plus web/Telnet service, webmaster, NFPP and port-security markers | Vendor-specific syntax varies across RGOS trains; check warnings and raw lines. |
| pfSense / OPNsense | XML system, interfaces, filter rules, NAT, SNMP and OpenVPN | Uses native `DOMParser` when available and an offline-safe restricted XML tree reader in workers. XML-derived source line ranges are approximate. |
| Linux | common `sshd_config` directives, `iptables-save` INPUT/FORWARD/OUTPUT rules, basic UFW status/rules, syslog/NTP markers | Does not attempt to emulate the complete netfilter ruleset or include-chain semantics. |
| Generic | common service exposure, allow statements, SNMP community markers, weak crypto terms, secret/private-key patterns | Pattern findings are lower-confidence and must be reviewed in context. |

## Quick start

Requirements: Node.js 20 or newer and npm.

```bash
npm install
npm run dev
```

Open the local URL printed by Vite. Select a demo, load one or multiple configuration text files, or paste text. Multi-file selections are analyzed sequentially in the Worker and can be inspected from the result tabs. Choose an environment profile and run the audit.

Production build and local preview:

```bash
npm run test
npm run build
npm run preview
```

Core TypeScript-only check (does not require React/Vite packages):

```bash
npm run typecheck:core
```

## Zero-upload verification

1. Open the hosted or locally served app.
2. Open DevTools → **Network** and clear the request list.
3. Load a demo or a local configuration file, run an audit, and export a report.
4. Confirm that no request contains the configuration file, pasted text, finding evidence, or report contents. Production CSP also disallows application-originated connections through `connect-src 'none'`.
5. For a stricter offline check, load the app once, disconnect the network, and reload. The service worker should serve previously cached same-origin assets.

The UI's zero-upload badge describes **configuration content**, not all browser traffic. When first visiting a hosted deployment, the browser necessarily downloads the HTML, JavaScript, CSS and other static application assets from the hosting origin.

## Live demo

A hosted demo becomes available at the GitHub Pages URL shown in the repository **Settings → Pages** after the first successful deployment workflow. The repository maintainer should add that exact URL here once the repository is published; no placeholder domain is advertised as an active deployment.

## GitHub Pages deployment

1. Push the repository to GitHub and set the default branch to `main` (or adjust workflow branch filters).
2. In **Settings → Pages**, select **GitHub Actions** as the build and deployment source.
3. Push to `main` or run the **Deploy to GitHub Pages** workflow manually.
4. The Vite relative asset base (`./`) supports project-site paths.

The CI workflows install dependencies, run Vitest and build the production bundle before deployment.

## Interpreting findings safely

ConfigLens Zero is a defensive review aid, not a certification product or a substitute for vendor-native validation. It cannot infer every object reference, routing path, implicit default, cloud control, or platform release-specific behavior from a partial text export. Parser warnings and line mappings should be reviewed. Test proposed changes in a lab or maintenance window, keep a verified backup, and validate the resulting policy on the target device. Do not apply generated CLI templates blindly.

Secret-pattern detections are heuristic. The application avoids sending the detected values to a server, but a local report may still include identifying configuration data unless masking is enabled. Review exports before sharing them.

## Verification status

See [VERIFICATION.md](VERIFICATION.md) for checks completed in the delivery workspace and the dependency-backed test/build steps that still need to run in CI.

## Security and privacy

See [SECURITY.md](SECURITY.md) for the threat model, disclosure process and limitations. The app stores accepted-risk exceptions in browser `localStorage` only; clearing browser storage removes them. Compliance labels are thematic references, not a claim of benchmark certification or complete control-by-control conformance. The service worker caches static application assets, not selected configuration files or audit outputs.

## License

MIT — see [LICENSE](LICENSE).
