# Verification status

The source tree was checked in the delivery workspace on 14 December 2026.

## Checks completed

- `npm run typecheck:core` — passed with strict TypeScript settings.
- Dedicated Worker TypeScript check — passed with strict settings and DOM/WebWorker libraries.
- React/TSX application, components, test sources and Vite config syntax/type-shape check — passed using temporary ambient declarations because third-party packages were unavailable. This is not a substitute for the dependency-backed production typecheck.
- Compiled-core smoke checks — passed for vendor detection, all six included sample configurations, audit generation, JSON/SARIF/Markdown exporters, IP/CIDR and port-range edge cases, rule shadowing, drift comparisons and CSV formula-injection neutralization.
- Parser regression checks — passed for FortiGate multi-community SNMP and SNMPv3, RouterOS SNMP community/source restrictions and missing community handling, Cisco mixed SNMPv2c/v3 and ACL source resolution, pfSense disabled SNMP state, secret masking and related cases.

The included six synthetic samples produced 74 findings in the smoke run. The drift fixture produced 6 added, 2 resolved and 2 unchanged findings in that run.

## Checks not completed in this workspace

- `npm run test` could not start because `vitest` was not installed (`vitest: not found`).
- `npm run build` could not start because installed type packages and Vite client declarations were unavailable (`@types/node`, `vite/client`, and `vitest/globals`).
- Dependency installation was attempted, but the environment could not resolve `registry.npmjs.org` (`EAI_AGAIN`).

After installing dependencies in an environment with npm registry access, run:

```bash
npm install
npm run test
npm run build
```

Do not publish a production deployment until those dependency-backed commands pass in CI. Parser coverage is intentionally documented in `README.md`; vendor exports vary by firmware and not every platform feature or object reference can be inferred from arbitrary text exports.
