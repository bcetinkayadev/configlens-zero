ConfigLens Zero - MikroTik parser fix

Replace these files in your existing project, preserving the folder structure:
- src/parsers/mikrotik.ts
- src/tests/parsers.test.ts
- package.json

The package.json pins these dependency versions:
- vite 6.4.6
- vitest 4.1.12

Then run from the project root:
  npm install
  npm audit
  npm run test
  npm run build

This patch fixes RouterOS `/ip service` selectors such as:
  set [find name=telnet] disabled=no address=10.20.30.0/24

It also handles quoted `find where name="www"` selectors and repeated set
statements without creating duplicate service records.
