import type { NormalizedConfig, Vendor } from '../core/schema';
import { detectVendor } from '../core/detector';
import { parseFortigate } from './fortigate';
import { parseMikrotik } from './mikrotik';
import { parseCisco } from './cisco';
import { parseRuijie } from './ruijie';
import { parsePfsense } from './pfsense';
import { parseLinux } from './linuxServer';
import { parseGeneric } from './genericFallback';
export { parseFortigate, parseMikrotik, parseCisco, parseRuijie, parsePfsense, parseLinux, parseGeneric };
export function parseConfig(raw: string, forcedVendor?: Vendor, filename = ''): { config: NormalizedConfig; detected: ReturnType<typeof detectVendor> } {
  const detected = detectVendor(raw, filename); const vendor = forcedVendor ?? detected.vendor;
  const parsers: Record<Vendor, (s: string) => NormalizedConfig> = {
    fortigate: parseFortigate, mikrotik: parseMikrotik, cisco: parseCisco, ruijie: parseRuijie,
    pfsense: parsePfsense, linux: parseLinux, generic: parseGeneric,
  };
  return { config: parsers[vendor](raw), detected: { ...detected, vendor } };
}
