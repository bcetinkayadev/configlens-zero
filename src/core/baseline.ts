import type { RiskException } from './schema';

const STORAGE_KEY = 'configlens-zero:baseline:v1';
export type Baseline = Record<string, RiskException>;

function isValidException(key: string, value: unknown): value is RiskException {
  if (!/^[a-f0-9]{8,16}$/i.test(key) || !value || typeof value !== 'object') return false;
  const candidate = value as Partial<RiskException>;
  return candidate.fingerprint === key
    && typeof candidate.reason === 'string'
    && candidate.reason.trim().length > 0
    && candidate.reason.length <= 1000
    && typeof candidate.expiresAt === 'string'
    && Number.isFinite(Date.parse(candidate.expiresAt))
    && typeof candidate.createdAt === 'string'
    && Number.isFinite(Date.parse(candidate.createdAt));
}

export function loadBaseline(): Baseline {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return Object.fromEntries(Object.entries(parsed).filter(([key, value]) => isValidException(key, value))) as Baseline;
  } catch {
    return {};
  }
}

export function saveBaseline(value: Baseline): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(value));
}

export function applyBaseline<T extends { fingerprint: string; exception?: RiskException; status?: string }>(findings: T[], baseline: Baseline): T[] {
  return findings.map(f => {
    const exception = baseline[f.fingerprint];
    if (!exception || !isValidException(f.fingerprint, exception)) return f;
    const expired = Date.parse(exception.expiresAt) <= Date.now();
    return { ...f, exception, status: expired ? 'expired' : 'accepted' };
  });
}

export function importBaseline(raw: string): Baseline {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Baseline must be a JSON object keyed by finding fingerprint.');
  }
  const entries = Object.entries(parsed);
  if (entries.length > 5000) throw new Error('Baseline cannot contain more than 5,000 exception entries.');
  for (const [key, value] of entries) {
    if (!isValidException(key, value)) throw new Error(`Invalid baseline entry: ${key}`);
  }
  return parsed as Baseline;
}
