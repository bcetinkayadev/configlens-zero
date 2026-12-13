import type { EnvironmentProfile, Finding } from '../core/schema';
export type ScoreCategories = 'management' | 'access' | 'crypto' | 'logging' | 'hygiene';
const penalties: Record<Finding['severity'], number> = { critical: 18, high: 9, medium: 4, low: 1.5, info: 0.3 };
const weights: Record<EnvironmentProfile, Record<ScoreCategories, number>> = {
  enterprise: { management: 1.2, access: 1.25, crypto: 1.1, logging: 1.05, hygiene: 0.9 },
  datacenter: { management: 1.05, access: 1.25, crypto: 1.25, logging: 1.1, hygiene: 0.9 },
  smb: { management: 1.1, access: 1.2, crypto: 1, logging: 0.95, hygiene: 0.95 },
  homelab: { management: 0.9, access: 0.95, crypto: 0.9, logging: 0.75, hygiene: 0.8 },
};
const categoryFor = (f: Finding): ScoreCategories => f.category === 'management' ? 'management' : f.category === 'crypto' || f.category === 'credentials' ? 'crypto' : f.category === 'logging' ? 'logging' : f.category === 'hygiene' || f.category === 'segmentation' ? 'hygiene' : 'access';
export function calculateScore(findings: Finding[], profile: EnvironmentProfile) {
  const sums: Record<ScoreCategories, number> = { management: 0, access: 0, crypto: 0, logging: 0, hygiene: 0 };
  const counts: Record<ScoreCategories, number> = { management: 0, access: 0, crypto: 0, logging: 0, hygiene: 0 };
  for (const f of findings) { const cat = categoryFor(f); sums[cat] += penalties[f.severity] * weights[profile][cat] * Math.max(0.4, Math.min(1, f.confidence)); counts[cat]++; }
  const categoryScores = Object.fromEntries((Object.keys(sums) as ScoreCategories[]).map(k => [k, Math.max(0, Math.round(100 - Math.min(100, sums[k])))])) as Record<ScoreCategories, number>;
  const totalPenalty = Object.values(sums).reduce((a, b) => a + b, 0);
  const score = Math.max(0, Math.min(100, Math.round(100 - Math.min(100, totalPenalty))));
  return { score, categoryScores, counts };
}
