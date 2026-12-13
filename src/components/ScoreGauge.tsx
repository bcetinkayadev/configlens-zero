import type { CSSProperties } from 'react';
function color(score: number): string { return score >= 85 ? '#31c48d' : score >= 65 ? '#e3b341' : score >= 40 ? '#f08c46' : '#f05252'; }
export function ScoreGauge({ score, label }: { score: number; label: string }) {
  return <div className="score-gauge" style={{ '--score': `${score * 3.6}deg`, '--score-color': color(score) } as CSSProperties}><div className="gauge-inner"><strong>{score}</strong><small>/ 100</small></div><span className="sr-only">{label}</span></div>;
}
