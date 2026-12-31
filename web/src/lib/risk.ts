/* One scale for every screen; the limits match device_risk_score() in the engine. */
export const RISK_HIGH = 60;
export const RISK_MEDIUM = 35;

/* Ports not scanned and no traffic seen: a 0 would look like "safe". */
export function riskText(score: number, label?: string): string {
  return label === 'NOT MEASURED' ? '—' : String(score);
}
