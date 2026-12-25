// Labels and small helpers shared across the console.

export const TYPE_LABEL = {
  BRUTE_FORCE: 'Brute force',
  DOS_FLOOD: 'DoS flood',
  DIRECTORY_SCAN: 'Directory scan',
  ANOMALY: 'Unclassified anomaly',
}

export const TYPE_HELP = {
  BRUTE_FORCE: 'Someone is guessing passwords by failing logins again and again.',
  DOS_FLOOD: 'One source is sending far more requests than any person could.',
  DIRECTORY_SCAN: 'One source is probing many hidden pages looking for something exposed.',
  ANOMALY: 'Behaviour that matches no known attack rule but looks unlike normal traffic.',
}

export const SEV = {
  HIGH: { label: 'High', color: 'var(--high)' },
  MEDIUM: { label: 'Medium', color: 'var(--med)' },
  LOW: { label: 'Low', color: 'var(--low)' },
}

export const STEPS = ['DETECTED', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'CLOSED']
export const STEP_LABEL = {
  DETECTED: 'Detected', INVESTIGATING: 'Investigating', CONTAINED: 'Contained',
  ERADICATED: 'Eradicated', RECOVERED: 'Recovered', CLOSED: 'Closed',
}
export const PHASE_LABEL = {
  investigate: 'Investigate', contain: 'Contain', eradicate: 'Eradicate', recover: 'Recover', close: 'Close case',
}
export const PHASE_HELP = {
  investigate: 'Read the real request log for this source (optional)',
  contain: 'Stop the attack now. Blocking really makes the demo site answer 403',
  eradicate: 'Remove the cause so it cannot repeat',
  recover: 'Lift the temporary block and confirm normal service',
  close: 'Finish the case and keep the report',
}
export const EFFECT = {
  live: { label: 'LIVE', tip: 'Changed the running demo site', color: 'var(--good)' },
  analysis: { label: 'ANALYSIS', tip: 'Computed from the real request log', color: 'var(--brand)' },
  recorded: { label: 'RECORDED', tip: 'Written to the case file only', color: 'var(--ink3)' },
}
export const SOURCE_LABEL = { RULE: 'Rule', ML: 'ML model', 'RULE+ML': 'Rule + ML' }
export const KIND_LABEL = { brute_force: 'Brute force', dos: 'DoS flood', scan: 'Directory scan', normal: 'Normal users' }

export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
export const fmtNum = (n) => (n == null ? 'n/a' : Number(n).toLocaleString())
export const fmtPct = (v, d = 1) => (v == null ? 'n/a' : `${(v * 100).toFixed(d)}%`)

const asUtc = (iso) => (iso && !/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? `${iso}Z` : iso)
export function fmtTime(iso, seconds = true) {
  if (!iso) return ''
  return new Date(asUtc(iso)).toLocaleTimeString([], {
    hour: '2-digit', minute: '2-digit', ...(seconds ? { second: '2-digit' } : {}),
  })
}
export const ago = (iso) => {
  const s = Math.max(0, (Date.now() - new Date(asUtc(iso)).getTime()) / 1000)
  return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`
}
