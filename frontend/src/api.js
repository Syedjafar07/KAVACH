// Thin wrapper over the Kavach API. In development Vite proxies /api to port 8000.

async function parse(res) {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail || `Request failed (${res.status})`)
  }
  return res.json()
}

const get = (url) => fetch(url).then(parse)
const post = (url, body) =>
  fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  }).then(parse)

export const api = {
  stats: () => get('/api/stats'),
  live: () => get('/api/live'),
  incidents: () => get('/api/incidents'),
  incident: (id) => get(`/api/incidents/${id}`),
  step: (id, phase) => post(`/api/incidents/${id}/${phase}`),
  note: (id, text) => post(`/api/incidents/${id}/notes`, { text }),
  reportUrl: (id) => `/api/incidents/${id}/report`,
  blocked: () => get('/api/blocked-ips'),
  release: (ip) => post('/api/blocked-ips/release', { ip }),
  setAuto: (auto_contain) => post('/api/settings', { auto_contain }),
  reset: () => post('/api/reset'),
  lab: () => get('/api/lab/status'),
  startTarget: () => post('/api/lab/target/start'),
  stopTarget: () => post('/api/lab/target/stop'),
  run: (kind, intensity, duration) => post('/api/lab/run', { kind, intensity, duration }),
  stopRuns: () => post('/api/lab/stop'),
  baseline: (seconds) => post('/api/lab/baseline', { seconds }),
  evaluate: () => post('/api/lab/evaluate'),
  evaluation: () => get('/api/evaluation'),
  upload: (name, text, ml) =>
    fetch(`/api/logs/upload?name=${encodeURIComponent(name)}&ml_on=${ml}`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: text,
    }).then(parse),
}
