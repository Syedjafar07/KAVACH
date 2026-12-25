import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api.js'
import { Logo, Splash } from './components/Logo.jsx'
import { Dot, Toasts } from './components/UI.jsx'
import { SEV, TYPE_LABEL } from './lib.js'
import Monitor from './pages/Monitor.jsx'
import AttackLab from './pages/AttackLab.jsx'
import Incidents from './pages/Incidents.jsx'
import Firewall from './pages/Firewall.jsx'
import LogAnalysis from './pages/LogAnalysis.jsx'
import Evaluation from './pages/Evaluation.jsx'
import Guide from './pages/Guide.jsx'

const NAV = [
  { id: 'monitor', label: 'Monitor', icon: 'M3 12h4l3-8 4 16 3-8h4' },
  { id: 'lab', label: 'Attack Lab', icon: 'M9 3h6M10 3v6L4 19a2 2 0 0 0 2 3h12a2 2 0 0 0 2-3l-6-10V3' },
  { id: 'incidents', label: 'Incidents', icon: 'M12 3 2 20h20L12 3zM12 10v5M12 18v.01' },
  { id: 'firewall', label: 'Firewall', icon: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01' },
  { id: 'logs', label: 'Log Analysis', icon: 'M6 2h9l5 5v15H6zM14 2v6h6M9 13h8M9 17h8' },
  { id: 'eval', label: 'Evaluation', icon: 'M4 20V10M10 20V4M16 20v-7M22 20H2' },
]

function usePoll(fn, ms, initial = null) {
  const [data, setData] = useState(initial)
  const [error, setError] = useState(false)
  useEffect(() => {
    let alive = true
    const tick = () =>
      fn().then((d) => { if (alive) { setData(d); setError(false) } }).catch(() => alive && setError(true))
    tick()
    const t = setInterval(tick, ms)
    return () => { alive = false; clearInterval(t) }
  }, [fn, ms])
  return [data, error]
}

export default function App() {
  const [page, setPage] = useState(() => location.hash.slice(1) || 'monitor')
  const [openId, setOpenId] = useState(null)
  const [guide, setGuide] = useState(false)
  const [toasts, setToasts] = useState([])
  const [theme, setTheme] = useState(() => { try { return localStorage.getItem('kavach-theme') || 'dark' } catch { return 'dark' } })
  const seen = useRef(null)

  const [stats, offline] = usePoll(api.stats, 2000)
  const [incidents] = usePoll(api.incidents, 2000, [])
  const [live] = usePoll(api.live, 1000)
  const [lab] = usePoll(api.lab, 1500)
  const [blocked] = usePoll(api.blocked, 2500, [])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem('kavach-theme', theme) } catch { /* ignore */ }
  }, [theme])

  const go = useCallback((p, id = null) => { setPage(p); setOpenId(id); location.hash = p }, [])

  // A toast for every incident that appears after the console was opened.
  useEffect(() => {
    if (!incidents) return
    if (seen.current === null) { seen.current = new Set(incidents.map((i) => i.id)); return }
    const fresh = incidents.filter((i) => !seen.current.has(i.id))
    fresh.forEach((i) => seen.current.add(i.id))
    if (fresh.length) {
      setToasts((t) => [...t, ...fresh.map((i) => ({
        id: `i${i.id}`, incident: i.id, color: SEV[i.severity]?.color,
        title: `${SEV[i.severity]?.label} severity: ${TYPE_LABEL[i.incident_type]}`,
        body: `Source ${i.ip} was flagged. Open the case file to respond.`,
      }))].slice(-3))
      fresh.forEach((i) => setTimeout(() => setToasts((t) => t.filter((x) => x.id !== `i${i.id}`)), 9000))
    }
  }, [incidents])

  const active = (incidents || []).filter((i) => !['RECOVERED', 'CLOSED'].includes(i.status))
  const worst = ['HIGH', 'MEDIUM', 'LOW'].find((s) => active.some((i) => i.severity === s))
  const threat = worst ? { text: `${SEV[worst].label} threat`, color: SEV[worst].color } : { text: 'All clear', color: 'var(--good)' }
  const alarm = worst === 'HIGH'
  const targetUp = lab?.target?.up

  const toggleAuto = () => api.setAuto(!stats?.settings?.auto_contain).catch(() => {})
  const shared = { stats, incidents, live, lab, blocked, go, targetUp }

  return (
    <div className="min-h-screen md:pl-[220px]">
      <Splash />
      <aside className="fixed inset-x-0 bottom-0 z-30 flex border-t border-line bg-panel md:inset-y-0 md:left-0 md:right-auto md:w-[220px] md:flex-col md:border-r md:border-t-0">
        <div className="hidden items-center gap-3 px-5 py-5 md:flex">
          <Logo size={34} alert={alarm} />
          <div>
            <div className="text-lg font-bold leading-none tracking-[0.18em]">KAVACH</div>
            <div className="mt-1 text-[10.5px] text-ink3">Attack detection and response</div>
          </div>
        </div>
        <nav className="flex flex-1 justify-around md:block md:px-3 md:py-2">
          {NAV.map((n) => {
            const on = page === n.id
            const count = n.id === 'incidents' ? active.length : 0
            return (
              <button key={n.id} onClick={() => go(n.id)} aria-current={on ? 'page' : undefined}
                className={`relative flex flex-col items-center gap-0.5 px-2 py-2 text-[10.5px] font-semibold transition md:mb-1 md:w-full md:flex-row md:gap-3 md:rounded-lg md:px-3 md:py-2.5 md:text-sm ${on ? 'bg-[var(--brand-soft)] text-brand' : 'text-ink2 hover:text-ink'}`}>
                {on && <span className="absolute left-0 top-2 hidden h-[calc(100%-16px)] w-[3px] rounded bg-brand md:block" />}
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d={n.icon} /></svg>
                <span>{n.label}</span>
                {count > 0 && <span className="mono absolute right-1 top-0.5 rounded-full bg-high px-1.5 text-[10px] font-bold text-white md:static md:ml-auto">{count}</span>}
              </button>
            )
          })}
        </nav>
        <div className="hidden space-y-2 p-3 md:block">
          <button className="btn w-full" onClick={() => setGuide(true)}>Demo guide</button>
          <button className="btn w-full" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>Theme</button>
        </div>
      </aside>

      <header className={`sticky top-0 z-20 flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-line bg-bg/90 px-4 py-3 backdrop-blur md:px-7 ${alarm ? 'alarm' : ''}`}>
        <div className="flex items-center gap-2 md:hidden"><Logo size={26} alert={alarm} /><b className="tracking-[0.16em]">KAVACH</b></div>
        <div className="flex items-center gap-2" title="Highest severity among incidents that are not yet recovered">
          <Dot on={!!worst} color={threat.color} /><span className="text-sm font-bold" style={{ color: threat.color }}>{threat.text}</span>
        </div>
        <div className="flex items-center gap-2 text-sm text-ink2"><Dot on={!!targetUp} color="var(--good)" />Demo site {targetUp ? 'online' : 'offline'}</div>
        {offline && <span className="text-sm font-semibold text-high">Backend not reachable on port 8000</span>}
        <div className="ml-auto flex items-center gap-3">
          <label className="flex cursor-pointer items-center gap-2 text-sm text-ink2" title="When on, Kavach blocks HIGH severity attackers by itself. Leave it off to respond manually.">
            Auto-response
            <button role="switch" aria-checked={!!stats?.settings?.auto_contain} onClick={toggleAuto}
              className={`relative h-5 w-9 rounded-full border border-line transition ${stats?.settings?.auto_contain ? 'bg-brand' : 'bg-panel2'}`}>
              <span className={`absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white transition-all ${stats?.settings?.auto_contain ? 'left-[18px]' : 'left-0.5'}`} />
            </button>
          </label>
          <button className="btn md:hidden" onClick={() => setGuide(true)}>Guide</button>
          <button className="btn md:hidden" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>Theme</button>
        </div>
      </header>

      <main className="px-4 pb-28 pt-6 md:px-7 md:pb-10">
        {page === 'monitor' && <Monitor {...shared} />}
        {page === 'lab' && <AttackLab {...shared} />}
        {page === 'incidents' && <Incidents {...shared} openId={openId} />}
        {page === 'firewall' && <Firewall {...shared} />}
        {page === 'logs' && <LogAnalysis {...shared} />}
        {page === 'eval' && <Evaluation {...shared} />}
      </main>

      <Toasts items={toasts} onClose={(id) => setToasts((t) => t.filter((x) => x.id !== id))}
        onOpen={(t) => { go('incidents', t.incident); setToasts((x) => x.filter((y) => y.id !== t.id)) }} />
      {guide && <Guide onClose={() => setGuide(false)} go={(p) => { setGuide(false); go(p) }} />}
    </div>
  )
}
