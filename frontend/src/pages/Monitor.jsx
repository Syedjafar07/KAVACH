import { Empty, SevBadge } from '../components/UI.jsx'
import { TYPE_LABEL, fmtNum, fmtTime, ago, plural } from '../lib.js'

function Kpi({ label, value, sub, color }) {
  return (
    <div className="panel p-4">
      <div className="label">{label}</div>
      <div className="mono mt-1 text-3xl font-bold" style={{ color }}>{value}</div>
      <div className="text-xs text-ink3">{sub}</div>
    </div>
  )
}

function Pipeline({ flowing, hasIncident }) {
  const nodes = ['Access log', '10 s windows', 'Rules + ML', 'Incident', 'Response']
  return (
    <div className="panel relative overflow-hidden p-4">
      {flowing && <div className="scanline" />}
      <div className="label mb-3">Detection pipeline</div>
      <div className="relative flex items-center justify-between gap-1">
        {nodes.map((n, i) => (
          <div key={n} className="flex flex-1 items-center">
            <div className={`mono rounded-md border px-2 py-1.5 text-center text-[11px] font-semibold md:text-xs ${flowing ? 'border-brand text-ink' : 'border-line text-ink3'} ${i === 3 && hasIncident ? '!border-high !text-high' : ''}`}>{n}</div>
            {i < nodes.length - 1 && (
              <svg className="mx-0.5 h-3 flex-1" preserveAspectRatio="none" viewBox="0 0 40 4">
                <line x1="0" y1="2" x2="40" y2="2" stroke={flowing ? 'var(--brand)' : 'var(--line)'} strokeWidth="2" className={flowing ? 'flow' : ''} />
              </svg>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

function LiveChart({ live }) {
  const W = 720, H = 170, N = 60
  const base = live ? Math.floor(new Date(live.now).getTime() / 1000) : 0
  const map = {}
  ;(live?.series || []).forEach((r) => { map[Math.floor(new Date(r.t).getTime() / 1000)] = r })
  const slots = Array.from({ length: N }, (_, i) => map[base - (N - 1 - i)] || { total: 0, bad: 0, blocked: 0 })
  const max = Math.max(10, ...slots.map((s) => s.total))
  const bw = W / N
  return (
    <div className="panel p-4">
      <div className="flex items-center justify-between">
        <div className="label">Requests per second, last 60 s</div>
        <div className="flex gap-3 text-xs text-ink2">
          {[['Normal', 'var(--brand)'], ['Failed (401, 404)', 'var(--med)'], ['Blocked (403)', 'var(--high)']].map(([t, c]) => (
            <span key={t} className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-sm" style={{ background: c }} />{t}</span>
          ))}
        </div>
      </div>
      <svg viewBox={`0 0 ${W} ${H + 18}`} className="mt-2 w-full" role="img" aria-label="Requests per second over the last minute">
        {[0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}><line x1="0" x2={W} y1={H - f * H} y2={H - f * H} stroke="var(--line)" strokeDasharray="3 5" />
            <text x="2" y={H - f * H - 3} fontSize="9" fill="var(--ink3)" className="mono">{Math.round(max * f)}</text></g>
        ))}
        {slots.map((s, i) => {
          const ok = Math.max(0, s.total - s.bad - s.blocked)
          const parts = [[ok, 'var(--brand)'], [s.bad, 'var(--med)'], [s.blocked, 'var(--high)']]
          let y = H
          return <g key={i}>{parts.map(([v, c], k) => {
            const h = (v / max) * H; y -= h
            return h > 0 ? <rect key={k} x={i * bw + 1} y={y} width={bw - 2} height={h} fill={c} rx="1.5" style={{ transition: 'y 0.4s, height 0.4s' }} /> : null
          })}</g>
        })}
        <text x="0" y={H + 13} fontSize="9.5" fill="var(--ink3)">60 s ago</text>
        <text x={W} y={H + 13} fontSize="9.5" fill="var(--ink3)" textAnchor="end">now</text>
      </svg>
    </div>
  )
}

function statusColor(s) {
  return s === 403 ? 'var(--high)' : s === 401 || s === 404 ? 'var(--med)' : s >= 500 ? 'var(--high)' : 'var(--good)'
}

export default function Monitor({ stats, incidents, live, targetUp, go }) {
  const t = stats?.totals
  const rps = live?.rps ?? 0
  const flowing = rps > 0
  const recent = live?.recent || []
  const open = (incidents || []).filter((i) => !['RECOVERED', 'CLOSED'].includes(i.status))
  const ld = stats?.live_detection

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div className="fade-up">
        <h1 className="text-2xl font-bold">Live monitor</h1>
        <p className="text-sm text-ink2">Every line below is a real request written by the demo site and read back from its access log.</p>
      </div>

      {!targetUp && (recent.length === 0) && (
        <div className="panel p-2"><Empty title="Nothing to watch yet">
          Open the Attack Lab, start the demo site and Kavach will begin reading its log. <button className="font-bold text-brand hover:underline" onClick={() => go('lab')}>Go to Attack Lab</button>
        </Empty></div>
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi label="Requests / second" value={rps.toFixed(1)} sub="last 5 seconds" color={flowing ? 'var(--brand)' : undefined} />
        <Kpi label="Requests read" value={fmtNum(t?.requests)} sub={`${fmtNum(t?.windows)} windows analysed`} />
        <Kpi label="Active incidents" value={t?.active_incidents ?? 0} sub={`${t?.incidents ?? 0} in total`} color={t?.active_incidents ? 'var(--high)' : 'var(--good)'} />
        <Kpi label="Attacks turned away" value={fmtNum(t?.blocked_requests)} sub={`${plural(t?.active_blocks ?? 0, "source")} blocked now`} color={t?.blocked_requests ? 'var(--good)' : undefined} />
      </div>

      <Pipeline flowing={flowing} hasIncident={open.length > 0} />
      <LiveChart live={live} />

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="panel lg:col-span-3">
          <div className="flex items-center justify-between border-b border-line px-4 py-3"><div className="label">Live request feed</div><div className="mono text-xs text-ink3">newest first</div></div>
          <div className="max-h-[420px] overflow-auto">
            {recent.length === 0 ? <Empty title="No requests yet">Requests appear here the moment the demo site logs them.</Empty> : (
              <table className="mono w-full text-xs">
                <tbody>
                  {recent.map((r) => (
                    <tr key={r.id} className="row-in border-b border-line/60">
                      <td className="whitespace-nowrap px-3 py-1.5 text-ink3">{fmtTime(r.ts)}</td>
                      <td className="whitespace-nowrap px-2 py-1.5">{r.ip}</td>
                      <td className="px-2 py-1.5 text-ink3">{r.method}</td>
                      <td className="max-w-[180px] truncate px-2 py-1.5">{r.path}</td>
                      <td className="px-3 py-1.5 text-right font-bold" style={{ color: statusColor(r.status) }}>{r.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="space-y-4 lg:col-span-2">
          <div className="panel">
            <div className="flex items-center justify-between border-b border-line px-4 py-3"><div className="label">Needs attention</div>
              <button className="text-xs font-bold text-brand hover:underline" onClick={() => go('incidents')}>All incidents</button></div>
            {open.length === 0 ? <Empty title="All clear">No open incidents. Launch an attack from the Attack Lab to see Kavach react.</Empty> : (
              <ul>{open.slice(0, 5).map((i) => (
                <li key={i.id}><button onClick={() => go('incidents', i.id)} className="flex w-full items-center gap-3 border-b border-line/60 px-4 py-3 text-left hover:bg-panel2">
                  <SevBadge level={i.severity} />
                  <div className="min-w-0 flex-1"><div className="text-sm font-semibold">{TYPE_LABEL[i.incident_type]}</div><div className="mono truncate text-xs text-ink3">{i.ip}</div></div>
                  <div className="text-right text-xs text-ink3">{ago(i.last_seen)}</div>
                </button></li>
              ))}</ul>
            )}
          </div>

          <div className="panel p-4">
            <div className="label">Detection scorecard (lab traffic)</div>
            {ld && (ld.tp + ld.fn + ld.fp) > 0 ? (
              <div className="mt-2 grid grid-cols-3 gap-2 text-center">
                {[['Caught', ld.tp, 'var(--good)'], ['Missed', ld.fn, 'var(--high)'], ['False alarms', ld.fp, 'var(--med)']].map(([l, v, c]) => (
                  <div key={l}><div className="mono text-2xl font-bold" style={{ color: c }}>{v}</div><div className="text-xs text-ink3">{l}</div></div>
                ))}
              </div>
            ) : <p className="mt-1 text-sm text-ink2">Appears after you run an attack. Lab traffic carries a hidden label that is used only for scoring, never for detection.</p>}
          </div>
        </div>
      </div>
    </div>
  )
}
