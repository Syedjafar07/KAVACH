import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { Bar, Chip, EffectTag, Empty, Gauge, SevBadge } from '../components/UI.jsx'
import { EFFECT, PHASE_HELP, PHASE_LABEL, SOURCE_LABEL, STEPS, STEP_LABEL, TYPE_HELP, TYPE_LABEL, ago, fmtTime } from '../lib.js'

const PARTS = [
  ['type_risk', 'Attack type risk', 25], ['frequency', 'Alert volume', 30],
  ['anomaly_strength', 'How unusual', 20], ['impact', 'Impact', 25],
]

function Stepper({ status }) {
  const cur = STEPS.indexOf(status)
  return (
    <ol className="flex items-center overflow-x-auto py-1">
      {STEPS.map((s, i) => {
        const done = i < cur, on = i === cur
        return (
          <li key={s} className="flex flex-1 items-center last:flex-none">
            <div className="flex flex-col items-center gap-1">
              <span className={`mono grid h-7 w-7 place-items-center rounded-full border text-xs font-bold transition-all duration-500 ${done ? 'border-good bg-good text-black' : on ? 'pulse border-brand bg-brand text-white' : 'border-line text-ink3'}`}>{done ? 'ok' : i + 1}</span>
              <span className={`whitespace-nowrap text-[10.5px] font-semibold ${on ? 'text-ink' : 'text-ink3'}`}>{STEP_LABEL[s]}</span>
            </div>
            {i < STEPS.length - 1 && <span className="mx-1 mb-4 h-0.5 min-w-3 flex-1 rounded bg-line"><span className="block h-full rounded bg-good transition-all duration-700" style={{ width: done ? '100%' : '0%' }} /></span>}
          </li>
        )
      })}
    </ol>
  )
}

function Detail({ id, onChanged }) {
  const [inc, setInc] = useState(null)
  const [err, setErr] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let alive = true
    const load = () => api.incident(id).then((d) => alive && setInc(d)).catch(() => {})
    load()
    const t = setInterval(load, 2000)
    return () => { alive = false; clearInterval(t) }
  }, [id])

  if (!inc) return <div className="panel p-10 text-center text-ink2">Loading case file...</div>
  const act = async (fn) => { setErr(''); setBusy(true); try { setInc(await fn()); onChanged() } catch (e) { setErr(e.message) } finally { setBusy(false) } }
  const reasons = []
  inc.events.forEach((e) => e.reasons.forEach((r) => !reasons.includes(r) && reasons.push(r)))
  const sources = [...new Set(inc.events.map((e) => e.caught_by))]
  const b = inc.score_breakdown || {}

  return (
    <div className="space-y-4">
      <div className="panel fade-up p-5">
        <div className="flex flex-wrap items-center gap-5">
          <Gauge score={inc.severity_score} level={inc.severity} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2"><SevBadge level={inc.severity} /><h2 className="text-xl font-bold">{TYPE_LABEL[inc.incident_type]}</h2>{inc.auto ? <Chip color="var(--brand)">Auto-response</Chip> : null}</div>
            <div className="mono mt-1 text-sm text-ink2">Source {inc.ip}</div>
            <p className="mt-1 text-sm text-ink2">{TYPE_HELP[inc.incident_type]}</p>
            <div className="mt-1 text-xs text-ink3">{inc.alert_count} alert windows · first seen {fmtTime(inc.first_seen)} · caught by {sources.map((s) => SOURCE_LABEL[s] || s).join(', ')}{inc.blocked_requests ? ` · ${inc.blocked_requests} attempts turned away` : ''}</div>
          </div>
          <a className="btn" href={api.reportUrl(inc.id)}>Download report</a>
        </div>
        <div className="mt-4"><Stepper status={inc.status} /></div>
      </div>

      <div className="panel p-5">
        <div className="label mb-3">Your next move</div>
        {err && <div className="mb-3 text-sm font-semibold text-high">{err}</div>}
        {inc.next_steps.length === 0 ? <p className="text-sm text-ink2">This case is closed. The report has the full record.</p> : (
          <div className="grid gap-3 md:grid-cols-2">
            {inc.next_steps.map((p) => (
              <div key={p} className="rounded-lg border border-line bg-panel2 p-3">
                <div className="flex items-center justify-between gap-2">
                  <div><div className="font-bold">{PHASE_LABEL[p]}</div><div className="text-xs text-ink2">{PHASE_HELP[p]}</div></div>
                  <button className={`btn ${p === 'contain' ? 'btn-danger' : 'btn-primary'}`} disabled={busy} onClick={() => act(() => api.step(inc.id, p))}>Run</button>
                </div>
                <ul className="mt-2 space-y-1 text-xs text-ink2">
                  {inc.playbook.phases[p].map((s) => <li key={s.action} className="flex gap-2"><span className="mono text-ink3">{s.action}</span><span>{s.detail}</span></li>)}
                </ul>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="panel p-5">
          <div className="label mb-2">Why it was flagged</div>
          <ul className="space-y-1.5 text-sm">{reasons.slice(0, 6).map((r) => <li key={r} className="flex gap-2"><span className="text-high">▸</span>{r}</li>)}</ul>
          <div className="label mb-2 mt-5">How the score was built</div>
          <div className="space-y-2">{PARTS.map(([k, l, m]) => (
            <div key={k}><div className="flex justify-between text-xs"><span>{l}</span><span className="mono text-ink2">{b[k] ?? 0} / {m}</span></div><Bar value={b[k] ?? 0} max={m} /></div>
          ))}</div>
        </div>

        <div className="panel p-5">
          <div className="label mb-2">Response log</div>
          {inc.actions.length === 0 ? <p className="text-sm text-ink2">Nothing has been done yet.</p> : (
            <ul className="max-h-72 space-y-2 overflow-auto pr-1">
              {[...inc.actions].reverse().map((a) => (
                <li key={a.id} className="row-in border-l-2 pl-3" style={{ borderColor: (EFFECT[a.effect] || EFFECT.recorded).color }}>
                  <div className="flex items-center gap-2 text-xs"><span className="mono text-ink3">{fmtTime(a.ts)}</span><b>{a.phase}</b><EffectTag effect={a.effect} /></div>
                  <div className="text-sm">{a.detail}</div>
                </li>
              ))}
            </ul>
          )}
          <form className="mt-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); if (note.trim()) { act(() => api.note(inc.id, note)); setNote('') } }}>
            <input className="min-w-0 flex-1 rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm" placeholder="Add an analyst note..." value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
            <button className="btn" disabled={busy || !note.trim()}>Add</button>
          </form>
        </div>
      </div>

      <div className="panel overflow-x-auto">
        <div className="label border-b border-line px-5 py-3">Evidence: alert windows</div>
        <table className="mono w-full text-xs">
          <thead><tr className="text-left text-ink3"><th className="p-3">Window</th><th className="p-3">Req/min</th><th className="p-3">Requests</th><th className="p-3">Failed logins</th><th className="p-3">Pages</th><th className="p-3">Caught by</th></tr></thead>
          <tbody>{inc.events.map((e) => (
            <tr key={e.id} className="border-t border-line/60"><td className="p-3">{fmtTime(e.ts)}</td><td className="p-3">{Math.round(e.request_rate)}</td><td className="p-3">{e.request_count}</td><td className="p-3">{e.failed_logins}</td><td className="p-3">{e.unique_endpoints}</td><td className="p-3">{SOURCE_LABEL[e.caught_by] || e.caught_by}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  )
}

export default function Incidents({ incidents, openId }) {
  const [sel, setSel] = useState(openId)
  const [filter, setFilter] = useState('open')
  useEffect(() => { if (openId) setSel(openId) }, [openId])
  const list = incidents.filter((i) => filter === 'all' || !['RECOVERED', 'CLOSED'].includes(i.status))
  useEffect(() => { if (!sel && list.length) setSel(list[0].id) }, [sel, list])

  return (
    <div className="mx-auto max-w-6xl">
      <div className="fade-up mb-4"><h1 className="text-2xl font-bold">Incidents</h1><p className="text-sm text-ink2">Each incident is one attacker. Work through the steps yourself: Kavach never skips ahead unless auto-response is on.</p></div>
      {incidents.length === 0 ? <div className="panel"><Empty title="No incidents yet">Launch an attack in the Attack Lab, or upload a log file, and incidents will appear here.</Empty></div> : (
        <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
          <div className="panel h-fit">
            <div className="flex gap-1 border-b border-line p-2">
              {[['open', 'Open'], ['all', 'All']].map(([v, l]) => <button key={v} onClick={() => setFilter(v)} className={`flex-1 rounded-md py-1 text-xs font-bold ${filter === v ? 'bg-[var(--brand-soft)] text-brand' : 'text-ink3'}`}>{l}</button>)}
            </div>
            <ul className="max-h-[70vh] overflow-auto">
              {list.length === 0 && <li className="p-4 text-sm text-ink2">No open incidents.</li>}
              {list.map((i) => (
                <li key={i.id}><button onClick={() => setSel(i.id)} className={`flex w-full items-center gap-2 border-b border-line/60 px-3 py-3 text-left transition hover:bg-panel2 ${sel === i.id ? 'bg-panel2' : ''}`}>
                  <span className="h-8 w-1 rounded" style={{ background: `var(--${i.severity === 'HIGH' ? 'high' : i.severity === 'MEDIUM' ? 'med' : 'low'})` }} />
                  <div className="min-w-0 flex-1"><div className="text-sm font-semibold">{TYPE_LABEL[i.incident_type]}</div><div className="mono truncate text-xs text-ink3">{i.ip}</div></div>
                  <div className="text-right"><div className="text-[11px] font-bold text-ink2">{STEP_LABEL[i.status]}</div><div className="text-[11px] text-ink3">{ago(i.last_seen)}</div></div>
                </button></li>
              ))}
            </ul>
          </div>
          {sel ? <Detail key={sel} id={sel} onChanged={() => {}} /> : <div className="panel"><Empty title="Pick an incident">Choose one from the list.</Empty></div>}
        </div>
      )}
    </div>
  )
}
