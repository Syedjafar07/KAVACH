import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { Bar, Dot, Empty } from '../components/UI.jsx'
import { KIND_LABEL, fmtPct } from '../lib.js'

const METHODS = [['rules', 'Rules only', 'var(--med)'], ['ml', 'ML model only', 'var(--brand)'], ['combined', 'Rules + ML (Kavach)', 'var(--good)']]

export default function Evaluation({ lab, targetUp }) {
  const [ev, setEv] = useState(null)
  const [err, setErr] = useState('')
  const job = lab?.job
  const running = job?.running && job.kind === 'evaluation'
  useEffect(() => { api.evaluation().then(setEv).catch(() => {}) }, [running])

  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <div className="fade-up"><h1 className="text-2xl font-bold">Evaluation</h1>
        <p className="text-sm text-ink2">Real attack traffic against normal users, scored afterwards with labels the detectors never see. Numbers here come from your own run.</p></div>
      <div className="panel flex flex-wrap items-center gap-3 p-4">
        <button className="btn btn-primary" disabled={!targetUp || job?.running} onClick={() => api.evaluate().catch((e) => setErr(e.message))}>{ev?.available ? 'Run again' : 'Run evaluation'}</button>
        {running && <span className="flex items-center gap-2 text-sm"><Dot on color="var(--brand)" />{job.message}</span>}
        {!targetUp && <span className="text-xs text-ink3">Start the demo site in the Attack Lab first.</span>}
        {err && <span className="text-sm font-semibold text-high">{err}</span>}
        {running && <div className="w-full"><Bar value={job.progress} max={1} /></div>}
      </div>

      {!ev?.available ? <div className="panel"><Empty title="No results yet">Run the evaluation. It launches nine attacks (brute force, DoS and scan at three speeds) while normal users browse, and takes about four minutes.</Empty></div> : (
        <>
          <div className="grid gap-3 md:grid-cols-3">
            {METHODS.map(([k, l, c]) => { const m = ev.methods[k]; return (
              <div key={k} className="panel fade-up p-4">
                <div className="flex items-center gap-2"><i className="h-2.5 w-2.5 rounded-sm" style={{ background: c }} /><b className="text-sm">{l}</b></div>
                {[['Recall', m.recall], ['Precision', m.precision]].map(([n, v]) => (
                  <div key={n} className="mt-3"><div className="flex justify-between text-xs"><span className="text-ink2">{n}</span><span className="mono font-bold">{fmtPct(v)}</span></div><Bar value={v} max={1} color={c} /></div>
                ))}
                <div className="mt-3 text-xs text-ink2">False alarm rate <b className="mono">{fmtPct(m.false_positive_rate)}</b></div>
              </div>) })}
          </div>

          <div className="panel overflow-x-auto">
            <div className="label border-b border-line px-5 py-3">Each attack run: who caught it</div>
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-ink3"><th className="p-3">Attack</th><th className="p-3">Speed</th><th className="p-3 text-center">Rules</th><th className="p-3 text-center">ML</th><th className="p-3 text-center">Kavach</th><th className="p-3 text-right">Time to detect</th></tr></thead>
              <tbody>{ev.runs.map((r) => (
                <tr key={r.ip} className="border-t border-line/60">
                  <td className="p-3 font-semibold">{KIND_LABEL[r.kind]}</td><td className="p-3 text-ink2">{r.intensity}</td>
                  {['rules', 'ml', 'combined'].map((k) => <td key={k} className="p-3 text-center font-bold" style={{ color: r.caught[k] ? 'var(--good)' : 'var(--high)' }}>{r.caught[k] ? 'Caught' : 'Missed'}</td>)}
                  <td className="mono p-3 text-right">{r.seconds_to_detect == null ? 'n/a' : `${r.seconds_to_detect}s`}</td>
                </tr>))}</tbody>
            </table>
          </div>
          <p className="text-xs text-ink3">{ev.windows.normal} normal and {ev.windows.attack} attack windows scored. Model trained on {ev.model.baseline_windows} recorded normal windows. Run-level results show whether each attack was noticed at all. Window-level recall is stricter because the first and last partial windows of an attack count as misses.</p>
          {ev.false_alarms.length > 0 && <div className="panel p-4 text-sm"><div className="label mb-2">False alarms (normal users flagged)</div>{ev.false_alarms.map((f, i) => <div key={i} className="mono text-xs text-ink2">{f.ip} · {f.caught_by} · {f.reason}</div>)}</div>}
        </>
      )}
    </div>
  )
}
