import { useState } from 'react'
import { api } from '../api.js'
import { Bar, Dot } from '../components/UI.jsx'
import { KIND_LABEL, fmtNum } from '../lib.js'

const KINDS = [
  { id: 'brute_force', title: 'Brute force', text: 'Guess passwords on /login, again and again.' },
  { id: 'dos', title: 'DoS flood', text: 'Hammer the site with far more requests than a person could send.' },
  { id: 'scan', title: 'Directory scan', text: 'Probe many hidden paths such as /admin and /.env.' },
  { id: 'normal', title: 'Normal users', text: 'Everyday customers browsing and signing in.' },
]
const SPEEDS = [['stealth', 'Stealth', 'Slow and quiet'], ['normal', 'Normal', 'Typical attacker'], ['aggressive', 'Aggressive', 'As fast as possible']]

function Step({ n, title, done, children }) {
  return (
    <section className="panel fade-up p-5">
      <div className="mb-3 flex items-center gap-3">
        <span className={`mono grid h-7 w-7 place-items-center rounded-full text-sm font-bold ${done ? 'bg-good text-black' : 'bg-[var(--brand-soft)] text-brand'}`}>{done ? 'ok' : n}</span>
        <h2 className="text-lg font-bold">{title}</h2>
      </div>
      {children}
    </section>
  )
}

export default function AttackLab({ stats, lab, go }) {
  const [kind, setKind] = useState('brute_force')
  const [speed, setSpeed] = useState('normal')
  const [duration, setDuration] = useState(30)
  const [secs, setSecs] = useState(60)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const up = lab?.target?.up
  const job = lab?.job
  const runs = lab?.runs || []
  const model = stats?.model
  const ready = up && model?.available
  const guard = async (fn) => { setErr(''); setBusy(true); try { await fn() } catch (e) { setErr(e.message) } finally { setBusy(false) } }

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="fade-up">
        <h1 className="text-2xl font-bold">Attack Lab</h1>
        <p className="text-sm text-ink2">Attack a demo bank site that you control, on your own computer, and watch Kavach respond. Nothing here touches any real system.</p>
      </div>
      {err && <div className="panel border-high p-3 text-sm font-semibold text-high">{err}</div>}

      <Step n={1} title="Start the demo site" done={up}>
        <p className="text-sm text-ink2">Acme Bank is a small real website. It writes an Apache-style access log, and Kavach reads that log.</p>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          {up ? <button className="btn" disabled={busy} onClick={() => guard(api.stopTarget)}>Stop demo site</button>
            : <button className="btn btn-primary" disabled={busy} onClick={() => guard(api.startTarget)}>Start demo site</button>}
          <span className="flex items-center gap-2 text-sm"><Dot on={!!up} />{up ? <>Running at <a className="mono font-bold text-brand hover:underline" href={lab.target.url} target="_blank" rel="noreferrer">{lab.target.url}</a></> : <>Offline. Port {lab?.target?.port ?? 9000} must be free.</>}</span>
        </div>
        {up && <p className="mt-2 text-xs text-ink3">Open it in another tab and click around. Your own visits show up in the live monitor too. Sign in with student / Kavach@2026.</p>}
      </Step>

      <Step n={2} title="Baseline: teach Kavach what normal looks like" done={!!model?.available}>
        <p className="text-sm text-ink2">The ML model is trained on real recorded traffic from normal users, not on made-up numbers. {model?.available ? <>It currently knows <b>{model.windows}</b> normal windows.</> : 'No model yet.'}</p>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <select className="btn" value={secs} onChange={(e) => setSecs(+e.target.value)} aria-label="Baseline length">
            {[60, 90, 120, 180].map((s) => <option key={s} value={s}>{s} seconds</option>)}
          </select>
          <button className="btn" disabled={busy || !up || job?.running} onClick={() => guard(() => api.baseline(secs))}>Record a new baseline</button>
          {!up && <span className="text-xs text-ink3">Start the demo site first.</span>}
        </div>
      </Step>

      <Step n={3} title="Launch an attack" done={runs.length > 0}>
        <div className="grid gap-3 sm:grid-cols-2">
          {KINDS.map((k) => (
            <button key={k.id} onClick={() => setKind(k.id)} aria-pressed={kind === k.id}
              className={`rounded-lg border p-3 text-left transition ${kind === k.id ? 'border-brand bg-[var(--brand-soft)]' : 'border-line bg-panel2 hover:border-ink3'}`}>
              <div className="font-semibold">{k.title}</div><div className="text-xs text-ink2">{k.text}</div>
            </button>
          ))}
        </div>
        <div className="mt-4 flex flex-wrap items-end gap-5">
          <div><div className="label mb-1.5">Speed</div>
            <div className="flex overflow-hidden rounded-lg border border-line">
              {SPEEDS.map(([v, l, h]) => (
                <button key={v} title={h} onClick={() => setSpeed(v)} className={`px-3 py-1.5 text-sm font-semibold ${speed === v ? 'bg-brand text-white' : 'bg-panel2 text-ink2'}`}>{l}</button>
              ))}
            </div></div>
          <div><div className="label mb-1.5">Duration</div>
            <select className="btn" value={duration} onChange={(e) => setDuration(+e.target.value)}>
              {[20, 30, 60, 120].map((s) => <option key={s} value={s}>{s} seconds</option>)}
            </select></div>
          <button className="btn btn-danger" disabled={busy || !ready || job?.running} onClick={() => guard(() => api.run(kind, speed, duration))}>
            {kind === 'normal' ? 'Start normal traffic' : `Launch ${KIND_LABEL[kind].toLowerCase()}`}
          </button>
          <button className="btn" disabled={!runs.some((r) => r.active)} onClick={() => guard(api.stopRuns)}>Stop all</button>
        </div>
        {!ready && <p className="mt-2 text-xs text-ink3">Needs a running demo site and a baseline model.</p>}

        {runs.length > 0 && (
          <ul className="mt-4 space-y-2">
            {runs.slice(0, 6).map((r) => (
              <li key={r.id} className="rounded-lg border border-line bg-panel2 p-3">
                <div className="flex items-center justify-between gap-2 text-sm">
                  <div className="flex items-center gap-2"><Dot on={r.active} color="var(--high)" /><b>{KIND_LABEL[r.kind]}</b><span className="text-ink3">{r.intensity}</span><span className="mono text-xs text-ink3">{r.ip}</span></div>
                  <div className="mono text-xs text-ink2">{fmtNum(r.sent)} requests · {r.elapsed}s / {r.duration}s</div>
                </div>
                <div className="mt-2"><Bar value={r.elapsed} max={r.duration} color={r.active ? 'var(--high)' : 'var(--good)'} /></div>
                <div className="mono mt-1.5 flex flex-wrap gap-3 text-[11px] text-ink3">
                  {Object.entries(r.counts).map(([c, n]) => <span key={c} style={{ color: c === '403' ? 'var(--good)' : undefined }}>{c} x {n}</span>)}
                </div>
              </li>
            ))}
          </ul>
        )}
        {runs.some((r) => r.active) && <p className="mt-3 text-sm text-ink2">Switch to <button className="font-bold text-brand hover:underline" onClick={() => go('monitor')}>Monitor</button> to watch it, then respond in <button className="font-bold text-brand hover:underline" onClick={() => go('incidents')}>Incidents</button>.</p>}
      </Step>

      <Step n={4} title="Measure Kavach (optional)">
        <p className="text-sm text-ink2">Runs 9 different attacks against normal users and scores rules, the ML model and both together. Takes about four minutes.</p>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button className="btn btn-primary" disabled={busy || job?.running || !up} onClick={() => guard(api.evaluate)}>Run evaluation</button>
          <button className="btn" onClick={() => go('eval')}>See results</button>
          <button className="btn" disabled={job?.running} onClick={() => confirm('Delete all incidents, requests and blocks?') && guard(api.reset)}>Reset everything</button>
        </div>
      </Step>

      {job && (job.running || job.message) && (
        <div className="panel p-4">
          <div className="flex items-center justify-between text-sm"><b>{job.kind === 'baseline' ? 'Baseline recording' : 'Evaluation'}</b><span className="text-ink2">{job.error ? <span className="text-high">{job.error}</span> : job.message}</span></div>
          <div className="mt-2"><Bar value={job.progress} max={1} color={job.error ? 'var(--high)' : 'var(--brand)'} /></div>
        </div>
      )}
    </div>
  )
}
