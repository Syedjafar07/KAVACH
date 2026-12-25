import { useRef, useState } from 'react'
import { api } from '../api.js'
import { fmtNum } from '../lib.js'

export default function LogAnalysis({ go }) {
  const [file, setFile] = useState(null)
  const [ml, setMl] = useState(true)
  const [busy, setBusy] = useState(false)
  const [res, setRes] = useState(null)
  const [err, setErr] = useState('')
  const [drag, setDrag] = useState(false)
  const input = useRef(null)

  const pick = (f) => { setErr(''); setRes(null); if (f && f.size > 8 * 1024 * 1024) { setErr('That file is larger than 8 MB. Upload a smaller slice (first 20,000 lines is plenty).'); return } setFile(f || null) }
  const analyse = async () => {
    setBusy(true); setErr(''); setRes(null)
    try { setRes(await api.upload(file.name, await file.text(), ml)) } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div className="fade-up">
        <h1 className="text-2xl font-bold">Log analysis</h1>
        <p className="text-sm text-ink2">Upload any Apache or Nginx access log. Kavach groups it by source, scores every 10-second window and opens incidents, exactly like live traffic.</p>
      </div>
      <div onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); pick(e.dataTransfer.files[0]) }}
        className={`panel grid place-items-center border-dashed p-10 text-center transition ${drag ? '!border-brand bg-[var(--brand-soft)]' : ''}`}>
        <div>
          <div className="text-base font-semibold">{file ? file.name : 'Drop a log file here'}</div>
          <div className="mt-1 text-sm text-ink2">{file ? `${(file.size / 1024).toFixed(0)} KB` : 'or choose one from your computer. Maximum 8 MB.'}</div>
          <input ref={input} type="file" className="hidden" onChange={(e) => pick(e.target.files[0])} />
          <button className="btn mt-4" onClick={() => input.current.click()}>Choose file</button>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={ml} onChange={(e) => setMl(e.target.checked)} />Use the ML model as well as the rules</label>
        <button className="btn btn-primary" disabled={!file || busy} onClick={analyse}>{busy ? 'Analysing...' : 'Analyse log'}</button>
      </div>
      <p className="text-xs text-ink3">Tip: the public NASA HTTP access log is real traffic you can try. Note that the ML model was trained on the lab site's traffic, so on other sites the rules are the more trustworthy signal.</p>
      {err && <div className="panel border-high p-3 text-sm font-semibold text-high">{err}</div>}
      {res && (
        <div className="panel fade-up p-5">
          <div className="label">Result for {res.name}</div>
          <div className="mt-3 grid grid-cols-2 gap-4 sm:grid-cols-4">
            {[['Lines read', res.lines_parsed], ['Sources', res.ips], ['Alerts', res.alerts], ['Incidents', res.new_incidents + res.updated_incidents]].map(([l, v]) => (
              <div key={l}><div className="mono text-2xl font-bold">{fmtNum(v)}</div><div className="text-xs text-ink3">{l}</div></div>
            ))}
          </div>
          {res.lines_skipped > 0 && <p className="mt-3 text-xs text-ink3">{fmtNum(res.lines_skipped)} lines were not in a format Kavach reads and were skipped.</p>}
          <button className="btn btn-primary mt-4" onClick={() => go('incidents')}>{res.new_incidents + res.updated_incidents > 0 ? 'Review the incidents' : 'Open incidents'}</button>
        </div>
      )}
    </div>
  )
}
