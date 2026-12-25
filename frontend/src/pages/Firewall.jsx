import { useState } from 'react'
import { api } from '../api.js'
import { Empty, SevBadge } from '../components/UI.jsx'
import { TYPE_LABEL, fmtNum, fmtTime } from '../lib.js'

export default function Firewall({ blocked, stats, go }) {
  const [err, setErr] = useState('')
  const active = blocked.filter((b) => !b.released_at)
  const release = (ip) => api.release(ip).catch((e) => setErr(e.message))
  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="fade-up">
        <h1 className="text-2xl font-bold">Firewall</h1>
        <p className="text-sm text-ink2">Sources Kavach has blocked at the demo site's gateway. A blocked source gets a 403 on every request.</p>
      </div>
      {err && <div className="panel border-high p-3 text-sm font-semibold text-high">{err}</div>}
      <div className="grid grid-cols-3 gap-3">
        {[['Blocked now', active.length], ['Total blocks', blocked.length], ['Requests turned away', fmtNum(stats?.totals?.blocked_requests)]].map(([l, v]) => (
          <div key={l} className="panel p-4"><div className="label">{l}</div><div className="mono mt-1 text-3xl font-bold">{v}</div></div>
        ))}
      </div>
      <div className="panel overflow-x-auto">
        {blocked.length === 0 ? <Empty title="No blocks yet">Contain an incident and the attacker will appear here. <button className="font-bold text-brand hover:underline" onClick={() => go('incidents')}>Open incidents</button></Empty> : (
          <table className="w-full text-sm">
            <thead><tr className="label border-b border-line text-left"><th className="p-3">Source</th><th className="p-3">Reason</th><th className="p-3">Blocked</th><th className="p-3">Status</th><th className="p-3" /></tr></thead>
            <tbody>
              {blocked.map((b) => (
                <tr key={b.id} className="row-in border-b border-line/60">
                  <td className="mono p-3 font-bold">{b.ip}</td>
                  <td className="p-3"><div className="flex items-center gap-2">{b.severity && <SevBadge level={b.severity} />}<button className="hover:underline" onClick={() => go('incidents', b.incident_id)}>{TYPE_LABEL[b.incident_type] || 'Manual'}</button></div></td>
                  <td className="mono p-3 text-xs text-ink2">{fmtTime(b.blocked_at)}{!b.enforced && ' (not enforced)'}</td>
                  <td className="p-3">{b.released_at ? <span className="text-ink3">Released {fmtTime(b.released_at)}</span> : <span className="font-bold text-good">Blocked</span>}</td>
                  <td className="p-3 text-right">{!b.released_at && <button className="btn !py-1" onClick={() => release(b.ip)}>Release</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
