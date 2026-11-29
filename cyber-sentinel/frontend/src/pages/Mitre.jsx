import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ExternalLink } from 'lucide-react'
import { api } from '../api'
import { Card, Skel, fmt } from '../components/ui'

export default function Mitre() {
  const [m, setM] = useState(null); const [sel, setSel] = useState(null); const [err, setErr] = useState('')
  useEffect(() => { api.get('/mitre').then(setM).catch((e) => setErr(e.message)) }, [])
  if (err) return <div className="page"><div className="notice bad">{err}</div></div>
  if (!m) return <div className="page"><Card><Skel h={200} /></Card></div>
  const seen = m.filter((t) => t.techniques.some((x) => x.count > 0)).length
  const covered = m.filter((t) => t.techniques.length).length
  const max = Math.max(1, ...m.flatMap((t) => t.techniques.map((x) => x.count)))
  return (
    <div className="page">
      <div className="page-h"><div><h1>MITRE ATT&CK map</h1><p>{seen} tactics currently observed in your traffic · the models can recognise {covered} of 14 tactics. Click a technique for its playbook.</p></div></div>
      <Card style={{ padding: 14 }}>
        <div className="mx">{m.map((t) => (
          <div key={t.tactic}><div className="colh">{t.tactic}</div>
            {t.techniques.length === 0 && <div className="xs faint" style={{ padding: '10px 4px' }}>No detector coverage</div>}
            {t.techniques.map((x) => (
              <button key={x.category} className={'tech ' + (x.count ? 'hot ' : '') + (sel?.category === x.category ? 'sel' : '')} onClick={() => setSel(x)} style={x.count ? { background: `rgba(214,69,69,${0.08 + 0.3 * (x.count / max)})` } : undefined}>
                <div className="mono xs muted">{x.id}</div><div style={{ fontWeight: 600, fontSize: 12.5 }}>{x.name}</div><div className="xs muted">{x.category}</div>
                {x.count > 0 && <div className="xs" style={{ color: '#a72f2f', fontWeight: 700, marginTop: 3 }}>{fmt(x.count)} detections</div>}
              </button>))}
          </div>))}</div>
      </Card>
      {sel && (
        <Card style={{ marginTop: 16 }} title={`${sel.name} · ${sel.id}`} sub={`Detected as “${sel.category}”`} right={<><Link className="btn sm" to={`/triage?category=${encodeURIComponent(sel.category)}`}>View incidents ({fmt(sel.count)})</Link><a className="btn sm" href={sel.url} target="_blank" rel="noreferrer">ATT&CK <ExternalLink size={12} /></a></>}>
          <p style={{ marginTop: 0 }}>{sel.description}</p><h3 style={{ marginBottom: 8 }}>Mitigation playbook</h3>
          <ol style={{ margin: 0, paddingLeft: 20 }}>{sel.mitigation.map((s) => <li key={s} style={{ marginBottom: 4 }}>{s}</li>)}</ol>
        </Card>)}
    </div>
  )
}
