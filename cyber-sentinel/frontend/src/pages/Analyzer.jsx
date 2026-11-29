import { useMemo, useState } from 'react'
import { Crosshair, Dices, Eraser } from 'lucide-react'
import { api } from '../api'
import { useMeta } from '../App'
import Detail from '../components/Detail'
import { Card, Empty, Notice, Spinner, nice } from '../components/ui'

const group = (c) => (/^flag|syn_ack/.test(c) ? 'TCP flags' : /byte/.test(c) ? 'Volume' : /packet/.test(c) ? 'Packets' : /^(protocol|service)$/.test(c) ? 'Identity' : 'Timing & shape')
export default function Analyzer() {
  const meta = useMeta()
  const [vals, setVals] = useState({}); const [busy, setBusy] = useState(false); const [err, setErr] = useState(''); const [out, setOut] = useState(null)
  const groups = useMemo(() => { const g = {}; meta.raw_columns.forEach((c) => (g[group(c)] ||= []).push(c)); return g }, [meta])
  const load = (s) => { setVals(Object.fromEntries(Object.entries(s.features).map(([k, v]) => [k, v ?? '']))); setOut(null); setErr('') }
  const bad = (c) => c !== 'protocol' && c !== 'service' && vals[c] !== undefined && vals[c] !== '' && isNaN(Number(vals[c]))
  const invalid = meta.raw_columns.filter(bad)
  const filled = Object.values(vals).filter((v) => v !== '' && v != null).length
  const run = async () => {
    setBusy(true); setErr('')
    try {
      const f = Object.fromEntries(Object.entries(vals).filter(([, v]) => v !== '').map(([k, v]) => [k, k === 'protocol' || k === 'service' ? v : Number(v)]))
      const r = await api.post('/analyze', { features: f, save: true })
      setOut({ detail: r.incident_id ? await api.get(`/incidents/${r.incident_id}`) : { ...r }, shap: r.explain })
    } catch (e) { setErr(e.message); setOut(null) } finally { setBusy(false) }
  }
  return (
    <div className="page">
      <div className="page-h"><div><h1>Live analyzer</h1><p>Score a single flow instantly — enter values by hand or start from a sample.</p></div></div>
      <div className="grid g-12" style={{ alignItems: 'start' }}>
        <Card title="Flow features" sub={`${filled}/${meta.raw_columns.length} fields filled · empty fields use training medians`}>
          <div className="row wrap" style={{ marginBottom: 12 }}>
            <select className="in" style={{ flex: 1, minWidth: 180 }} value="" onChange={(e) => e.target.value !== '' && load(meta.samples[Number(e.target.value)])} aria-label="Load a sample flow"><option value="">Load a sample flow…</option>{meta.samples.map((s, i) => <option key={i} value={i}>Sample · {s.label}</option>)}</select>
            <button className="btn sm" onClick={() => load(meta.samples[Math.floor(Math.random() * meta.samples.length)])}><Dices size={14} />Random</button>
            <button className="btn sm" onClick={() => { setVals({}); setOut(null); setErr('') }}><Eraser size={14} />Clear</button>
          </div>
          <div style={{ maxHeight: '58vh', overflow: 'auto', paddingRight: 6 }}>
            {Object.entries(groups).map(([g, cols]) => (
              <div key={g} style={{ marginBottom: 14 }}><h3 className="muted" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 8 }}>{g}</h3>
                <div className="grid g2" style={{ gap: 10 }}>{cols.map((c) => (
                  <div key={c}><label className="f" htmlFor={c} title={c}>{nice(c)}</label>
                    <input id={c} className="in" style={bad(c) ? { borderColor: '#D64545' } : undefined} inputMode={c === 'protocol' || c === 'service' ? 'text' : 'decimal'} placeholder={c === 'protocol' ? 'tcp / udp / icmp' : c === 'service' ? 'http, dns…' : ''} value={vals[c] ?? ''} onChange={(e) => setVals({ ...vals, [c]: e.target.value })} /></div>))}</div></div>))}
          </div>
          {invalid.length > 0 && <Notice kind="bad">Numbers only in: {invalid.map(nice).join(', ')}</Notice>}
          {err && <div style={{ marginTop: 10 }}><Notice kind="bad">{err}</Notice></div>}
          <button className="btn primary" style={{ marginTop: 12, width: '100%', justifyContent: 'center', padding: 11 }} disabled={busy || filled < 3 || invalid.length > 0} onClick={run}>{busy ? <Spinner /> : <Crosshair size={16} />}Analyze flow</button>
          {filled < 3 && <div className="xs muted" style={{ marginTop: 6, textAlign: 'center' }}>Fill at least 3 fields, or load a sample.</div>}
        </Card>
        <div>{out ? <Detail data={out.detail} shap={out.shap} meta={meta} onChange={(r) => setOut((o) => ({ ...o, detail: { ...o.detail, ...r } }))} /> : <Card><Empty icon={Crosshair} title="No analysis yet">The verdict trace, SHAP explanation, MITRE mapping and playbook will appear here. Analyses are saved to the triage queue.</Empty></Card>}</div>
      </div>
    </div>
  )
}
