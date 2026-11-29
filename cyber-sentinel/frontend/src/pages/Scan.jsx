import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { CheckCircle2, Download, FileSpreadsheet, Sparkles, Trash2, UploadCloud } from 'lucide-react'
import { api } from '../api'
import { useMeta } from '../App'
import { Card, Empty, Notice, Risk, SEV, SevBadge, Spinner, ago, fmt, useToast } from '../components/ui'

export default function Scan() {
  const meta = useMeta(); const toast = useToast(); const nav = useNavigate()
  const [busy, setBusy] = useState(false); const [err, setErr] = useState(''); const [res, setRes] = useState(null)
  const [over, setOver] = useState(false); const [scans, setScans] = useState(null)
  const inp = useRef()
  const load = () => api.get('/scans').then(setScans).catch(() => setScans([]))
  useEffect(() => { load() }, [])

  const run = async (file) => {
    setErr(''); setRes(null)
    if (!file) return
    if (!file.name.toLowerCase().endsWith('.csv')) return setErr('Only .csv files are supported.')
    if (file.size > meta.limits.max_mb * 2 ** 20) return setErr(`File is larger than ${meta.limits.max_mb} MB. Split it into smaller files.`)
    if (file.size === 0) return setErr('That file is empty.')
    setBusy(true)
    try { const r = await api.upload(file); setRes(r); toast(`Scanned ${fmt(r.scan.rows)} flows`, 'ok'); load() } catch (e) { setErr(e.message) } finally { setBusy(false); if (inp.current) inp.current.value = '' }
  }
  const sample = async () => { try { const b = await api.blob('/template.csv'); run(new File([b], 'sample_flows.csv', { type: 'text/csv' })) } catch (e) { setErr(e.message) } }
  const del = async (id) => { if (!confirm('Delete this scan and all of its incidents?')) return; try { await api.del(`/scans/${id}`); toast('Scan deleted', 'ok'); if (res?.scan.id === id) setRes(null); load() } catch (e) { toast(e.message, 'bad') } }
  const s = res?.scan

  return (
    <div className="page">
      <div className="page-h"><div><h1>New scan</h1><p>Upload network-flow records; every row is scored by all three engines.</p></div></div>
      <div className="grid g-21">
        <div className="col">
          <div className={'drop ' + (over ? 'over' : '')} onClick={() => !busy && inp.current.click()} onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); !busy && run(e.dataTransfer.files[0]) }} role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && inp.current.click()}>
            <input ref={inp} type="file" accept=".csv,text/csv" hidden onChange={(e) => run(e.target.files[0])} />
            {busy ? <div className="col" style={{ alignItems: 'center' }}><Spinner /><b>Analysing flows…</b><span className="muted sm">Preprocessing → XGBoost → Isolation Forest → rules → risk scoring</span></div>
              : <><UploadCloud size={38} color="#0E8A8C" /><h2 style={{ marginTop: 8 }}>Drop a CSV here, or click to browse</h2><p className="muted" style={{ margin: '4px 0 0' }}>Up to {fmt(meta.limits.max_rows)} rows · {meta.limits.max_mb} MB</p></>}
          </div>
          <div className="row wrap">
            <button className="btn" onClick={sample} disabled={busy}><Sparkles size={15} />Try built-in sample flows</button>
            <button className="btn" onClick={() => api.download('/template.csv', 'sentinel_template.csv')}><Download size={15} />Download CSV template</button>
          </div>
          {err && <Notice kind="bad"><b>Upload failed.</b> {err}</Notice>}
          {res && (
            <Card title={`Results — ${s.filename}`} sub={`${fmt(s.rows)} flows · model ${s.model_version}`} right={<Link className="btn primary sm" to={`/triage?scan=${s.id}`}>Open in triage</Link>}>
              <div className="grid g3" style={{ marginBottom: 14 }}>
                {[['Malicious', s.malicious, '#D64545', '#FCEAEA'], ['Suspicious', s.suspicious, '#D99A00', '#FFF4D6'], ['Benign', s.benign, '#2E9E6B', '#E3F5EC']].map(([l, v, c, bg]) => <div key={l} style={{ background: bg, borderRadius: 12, padding: 14 }}><div className="sm" style={{ color: c, fontWeight: 650 }}>{l}</div><div style={{ fontSize: 26, fontWeight: 700, color: c }}>{fmt(v)}</div></div>)}
              </div>
              {s.warnings.map((w, i) => <Notice key={i}>{w}</Notice>)}
              <div className="row wrap" style={{ margin: '12px 0' }}>{Object.entries(res.categories).sort((a, b) => b[1] - a[1]).map(([c, n]) => <Link key={c} className="chip" to={`/triage?scan=${s.id}&category=${encodeURIComponent(c)}`}>{c} <b>{fmt(n)}</b></Link>)}</div>
              <h3 style={{ marginBottom: 8 }}>Highest-risk flows</h3>
              <table className="tbl"><tbody>{res.top.map((i) => <tr key={i.id} className="click" onClick={() => nav(`/triage?open=${i.id}`)}><td><Risk v={i.risk} sev={i.severity} /></td><td><b>{i.category}</b></td><td><SevBadge v={i.severity} /></td><td className="mono sm muted">{(i.threat_prob * 100).toFixed(0)}% threat</td></tr>)}</tbody></table>
            </Card>
          )}
        </div>
        <div className="col">
          <Card title="What the file needs">
            <div className="col sm" style={{ gap: 8 }}>
              <div className="row" style={{ alignItems: 'flex-start' }}><FileSpreadsheet size={16} color="#0E8A8C" /><span>One row per network flow with the <b>{meta.raw_columns.length}</b> feature columns (e.g. <span className="mono xs">{meta.raw_columns.slice(0, 4).join(', ')}…</span>).</span></div>
              <div className="row" style={{ alignItems: 'flex-start' }}><CheckCircle2 size={16} color="#2E9E6B" /><span>Blank or invalid cells are imputed automatically; infinite values are cleaned.</span></div>
              <div className="row" style={{ alignItems: 'flex-start' }}><CheckCircle2 size={16} color="#2E9E6B" /><span>Label columns (e.g. <span className="mono xs">Attack_Category</span>) are ignored for detection but shown as a reference if present.</span></div>
              <div className="row" style={{ alignItems: 'flex-start' }}><CheckCircle2 size={16} color="#2E9E6B" /><span>Files missing more than 40% of columns are rejected with a clear message.</span></div>
            </div>
          </Card>
          <Card title="Recent scans">
            {scans === null ? <Spinner /> : scans.length === 0 ? <Empty title="No scans yet" /> : (
              <div className="col" style={{ gap: 6 }}>{scans.slice(0, 8).map((x) => (
                <div key={x.id} className="row" style={{ padding: '6px 0', borderBottom: '1px solid var(--line2)' }}>
                  <div className="grow"><Link to={`/triage?scan=${x.id}`}><b className="sm">{x.filename}</b></Link><div className="xs muted">{fmt(x.rows)} flows · <span style={{ color: '#D64545' }}>{fmt(x.malicious)} malicious</span> · {ago(x.created_at)}</div></div>
                  <button className="btn sm ghost" onClick={() => del(x.id)} aria-label="Delete scan"><Trash2 size={14} /></button>
                </div>))}</div>)}
          </Card>
        </div>
      </div>
    </div>
  )
}
