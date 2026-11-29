import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Download, Filter, Inbox, X } from 'lucide-react'
import { api } from '../api'
import { useMeta } from '../App'
import Detail from '../components/Detail'
import { Card, Empty, Risk, SevBadge, Skel, StatusPill, VerdictBadge, ago, fmt, useToast } from '../components/ui'

const DEFAULT_VERDICT = 'malicious,suspicious'
export default function Triage() {
  const meta = useMeta(); const toast = useToast()
  const [sp, setSp] = useSearchParams()
  const [data, setData] = useState(null); const [err, setErr] = useState(''); const [page, setPage] = useState(1)
  const [detail, setDetail] = useState(null); const [sel, setSel] = useState(new Set()); const [bulk, setBulk] = useState('resolved')
  const [q, setQ] = useState(sp.get('q') || '')
  const verdict = sp.get('verdict') ?? DEFAULT_VERDICT
  const openId = Number(sp.get('open')) || 0
  const setP = (k, v) => { const n = new URLSearchParams(sp); v ? n.set(k, v) : n.delete(k); setSp(n, { replace: true }); if (k !== 'open') setPage(1) }
  const qs = () => { const n = new URLSearchParams(); ['severity', 'status', 'category', 'scan', 'min_risk', 'sort', 'q'].forEach((k) => sp.get(k) && n.set(k === 'scan' ? 'scan_id' : k, sp.get(k))); n.set('verdict', verdict); return n }

  const key = qs().toString()
  const load = useCallback(() => {
    const n = qs(); n.set('page', page); n.set('size', 25)
    api.get('/incidents?' + n).then((d) => { setData(d); setErr('') }).catch((e) => setErr(e.message))
  }, [key, page])
  useEffect(() => { setData(null); load() }, [key, page])
  useEffect(() => { const t = setTimeout(() => q !== (sp.get('q') || '') && setP('q', q), 350); return () => clearTimeout(t) }, [q])
  useEffect(() => { setQ(sp.get('q') || '') }, [sp.get('q')])
  useEffect(() => { if (!openId) return setDetail(null); api.get('/incidents/' + openId).then(setDetail).catch((e) => { toast(e.message, 'bad'); setP('open', '') }) }, [openId])

  const items = data?.items || []
  const pages = data ? Math.max(1, Math.ceil(data.total / data.size)) : 1
  const merge = (r) => {
    setDetail((d) => (d && d.id === (r.id ?? d.id) ? { ...d, ...r } : d))
    setData((d) => d && { ...d, items: d.items.map((i) => (i.id === r.id ? { ...i, status: r.status ?? i.status } : i)) })
  }
  const quick = async (status) => { if (!openId) return; try { merge(await api.patch(`/incidents/${openId}`, { status })); toast(`Marked ${status.replace('_', ' ')}`, 'ok') } catch (e) { toast(e.message, 'bad') } }
  const move = (dx) => { const k = items.findIndex((i) => i.id === openId); const nx = items[k + dx]; if (nx) setP('open', nx.id) }
  const toggleVerdict = (v) => { const s = new Set(verdict.split(',').filter(Boolean)); s.has(v) ? s.delete(v) : s.add(v); setP('verdict', s.size ? [...s].join(',') : 'all_off') }

  useEffect(() => {
    const h = (e) => {
      if (/INPUT|TEXTAREA|SELECT/.test(e.target.tagName) || e.metaKey || e.ctrlKey) return
      if (e.key === 'j') items.length && (openId ? move(1) : setP('open', items[0].id))
      else if (e.key === 'k') move(-1)
      else if (e.key === 'Escape') openId && setP('open', '')
      else if (e.key === 'i') quick('investigating')
      else if (e.key === 'r') quick('resolved')
    }
    window.addEventListener('keydown', h); return () => window.removeEventListener('keydown', h)
  })
  const applyBulk = async () => { try { const r = await api.post('/incidents/bulk', { ids: [...sel], status: bulk }); toast(`${r.updated} incidents updated`, 'ok'); setSel(new Set()); load() } catch (e) { toast(e.message, 'bad') } }
  const allOn = items.length > 0 && items.every((i) => sel.has(i.id))

  return (
    <div className="page">
      <div className="page-h"><div><h1>Triage queue</h1><p>Work alerts from highest risk down. <kbd>j</kbd>/<kbd>k</kbd> next/prev · <kbd>i</kbd> investigating · <kbd>r</kbd> resolved · <kbd>Esc</kbd> close</p></div>
        <button className="btn right" onClick={() => api.download('/export/incidents.csv?' + qs(), 'incidents_report.csv').catch((e) => toast(e.message, 'bad'))}><Download size={15} />Export CSV</button></div>
      <Card style={{ marginBottom: 16, padding: 14 }}>
        <div className="row wrap">
          <Filter size={16} color="#93A4AF" />
          {['malicious', 'suspicious', 'benign'].map((v) => <button key={v} className={'chip ' + (verdict.split(',').includes(v) ? 'on' : '')} onClick={() => toggleVerdict(v)}>{v}</button>)}
          <select className="in" style={{ width: 130 }} value={sp.get('severity') || ''} onChange={(e) => setP('severity', e.target.value)} aria-label="Severity"><option value="">Any severity</option>{['Critical', 'High', 'Medium', 'Low', 'Info'].map((s) => <option key={s}>{s}</option>)}</select>
          <select className="in" style={{ width: 140 }} value={sp.get('status') || ''} onChange={(e) => setP('status', e.target.value)} aria-label="Status"><option value="">Any status</option>{['new', 'investigating', 'resolved', 'false_positive'].map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select>
          <select className="in" style={{ width: 170 }} value={sp.get('category') || ''} onChange={(e) => setP('category', e.target.value)} aria-label="Category"><option value="">Any category</option>{meta.classes.filter((c) => c !== 'BENIGN').map((c) => <option key={c}>{c}</option>)}</select>
          <select className="in" style={{ width: 120 }} value={sp.get('min_risk') || ''} onChange={(e) => setP('min_risk', e.target.value)} aria-label="Minimum risk"><option value="">Any risk</option>{[20, 40, 65, 85].map((r) => <option key={r} value={r}>Risk ≥ {r}</option>)}</select>
          <select className="in" style={{ width: 120 }} value={sp.get('sort') || 'risk'} onChange={(e) => setP('sort', e.target.value)} aria-label="Sort"><option value="risk">Highest risk</option><option value="new">Newest</option><option value="old">Oldest</option></select>
          <input className="in" style={{ width: 170 }} placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" />
          {sp.get('scan') && <button className="chip on" onClick={() => setP('scan', '')}>Scan #{sp.get('scan')} <X size={12} /></button>}
        </div>
      </Card>
      {sel.size > 0 && <div className="notice info row" style={{ marginBottom: 12 }}><b>{sel.size} selected</b><select className="in" style={{ width: 160 }} value={bulk} onChange={(e) => setBulk(e.target.value)}>{['investigating', 'resolved', 'false_positive'].map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select><button className="btn sm primary" onClick={applyBulk}>Apply</button><button className="btn sm" onClick={() => setSel(new Set())}>Clear</button></div>}
      <Card style={{ padding: 0, overflow: 'hidden' }}>
        {err ? <div style={{ padding: 18 }}><div className="notice bad">{err}</div></div> : !data ? <div style={{ padding: 18 }} className="col">{[1, 2, 3, 4, 5].map((i) => <Skel key={i} h={30} />)}</div> : items.length === 0 ? <Empty icon={Inbox} title="Nothing matches these filters">Adjust the filters, or run a scan to generate incidents.</Empty> : (
          <div style={{ overflow: 'auto' }}><table className="tbl">
            <thead><tr><th style={{ width: 34 }}><input type="checkbox" checked={allOn} onChange={() => setSel(allOn ? new Set() : new Set(items.map((i) => i.id)))} aria-label="Select all" /></th><th>Risk</th><th>Category</th><th>Verdict</th><th>Severity</th><th>Engines</th><th>Status</th><th>ID</th><th>When</th></tr></thead>
            <tbody>{items.map((i) => (
              <tr key={i.id} className={'click ' + (i.id === openId ? 'sel' : '')} onClick={() => setP('open', i.id)}>
                <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={sel.has(i.id)} onChange={() => { const n = new Set(sel); n.has(i.id) ? n.delete(i.id) : n.add(i.id); setSel(n) }} aria-label={`Select ${i.id}`} /></td>
                <td><Risk v={i.risk} sev={i.severity} /></td><td><b>{i.category}</b></td><td><VerdictBadge v={i.verdict} /></td><td><SevBadge v={i.severity} /></td>
                <td><span className="dots" title={`${i.votes.count}/3 engines flagged`}><i className={i.votes.xgboost ? 'on' : ''} /><i className={i.votes.isolation_forest ? 'on' : ''} /><i className={i.votes.rules ? 'on' : ''} /></span></td>
                <td><StatusPill v={i.status} /></td><td className="mono sm muted">#{i.id}</td><td className="sm muted">{ago(i.created_at)}</td></tr>))}</tbody></table></div>
        )}
        {data && data.total > 0 && <div className="row" style={{ padding: '10px 16px', borderTop: '1px solid var(--line)' }}><span className="sm muted">{fmt(data.total)} incidents · page {page} of {pages}</span>
          <div className="right row"><button className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="Previous page"><ChevronLeft size={14} /></button><button className="btn sm" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label="Next page"><ChevronRight size={14} /></button></div></div>}
      </Card>
      {openId > 0 && (<>
        <div className="scrim" onClick={() => setP('open', '')} />
        <aside className="drawer" role="dialog" aria-label="Incident detail">
          <div className="drawer-h"><b>Incident #{openId}</b><span className="xs muted">use j / k to move</span>
            <div className="right row"><button className="btn sm" onClick={() => move(-1)} aria-label="Previous"><ChevronLeft size={14} /></button><button className="btn sm" onClick={() => move(1)} aria-label="Next"><ChevronRight size={14} /></button><button className="btn sm" onClick={() => setP('open', '')} aria-label="Close"><X size={14} /></button></div></div>
          <div className="drawer-b">{detail && detail.id === openId ? <Detail data={detail} meta={meta} onChange={merge} /> : <><Skel h={60} /><Skel h={160} /><Skel h={120} /></>}</div>
        </aside></>)}
    </div>
  )
}
