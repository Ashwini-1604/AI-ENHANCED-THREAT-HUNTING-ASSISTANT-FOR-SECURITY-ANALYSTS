import { useEffect, useRef, useState } from 'react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { CheckCircle2, Loader2, RefreshCw, XCircle } from 'lucide-react'
import { api } from '../api'
import { useMeta, useUser } from '../App'
import { Badge, Card, Meter, Modal, Notice, Spinner, ago, fmt, pct, useToast } from '../components/ui'

export default function Lab() {
  const meta = useMeta(); const user = useUser(); const toast = useToast()
  const [fb, setFb] = useState(null); const [vers, setVers] = useState([]); const [job, setJob] = useState(null); const [ask, setAsk] = useState(false)
  const timer = useRef()
  const refresh = () => { api.get('/feedback').then(setFb).catch(() => {}); api.get('/models').then(setVers).catch(() => {}) }
  const poll = () => { clearInterval(timer.current); timer.current = setInterval(async () => { try { const s = await api.get('/retrain/status'); setJob(s); if (s.state !== 'running') { clearInterval(timer.current); refresh(); if (s.state === 'done') { meta.reload(); toast(s.result.deployed ? 'New model deployed' : 'Candidate rejected — no regression allowed', s.result.deployed ? 'ok' : 'bad') } } } catch {} }, 2000) }
  useEffect(() => { refresh(); api.get('/retrain/status').then((s) => { setJob(s); if (s.state === 'running') poll() }); return () => clearInterval(timer.current) }, [])
  const start = async () => { setAsk(false); try { await api.post('/retrain'); setJob({ state: 'running', log: [] }); poll() } catch (e) { toast(e.message, 'bad') } }

  const m = meta.metrics
  const engines = [['XGBoost', m.xgboost_binary], ['Isolation Forest', m.isolation_forest], ['Rule engine', m.rule_engine], ['Hybrid (all engines)', m.hybrid]]
  const perClass = Object.entries(m.per_class).map(([name, v]) => ({ name, f1: v['f1-score'], n: v.support })).sort((a, b) => b.f1 - a.f1)
  const fi = Object.entries(meta.feature_importance).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([name, v]) => ({ name: name.replace(/_/g, ' '), v }))
  const cm = m.confusion; const rowMax = cm.map((r) => Math.max(1, ...r))
  const ready = fb && fb.pending >= fb.min_feedback
  const running = job?.state === 'running'
  const K = ({ l, v, c }) => <div className="card kpi"><div className="l">{l}</div><div className="v" style={{ color: c, fontSize: 24 }}>{v}</div></div>
  return (
    <div className="page">
      <div className="page-h"><div><h1>Model lab</h1><p>Performance on the held-out test set, and the analyst-feedback retraining loop.</p></div><Badge c="#0E8A8C" s="#E0F3F3" dot>{meta.version} live · trained {meta.trained_at}</Badge></div>
      <div className="grid g6" style={{ marginBottom: 16 }}>
        <K l="Category accuracy" v={pct(m.accuracy)} /><K l="Macro F1 (21 classes)" v={pct(m.macro_f1)} c="#5B5BD6" /><K l="Hybrid attack recall" v={pct(m.hybrid.recall)} c="#2E9E6B" />
        <K l="Hybrid false-positive rate" v={pct(m.hybrid.fpr)} c="#D64545" /><K l="Threat threshold" v={meta.threat_threshold.toFixed(2)} /><K l="Feedback in model" v={fmt(meta.n_feedback_in_model)} c="#0E8A8C" />
      </div>
      <div className="grid g2" style={{ marginBottom: 16 }}>
        <Card title="Engine comparison" sub={`Binary attack-vs-benign on ${fmt(m.test_rows)} unseen flows`}>
          <table className="tbl"><thead><tr><th>Engine</th><th>Precision</th><th>Recall</th><th>F1</th><th>False +</th></tr></thead><tbody>{engines.map(([n, e]) => <tr key={n}><td><b>{n}</b></td><td className="mono">{pct(e.precision)}</td><td className="mono">{pct(e.recall)}</td><td className="mono">{pct(e.f1)}</td><td className="mono">{pct(e.fpr)}</td></tr>)}</tbody></table>
          <p className="sm muted" style={{ marginBottom: 0 }}>The Isolation Forest and rules are precise but intentionally narrow; they add coverage for zero-day style anomalies and known signatures that the classifier may under-weight. The false-positive rate mostly reflects benign flows that closely resemble attacks in this dataset.</p>
        </Card>
        <Card title="Top features kept by selection" sub="Extra-Trees importance (≥ median)">
          <ResponsiveContainer width="100%" height={250}><BarChart data={fi} layout="vertical" margin={{ left: 20 }}><XAxis type="number" hide /><YAxis type="category" dataKey="name" width={150} fontSize={11} tickLine={false} axisLine={false} /><Tooltip formatter={(v) => v.toFixed(4)} /><Bar dataKey="v" fill="#5B5BD6" radius={[0, 6, 6, 0]} /></BarChart></ResponsiveContainer>
        </Card>
      </div>
      <div className="grid g2" style={{ marginBottom: 16 }}>
        <Card title="F1 by attack category" sub="Low bars = classes where analyst feedback helps most">
          <ResponsiveContainer width="100%" height={300}><BarChart data={perClass}><XAxis dataKey="name" hide /><YAxis domain={[0, 1]} fontSize={11} tickLine={false} axisLine={false} width={30} /><Tooltip formatter={(v, n, p) => [v.toFixed(3), `${p.payload.name} (${p.payload.n} test flows)`]} labelFormatter={() => ''} /><Bar dataKey="f1" radius={[4, 4, 0, 0]}>{perClass.map((p) => <Cell key={p.name} fill={p.f1 >= 0.8 ? '#2E9E6B' : p.f1 >= 0.6 ? '#D99A00' : '#D64545'} />)}</Bar></BarChart></ResponsiveContainer>
        </Card>
        <Card title="Confusion matrix" sub="Rows = true class, columns = predicted (row-normalised). Hover a cell.">
          <div className="heat" style={{ gridTemplateColumns: `repeat(${cm.length},1fr)` }}>{cm.flatMap((r, i) => r.map((v, j) => <i key={i + '-' + j} title={`true ${meta.classes[i]} → predicted ${meta.classes[j]}: ${v}`} style={{ background: v ? `rgba(14,138,140,${0.12 + 0.88 * (v / rowMax[i])})` : '#F3F7F8', outline: i === j && v ? '1px solid #0A6B6D' : 'none' }} />))}</div>
        </Card>
      </div>
      <div className="grid g-21" style={{ marginBottom: 16 }}>
        <Card title="Feedback-driven retraining" sub="Confirm / correct alerts in the triage drawer; retrain when enough labels accumulate">
          {!fb ? <Spinner /> : (<>
            <div className="row" style={{ marginBottom: 6 }}><b>{fb.pending}</b><span className="muted">pending labels · need {fb.min_feedback}</span><span className="right sm muted">{Object.entries(fb.kinds).map(([k, v]) => `${v} ${k.replace('_', ' ')}`).join(' · ') || 'no feedback yet'}</span></div>
            <Meter v={Math.min(1, fb.pending / fb.min_feedback)} c={ready ? '#2E9E6B' : '#5B5BD6'} />
            <div className="row" style={{ marginTop: 14 }}>
              <button className="btn primary" disabled={!ready || running || user.role !== 'admin'} onClick={() => setAsk(true)}>{running ? <Loader2 size={15} className="spin" style={{ border: 0 }} /> : <RefreshCw size={15} />}{running ? 'Retraining…' : 'Retrain with feedback'}</button>
              {user.role !== 'admin' && <span className="sm muted">Administrator role required</span>}
              {user.role === 'admin' && !ready && <span className="sm muted">Collect {fb.min_feedback - fb.pending} more label(s)</span>}
            </div>
            {job && job.state !== 'idle' && (
              <div style={{ marginTop: 14 }}>
                {job.state === 'done' && <Notice kind={job.result.deployed ? 'ok' : ''}>{job.result.deployed ? <CheckCircle2 size={16} /> : <XCircle size={16} />}<span>{job.result.deployed ? `Deployed v${job.result.version}` : `Rejected v${job.result.version}`} — macro-F1 {pct(job.result.macro_f1, 2)} vs {pct(job.result.previous_macro_f1, 2)} previously. {job.result.deployed ? 'Live now, no restart needed.' : 'Kept the current model because quality dropped.'}</span></Notice>}
                {job.state === 'error' && <Notice kind="bad">{job.result?.error}</Notice>}
                <pre className="mono xs" style={{ background: '#132430', color: '#B9E4E5', borderRadius: 10, padding: 12, maxHeight: 150, overflow: 'auto', margin: '10px 0 0' }}>{(job.log || []).join('\n') || 'Starting…'}</pre>
              </div>)}
            <h3 style={{ margin: '18px 0 8px' }}>Recent labels</h3>
            {fb.items.length === 0 ? <div className="muted sm">No feedback yet.</div> : <div style={{ maxHeight: 200, overflow: 'auto' }}><table className="tbl"><tbody>{fb.items.slice(0, 30).map((f) => <tr key={f.id}><td className="mono sm">#{f.incident_id}</td><td className="sm">{f.predicted} → <b>{f.label}</b></td><td className="sm muted">{f.by}</td><td>{f.used ? <Badge c="#2E9E6B" s="#E3F5EC">v{f.used}</Badge> : <Badge>pending</Badge>}</td></tr>)}</tbody></table></div>}
          </>)}
        </Card>
        <Card title="Model versions">
          {vers.map((v) => <div key={v.version} className="row" style={{ padding: '8px 0', borderBottom: '1px solid var(--line2)' }}><div className="grow"><b>v{v.version}</b> <span className="xs muted">{ago(v.created_at)}</span><div className="xs muted">macro-F1 {pct(v.macro_f1, 2)} · {v.feedback_rows} feedback rows</div></div>{v.deployed ? <Badge c="#2E9E6B" s="#E3F5EC" dot>Deployed</Badge> : <Badge c="#8F2B2B" s="#FCEAEA">Rejected</Badge>}</div>)}
          <p className="xs muted" style={{ marginBottom: 0 }}>A candidate is deployed only if its test macro-F1 is within 2 points of the current model — protecting you from bad feedback.</p>
        </Card>
      </div>
      <Card title="Rule engine" sub="Deterministic signatures with thresholds learned from benign traffic (99th percentile)">
        <table className="tbl"><thead><tr><th>ID</th><th>Rule</th><th>Severity weight</th><th>MITRE</th></tr></thead><tbody>{meta.rules.map((r) => <tr key={r.id}><td><Badge>{r.id}</Badge></td><td>{r.name}</td><td className="mono">{r.severity.toFixed(2)}</td><td className="mono sm">{r.mitre_id} · {r.mitre}</td></tr>)}</tbody></table>
      </Card>
      {ask && <Modal onClose={() => setAsk(false)}><h2>Retrain with analyst feedback?</h2><p className="muted">This trains a candidate model on the original data plus {fb.pending} analyst labels (weighted ×3), then compares it to the live model on the test set. It runs in the background for about a minute; detection stays available.</p><div className="row" style={{ justifyContent: 'flex-end' }}><button className="btn" onClick={() => setAsk(false)}>Cancel</button><button className="btn primary" onClick={start}>Start retraining</button></div></Modal>}
    </div>
  )
}
