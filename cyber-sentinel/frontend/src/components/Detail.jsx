import { useEffect, useState } from 'react'
import { AlertTriangle, Check, ClipboardCopy, ExternalLink, Flag, Save, ThumbsDown, ThumbsUp } from 'lucide-react'
import { api } from '../api'
import { Badge, Card, Gauge, KillChain, Meter, Seg, SevBadge, Spinner, ShapBars, StatusPill, VerdictBadge, VoteTrace, ago, nice, useToast } from './ui'

export default function Detail({ data, shap: shapIn, meta, onChange }) {
  const toast = useToast()
  const id = data.id ?? data.incident_id
  const [shap, setShap] = useState(shapIn || null)
  const [done, setDone] = useState({})
  const [notes, setNotes] = useState(data.notes || '')
  const [reclass, setReclass] = useState('')
  const [comment, setComment] = useState('')
  const [busy, setBusy] = useState(false)
  const [showFeat, setShowFeat] = useState(false)
  const kb = data.kb || {}

  useEffect(() => { setNotes(data.notes || ''); setDone({}); setReclass(''); setComment('') }, [id])
  useEffect(() => {
    setShap(shapIn || null)
    if (!shapIn && id) api.get(`/incidents/${id}/explain`).then(setShap).catch(() => setShap({ features: [] }))
  }, [id, shapIn])

  const act = async (fn, ok) => {
    setBusy(true)
    try { const r = await fn(); if (ok) toast(ok, 'ok'); onChange?.(r) } catch (e) { toast(e.message, 'bad') } finally { setBusy(false) }
  }
  const setStatus = (status) => act(() => api.patch(`/incidents/${id}`, { status }), 'Status updated')
  const saveNotes = () => act(() => api.patch(`/incidents/${id}`, { notes }), 'Notes saved')
  const fb = (kind) => act(async () => {
    const r = await api.post(`/incidents/${id}/feedback`, { kind, corrected_category: reclass || undefined, comment })
    setComment(''); return { ...(await api.get(`/incidents/${id}`)), _pending: r.pending }
  }, 'Feedback recorded - it will train the next model')
  const copyPlaybook = () => { navigator.clipboard?.writeText(`${data.category} playbook (incident #${id ?? '-'})\n` + (kb.mitigation || []).map((s, i) => `${i + 1}. ${s}`).join('\n')); toast('Playbook copied', 'ok') }

  return (
    <div className="col" style={{ gap: 14 }}>
      <div className="row wrap">
        <div className="grow">
          <div className="row wrap" style={{ gap: 6 }}><VerdictBadge v={data.verdict} /><SevBadge v={data.severity} />{data.status && <StatusPill v={data.status} />}
            {data.truth && <Badge c={data.truth === data.category ? '#2E9E6B' : '#D99A00'} s={data.truth === data.category ? '#E3F5EC' : '#FFF4D6'}>Dataset label: {data.truth}</Badge>}</div>
          <h2 style={{ fontSize: 22, marginTop: 6 }}>{data.category === 'BENIGN' ? 'Benign traffic' : data.category}</h2>
          <div className="muted sm">{kb.description}{id ? ` · #${id}` : ''}{data.created_at ? ` · ${ago(data.created_at)}` : ''}{data.model_version ? ` · model ${data.model_version}` : ''}</div>
        </div>
        <Gauge value={data.risk} sev={data.severity} />
      </div>

      <Card title="Verdict trace" sub="How the three detection engines voted"><VoteTrace d={data} threshold={meta?.threat_threshold ?? 0.5} /></Card>

      {kb.tactic && (
        <Card title="MITRE ATT&CK mapping" right={<a className="sm row" href={kb.url} target="_blank" rel="noreferrer">{kb.technique_id} <ExternalLink size={13} /></a>}>
          <KillChain tactic={kb.tactic} />
          <div style={{ marginTop: 8 }}><b>{kb.tactic}</b> → {kb.technique} <span className="muted">({kb.technique_id})</span></div>
        </Card>
      )}

      <Card title="Why was this flagged?" sub="SHAP values from the XGBoost model (TreeSHAP)">
        {shap ? <ShapBars data={shap} category={data.category} /> : <div className="row muted"><Spinner /> Computing explanation…</div>}
      </Card>

      {data.rules?.length > 0 && (
        <Card title="Rule engine hits">
          {data.rules.map((r) => <div key={r.id} className="row" style={{ padding: '5px 0' }}><Badge c="#D64545" s="#FCEAEA">{r.id}</Badge><span className="grow">{r.name}</span><span className="mono xs muted">{r.mitre_id}</span></div>)}
        </Card>
      )}

      {data.verdict !== 'benign' && (
        <Card title="Mitigation playbook" sub="Tick steps as you complete them" right={<button className="btn sm" onClick={copyPlaybook}><ClipboardCopy size={13} />Copy</button>}>
          <div className="col" style={{ gap: 8 }}>
            {(kb.mitigation || []).map((s, i) => (
              <div key={i} className={'check ' + (done[i] ? 'done' : '')} onClick={() => setDone({ ...done, [i]: !done[i] })} role="checkbox" aria-checked={!!done[i]} tabIndex={0} onKeyDown={(e) => e.key === ' ' && (e.preventDefault(), setDone({ ...done, [i]: !done[i] }))}>
                <Check size={16} color={done[i] ? '#2E9E6B' : '#C6D3DA'} /><span>{s}</span>
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card title="Class probabilities">
        {(data.top || []).map((t) => <div key={t.category} className="row" style={{ marginBottom: 6 }}><span style={{ width: 170 }} className="sm">{t.category}</span><div className="grow"><Meter v={t.p} c={t.category === 'BENIGN' ? '#2E9E6B' : '#5B5BD6'} /></div><span className="mono xs" style={{ width: 44, textAlign: 'right' }}>{(t.p * 100).toFixed(1)}%</span></div>)}
      </Card>

      <Card title="Flow details" right={<button className="btn sm ghost" onClick={() => setShowFeat(!showFeat)}>{showFeat ? 'Hide' : 'Show'}</button>}>
        {showFeat ? (
          <div style={{ maxHeight: 260, overflow: 'auto' }}><table className="tbl"><tbody>{Object.entries(data.features || {}).map(([k, v]) => <tr key={k}><td className="muted">{nice(k)}</td><td className="mono" style={{ textAlign: 'right' }}>{v === null ? '—' : String(v)}</td></tr>)}</tbody></table></div>
        ) : <span className="muted sm">{Object.keys(data.features || {}).length} raw features hidden</span>}
      </Card>

      {id ? (
        <Card title="Analyst workspace">
          <label className="f">Status</label>
          <Seg value={data.status} onChange={setStatus} options={[['new', 'New'], ['investigating', 'Investigating'], ['resolved', 'Resolved'], ['false_positive', 'False +']]} />
          <label className="f" style={{ marginTop: 14 }}>Investigation notes</label>
          <textarea className="in" rows={3} maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="What did you find? Hosts affected, tickets, next steps…" />
          <div className="row" style={{ marginTop: 8 }}><span className="xs faint">{notes.length}/2000</span><button className="btn sm right" disabled={busy || notes === (data.notes || '')} onClick={saveNotes}><Save size={13} />Save notes</button></div>

          <div style={{ borderTop: '1px solid var(--line)', margin: '16px 0' }} />
          <div className="row"><Flag size={15} color="#5B5BD6" /><b>Teach the model</b><span className="muted sm">Your labels feed the retraining loop</span></div>
          <div className="row wrap" style={{ marginTop: 10 }}>
            <button className="btn ok sm" disabled={busy} onClick={() => fb('confirm')}><ThumbsUp size={14} />Verdict is correct</button>
            {data.verdict !== 'benign' && <button className="btn bad sm" disabled={busy} onClick={() => fb('false_positive')}><ThumbsDown size={14} />False positive</button>}
          </div>
          <div className="row" style={{ marginTop: 10 }}>
            <select className="in" value={reclass} onChange={(e) => setReclass(e.target.value)} aria-label="Correct category"><option value="">Wrong category? Pick the right one…</option>{(meta?.classes || []).map((c) => <option key={c}>{c}</option>)}</select>
            <button className="btn sm" disabled={busy || !reclass} onClick={() => fb('reclassify')}>Reclassify</button>
          </div>
          <input className="in" style={{ marginTop: 8 }} maxLength={1000} placeholder="Optional comment" value={comment} onChange={(e) => setComment(e.target.value)} />
          {data.feedback?.length > 0 && <div className="col" style={{ marginTop: 10, gap: 4 }}>{data.feedback.map((f, i) => <div key={i} className="sm muted">• {f.kind.replace('_', ' ')} → <b>{f.label}</b> {f.used ? <Badge c="#2E9E6B" s="#E3F5EC">trained in v{f.used}</Badge> : <Badge>pending</Badge>}</div>)}</div>}
        </Card>
      ) : <div className="notice info"><AlertTriangle size={16} />This analysis wasn't saved, so it can't be triaged or used as feedback.</div>}
    </div>
  )
}
