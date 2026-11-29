import { createContext, useCallback, useContext, useState } from 'react'
import { Brain, TreePine, Ruler, ShieldAlert, ShieldCheck, ShieldQuestion, Inbox } from 'lucide-react'

export const SEV = { Critical: '#C92A4B', High: '#E8590C', Medium: '#D99A00', Low: '#2B8A9E', Info: '#8093A0' }
export const SEV_S = { Critical: '#FCE8ED', High: '#FFEDE0', Medium: '#FFF4D6', Low: '#E2F2F6', Info: '#EAF0F3' }
export const VERDICT = { malicious: '#D64545', suspicious: '#D99A00', benign: '#2E9E6B' }
export const VERDICT_S = { malicious: '#FCEAEA', suspicious: '#FFF4D6', benign: '#E3F5EC' }
export const STATUS = { new: ['New', '#5B5BD6', '#ECECFB'], investigating: ['Investigating', '#D99A00', '#FFF4D6'], resolved: ['Resolved', '#2E9E6B', '#E3F5EC'], false_positive: ['False positive', '#5D7280', '#EAF0F3'] }
export const TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact']
export const fmt = (n) => Number(n ?? 0).toLocaleString()
export const pct = (x, d = 1) => (Number(x ?? 0) * 100).toFixed(d) + '%'
export const nice = (s) => String(s).replace(/_/g, ' ')
export const ago = (iso) => {
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (s < 60) return 'just now'
  if (s < 3600) return Math.floor(s / 60) + 'm ago'
  if (s < 86400) return Math.floor(s / 3600) + 'h ago'
  return Math.floor(s / 86400) + 'd ago'
}

export const Card = ({ title, sub, right, children, className = '', style }) => (
  <div className={'card ' + className} style={style}>
    {(title || right) && (
      <div className="card-h">
        <div><h3>{title}</h3>{sub && <small className="xs">{sub}</small>}</div>
        <div className="right row">{right}</div>
      </div>
    )}
    {children}
  </div>
)
export const Badge = ({ c, s, dot, children }) => (
  <span className="badge" style={{ '--c': c, '--c-s': s }}>{dot && <i />}{children}</span>
)
export const SevBadge = ({ v }) => <Badge c={SEV[v]} s={SEV_S[v]} dot>{v}</Badge>
export const VerdictBadge = ({ v }) => <Badge c={VERDICT[v]} s={VERDICT_S[v]} dot>{v[0].toUpperCase() + v.slice(1)}</Badge>
export const StatusPill = ({ v }) => { const [l, c, s] = STATUS[v] || STATUS.new; return <Badge c={c} s={s}>{l}</Badge> }
export const Risk = ({ v, sev }) => <span className="risk" style={{ '--c': SEV[sev], '--c-s': SEV_S[sev] }}>{v}</span>
export const Spinner = () => <span className="spin" />
export const Empty = ({ icon: I = Inbox, title, children }) => (
  <div className="empty"><div className="ic"><I size={26} /></div><h3 style={{ color: 'var(--ink)' }}>{title}</h3><div style={{ marginTop: 4 }}>{children}</div></div>
)
export const Skel = ({ h = 18, w = '100%' }) => <div className="skel" style={{ height: h, width: w }} />
export const Notice = ({ kind = '', children }) => <div className={'notice ' + kind}>{children}</div>
export const Meter = ({ v, c, mark }) => (
  <div className="meter" style={{ '--c': c }}><b style={{ width: Math.min(100, Math.max(0, v * 100)) + '%' }} />{mark != null && <i className="mark" style={{ left: mark * 100 + '%' }} />}</div>
)
export const Seg = ({ value, onChange, options }) => (
  <div className="seg">{options.map(([v, l]) => <button key={v} className={value === v ? 'on' : ''} onClick={() => onChange(v)}>{l}</button>)}</div>
)
export const Modal = ({ children, onClose }) => <div className="modal" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}><div>{children}</div></div>

/* semicircular risk dial */
export function Gauge({ value, sev, size = 170 }) {
  const c = SEV[sev] || '#8093A0'
  return (
    <svg width={size} height={size * 0.62} viewBox="0 0 160 100" role="img" aria-label={`Risk ${value} of 100`}>
      <path d="M15 85 A65 65 0 0 1 145 85" fill="none" stroke="#E7EEF1" strokeWidth="13" strokeLinecap="round" />
      <path d="M15 85 A65 65 0 0 1 145 85" fill="none" stroke={c} strokeWidth="13" strokeLinecap="round" pathLength="100" strokeDasharray={`${value} 100`} style={{ transition: 'stroke-dasharray .6s' }} />
      <text x="80" y="76" textAnchor="middle" fontSize="30" fontWeight="700" fill="#132430">{value}</text>
      <text x="80" y="93" textAnchor="middle" fontSize="9" fontWeight="650" letterSpacing="1.2" fill={c}>{(sev || '').toUpperCase()} RISK</text>
    </svg>
  )
}

/* Signature widget: three engines -> one vote */
export function VoteTrace({ d, threshold = 0.5 }) {
  const v = d.votes || {}
  const lanes = [
    { k: 'xgboost', icon: Brain, name: 'XGBoost', sub: 'supervised classifier', val: d.threat_prob, text: `${(d.threat_prob * 100).toFixed(0)}% threat`, mark: threshold },
    { k: 'isolation_forest', icon: TreePine, name: 'Isolation Forest', sub: 'unsupervised anomaly', val: d.anomaly, text: `${(d.anomaly * 100).toFixed(0)}% anomalous`, mark: 0.5 },
    { k: 'rules', icon: Ruler, name: 'Rule engine', sub: 'deterministic signatures', val: Math.min(1, (d.rules?.length || 0) / 3), text: `${d.rules?.length || 0} rule hit${d.rules?.length === 1 ? '' : 's'}` },
  ]
  const Icon = d.verdict === 'malicious' ? ShieldAlert : d.verdict === 'suspicious' ? ShieldQuestion : ShieldCheck
  return (
    <div className="trace">
      {lanes.map((l) => (
        <div key={l.k} className={'lane ' + (v[l.k] ? 'hit' : '')}>
          <div className="nm"><l.icon size={18} color={v[l.k] ? '#D64545' : '#93A4AF'} /><div>{l.name}<span>{l.sub}</span></div></div>
          <Meter v={l.val} c={v[l.k] ? '#D64545' : '#9CB5BE'} mark={l.mark} />
          <div className="sm" style={{ textAlign: 'right', fontWeight: 650, color: v[l.k] ? '#D64545' : 'var(--muted)' }}>{l.text}</div>
        </div>
      ))}
      <div className="verdictbar" style={{ '--c': VERDICT[d.verdict], '--c-s': VERDICT_S[d.verdict] }}>
        <Icon size={20} /> Hybrid decision: {v.count ?? 0}/3 engines flagged → {d.verdict.toUpperCase()}
        <span className="right sm" style={{ fontWeight: 500 }}>{(d.confidence * 100).toFixed(0)}% class confidence</span>
      </div>
    </div>
  )
}

export const KillChain = ({ tactic }) => (
  <div className="chain" aria-label="MITRE ATT&CK tactic position">
    {TACTICS.map((t) => <span key={t} className={t === tactic ? 'on' : ''}>{t}</span>)}
  </div>
)

/* diverging SHAP bars */
export function ShapBars({ data, category }) {
  if (!data?.features?.length) return <div className="muted sm">No explanation available.</div>
  const max = Math.max(...data.features.map((f) => Math.abs(f.shap)), 1e-9)
  const pos = category === 'BENIGN' ? '#2E9E6B' : '#D64545'
  return (
    <div>
      <div className="row sm muted" style={{ justifyContent: 'space-between', margin: '0 60px 4px 158px' }}><span>← argues against</span><span>supports {category} →</span></div>
      {data.features.map((f) => {
        const w = (Math.abs(f.shap) / max) * 50
        return (
          <div className="shap" key={f.feature} title={`${f.feature} = ${f.value}`}>
            <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{nice(f.feature)}<span className="faint mono xs"> {Number(f.value).toLocaleString(undefined, { maximumFractionDigits: 2 })}</span></div>
            <div className="bar"><b style={{ width: w + '%', left: f.shap >= 0 ? '50%' : 50 - w + '%', background: f.shap >= 0 ? pos : '#7C93A3' }} /></div>
            <div className="mono xs" style={{ textAlign: 'right', color: f.shap >= 0 ? pos : '#5D7280' }}>{f.shap > 0 ? '+' : ''}{f.shap.toFixed(2)}</div>
          </div>
        )
      })}
    </div>
  )
}

/* toasts */
const ToastCtx = createContext(() => {})
export const useToast = () => useContext(ToastCtx)
export function ToastProvider({ children }) {
  const [list, setList] = useState([])
  const push = useCallback((msg, kind = '') => {
    const id = Math.random()
    setList((l) => [...l, { id, msg, kind }])
    setTimeout(() => setList((l) => l.filter((x) => x.id !== id)), 4200)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">{list.map((t) => <div key={t.id} className={'toast ' + t.kind}>{t.msg}</div>)}</div>
    </ToastCtx.Provider>
  )
}
