import { useState } from 'react'
import { Brain, Grid3x3, MessageSquareWarning, ShieldCheck, Zap } from 'lucide-react'
import { api } from '../api'
import { Spinner } from '../components/ui'

export default function Login({ onAuth }) {
  const [mode, setMode] = useState('login')
  const [u, setU] = useState(''); const [p, setP] = useState(''); const [p2, setP2] = useState('')
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault(); setErr('')
    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(u)) return setErr('Username: 3-32 letters, digits, dot, dash or underscore.')
    if (mode === 'register') {
      if (p.length < 8 || !/[A-Za-z]/.test(p) || !/\d/.test(p)) return setErr('Password needs 8+ characters with letters and digits.')
      if (p !== p2) return setErr('Passwords do not match.')
    }
    setBusy(true)
    try { onAuth(await api.post(`/auth/${mode}`, { username: u, password: p })) } catch (x) { setErr(x.message) } finally { setBusy(false) }
  }
  const F = ({ i: I, t, d }) => <div className="feat"><div className="ic"><I size={17} /></div><div><b>{t}</b><div className="muted sm">{d}</div></div></div>
  return (
    <div className="auth">
      <section className="hero">
        <div className="row"><div className="brand" style={{ padding: 0 }}><div className="logo"><ShieldCheck size={20} /></div><div><b style={{ fontSize: 20 }}>Cyber Sentinel</b></div></div></div>
        <h1 style={{ fontSize: 34, lineHeight: 1.15, maxWidth: 460 }}>See the threat, understand why, and act — in one console.</h1>
        <div className="col" style={{ gap: 16, maxWidth: 460 }}>
          <F i={Zap} t="Three engines, one verdict" d="XGBoost, Isolation Forest and a rule engine vote on every flow." />
          <F i={Brain} t="Explainable by default" d="SHAP shows exactly which features drove each alert." />
          <F i={Grid3x3} t="MITRE ATT&CK + playbooks" d="Every incident maps to a tactic with ready-to-run mitigation steps." />
          <F i={MessageSquareWarning} t="Learns from you" d="Confirm or correct alerts and the models retrain on your feedback." />
        </div>
      </section>
      <section className="form">
        <form onSubmit={submit} style={{ width: 'min(360px,100%)' }} className="col" noValidate>
          <h1>{mode === 'login' ? 'Welcome back' : 'Create analyst account'}</h1>
          <p className="muted" style={{ margin: 0 }}>{mode === 'login' ? 'Sign in to your SOC workspace.' : 'Choose a username and a strong password.'}</p>
          <div><label className="f" htmlFor="u">Username</label><input id="u" className="in" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} autoFocus /></div>
          <div><label className="f" htmlFor="p">Password</label><input id="p" className="in" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={p} onChange={(e) => setP(e.target.value)} /></div>
          {mode === 'register' && <div><label className="f" htmlFor="p2">Confirm password</label><input id="p2" className="in" type="password" autoComplete="new-password" value={p2} onChange={(e) => setP2(e.target.value)} /></div>}
          {err && <div className="notice bad" role="alert">{err}</div>}
          <button className="btn primary" style={{ justifyContent: 'center', padding: 11 }} disabled={busy || !u || !p}>{busy ? <Spinner /> : mode === 'login' ? 'Sign in' : 'Create account'}</button>
          <div className="sm muted" style={{ textAlign: 'center' }}>{mode === 'login' ? 'New analyst?' : 'Already registered?'}{' '}
            <a href="#" onClick={(e) => { e.preventDefault(); setMode(mode === 'login' ? 'register' : 'login'); setErr('') }}>{mode === 'login' ? 'Create an account' : 'Sign in'}</a></div>
        </form>
      </section>
    </div>
  )
}
