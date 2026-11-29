import { createContext, useContext, useEffect, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { Crosshair, FlaskConical, Globe2, Grid3x3, KeyRound, LayoutDashboard, ListChecks, LogOut, ScanLine, Search, ShieldCheck } from 'lucide-react'
import { api, getToken, setToken } from './api'
import { Modal, Spinner, ToastProvider, useToast } from './components/ui'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Scan from './pages/Scan'
import Triage from './pages/Triage'
import Analyzer from './pages/Analyzer'
import Intel from './pages/Intel'
import Mitre from './pages/Mitre'
import Lab from './pages/Lab'

const MetaCtx = createContext(null)
export const useMeta = () => useContext(MetaCtx)
export const UserCtx = createContext(null)
export const useUser = () => useContext(UserCtx)

const NAV = [
  ['/', 'Overview', LayoutDashboard], ['/scan', 'New scan', ScanLine], ['/triage', 'Triage queue', ListChecks],
  ['/analyzer', 'Live analyzer', Crosshair], ['/intel', 'Threat intel', Globe2], ['/mitre', 'MITRE map', Grid3x3], ['/lab', 'Model lab', FlaskConical],
]

function PasswordModal({ onClose }) {
  const toast = useToast()
  const [cur, setCur] = useState(''); const [nw, setNw] = useState(''); const [busy, setBusy] = useState(false)
  const save = async () => {
    setBusy(true)
    try { await api.post('/auth/password', { current: cur, new: nw }); toast('Password updated', 'ok'); onClose() } catch (e) { toast(e.message, 'bad') } finally { setBusy(false) }
  }
  return (
    <Modal onClose={onClose}>
      <h2>Change password</h2><p className="muted sm">At least 8 characters with letters and digits.</p>
      <label className="f">Current password</label><input className="in" type="password" value={cur} onChange={(e) => setCur(e.target.value)} />
      <label className="f" style={{ marginTop: 10 }}>New password</label><input className="in" type="password" value={nw} onChange={(e) => setNw(e.target.value)} />
      <div className="row" style={{ marginTop: 16, justifyContent: 'flex-end' }}><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy || !cur || !nw} onClick={save}>{busy ? <Spinner /> : 'Update'}</button></div>
    </Modal>
  )
}

function Shell({ user, onLogout }) {
  const nav = useNavigate()
  const [q, setQ] = useState('')
  const [pw, setPw] = useState(false)
  const [meta, setMeta] = useState(null)
  const [err, setErr] = useState('')
  const loadMeta = () => api.get('/meta').then(setMeta).catch((e) => setErr(e.message))
  useEffect(() => { loadMeta() }, [])
  return (
    <UserCtx.Provider value={user}>
      <MetaCtx.Provider value={{ ...meta, reload: loadMeta }}>
        <div className="app">
          <aside className="side">
            <div className="brand"><div className="logo"><ShieldCheck size={20} /></div><div><b>Sentinel</b><small>Threat analyst console</small></div></div>
            <nav className="nav">{NAV.map(([to, label, I]) => <NavLink key={to} to={to} end={to === '/'} title={label}><I size={18} /><span className="lbl">{label}</span></NavLink>)}</nav>
            <div className="foot"><div className="row"><span className="live" /> <b style={{ color: 'var(--ink)' }}>{meta ? `Model ${meta.version}` : 'Loading…'}</b></div>Hybrid engine: XGBoost · Isolation Forest · Rules</div>
          </aside>
          <div className="main">
            <header className="top">
              <form className="search" onSubmit={(e) => { e.preventDefault(); nav(`/triage?q=${encodeURIComponent(q)}`) }}>
                <Search size={16} color="#93A4AF" /><input aria-label="Search incidents" placeholder="Search incidents by #id, category or notes…" value={q} onChange={(e) => setQ(e.target.value)} />
              </form>
              <div className="right row">
                <span className="sm muted">{user.username} <span className="badge" style={{ marginLeft: 4 }}>{user.role}</span></span>
                <button className="btn sm" onClick={() => setPw(true)} title="Change password"><KeyRound size={14} /></button>
                <button className="btn sm" onClick={onLogout} title="Sign out"><LogOut size={14} />Sign out</button>
              </div>
            </header>
            {err && <div className="page"><div className="notice bad">Could not load model information: {err}</div></div>}
            {meta && (
              <Routes>
                <Route path="/" element={<Overview />} /><Route path="/scan" element={<Scan />} /><Route path="/triage" element={<Triage />} />
                <Route path="/analyzer" element={<Analyzer />} /><Route path="/intel" element={<Intel />} /><Route path="/mitre" element={<Mitre />} />
                <Route path="/lab" element={<Lab />} /><Route path="*" element={<Navigate to="/" />} />
              </Routes>
            )}
          </div>
        </div>
        {pw && <PasswordModal onClose={() => setPw(false)} />}
      </MetaCtx.Provider>
    </UserCtx.Provider>
  )
}

export default function App() {
  const [user, setUser] = useState(null)
  const [ready, setReady] = useState(!getToken())
  useEffect(() => {
    if (getToken()) api.get('/auth/me').then(setUser).catch(() => setToken(null)).finally(() => setReady(true))
    const out = () => setUser(null)
    window.addEventListener('sentinel-logout', out)
    return () => window.removeEventListener('sentinel-logout', out)
  }, [])
  if (!ready) return <div style={{ display: 'grid', placeItems: 'center', height: '100%' }}><Spinner /></div>
  return (
    <ToastProvider>
      {user ? <Shell user={user} onLogout={() => { setToken(null); setUser(null) }} /> : <Login onAuth={(d) => { setToken(d.token); setUser(d.user) }} />}
    </ToastProvider>
  )
}
