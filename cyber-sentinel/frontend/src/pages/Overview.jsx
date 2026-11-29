import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, PolarAngleAxis, PolarGrid, Radar, RadarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, AlertOctagon, Flag, Gauge as G, ScanLine, ShieldQuestion, Waves } from 'lucide-react'
import { api } from '../api'
import { Card, Empty, Risk, SEV, SevBadge, Skel, StatusPill, TACTICS, fmt, ago } from '../components/ui'

const Kpi = ({ i: I, l, v, tint, c }) => <div className="card kpi" style={{ '--tint': tint }}><div className="l"><I size={14} color={c} />{l}</div><div className="v" style={{ color: c }}>{v}</div></div>

export default function Overview() {
  const [d, setD] = useState(null); const [err, setErr] = useState('')
  const nav = useNavigate()
  useEffect(() => { api.get('/dashboard').then(setD).catch((e) => setErr(e.message)) }, [])
  if (err) return <div className="page"><div className="notice bad">{err}</div></div>
  if (!d) return <div className="page"><div className="grid g4">{[1, 2, 3, 4].map((i) => <div key={i} className="card"><Skel h={50} /></div>)}</div></div>
  const open = (d.status.new || 0) + (d.status.investigating || 0)
  const flagged = (d.verdicts.malicious || 0) + (d.verdicts.suspicious || 0)
  const sev = Object.keys(SEV).map((k) => ({ name: k, value: d.severity[k] || 0 })).filter((x) => x.value)
  const cats = Object.entries(d.categories).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value).slice(0, 8)
  const radar = TACTICS.map((t) => ({ t: t.replace('Command and Control', 'C2').replace('Privilege Escalation', 'Priv. Esc.').replace('Resource Development', 'Resource Dev').replace('Lateral Movement', 'Lateral Mvmt').replace('Defense Evasion', 'Def. Evasion'), v: d.tactics[t] || 0 }))
  return (
    <div className="page">
      <div className="page-h"><div><h1>Security overview</h1><p>Everything your engines have flagged, at a glance · model {d.model}</p></div>
        <Link to="/scan" className="btn primary right"><ScanLine size={16} />Scan traffic</Link></div>
      {d.total === 0 ? (
        <Card><Empty icon={ScanLine} title="No traffic analysed yet"><p>Upload a network-flow CSV or try the built-in sample to see detections, explanations and MITRE mappings.</p><Link to="/scan" className="btn primary" style={{ marginTop: 10 }}>Run your first scan</Link></Empty></Card>
      ) : (<>
        <div className="grid g6" style={{ marginBottom: 16 }}>
          <Kpi i={Activity} l="Flows analysed" v={fmt(d.total)} c="#132430" tint="#E0F3F3" />
          <Kpi i={AlertOctagon} l="Malicious" v={fmt(d.verdicts.malicious)} c="#D64545" tint="#FCEAEA" />
          <Kpi i={ShieldQuestion} l="Suspicious" v={fmt(d.verdicts.suspicious)} c="#D99A00" tint="#FFF4D6" />
          <Kpi i={G} l="Avg. risk of alerts" v={Math.round(d.avg_risk)} c="#5B5BD6" tint="#ECECFB" />
          <Kpi i={Waves} l="Open incidents" v={fmt(open)} c="#E8590C" tint="#FFEDE0" />
          <Kpi i={Flag} l="Feedback pending" v={d.pending_feedback} c="#0E8A8C" tint="#E0F3F3" />
        </div>
        <div className="grid g-21" style={{ marginBottom: 16 }}>
          <Card title="Detections — last 14 days" sub="By analysis date">
            <ResponsiveContainer width="100%" height={240}><AreaChart data={d.timeline}><CartesianGrid stroke="#EEF3F5" vertical={false} /><XAxis dataKey="date" tickFormatter={(x) => x.slice(5)} fontSize={11} tickLine={false} axisLine={false} /><YAxis fontSize={11} tickLine={false} axisLine={false} width={40} /><Tooltip />
              <Area dataKey="malicious" stackId="1" stroke="#D64545" fill="#FCEAEA" name="Malicious" /><Area dataKey="suspicious" stackId="1" stroke="#D99A00" fill="#FFF4D6" name="Suspicious" /></AreaChart></ResponsiveContainer>
          </Card>
          <Card title="Alert severity">
            {sev.length ? <ResponsiveContainer width="100%" height={240}><PieChart><Pie data={sev} dataKey="value" innerRadius={55} outerRadius={85} paddingAngle={2} onClick={(e) => nav(`/triage?severity=${e.name}`)} cursor="pointer">{sev.map((s) => <Cell key={s.name} fill={SEV[s.name]} />)}</Pie><Tooltip /></PieChart></ResponsiveContainer> : <Empty title="No alerts" />}
            <div className="row wrap" style={{ justifyContent: 'center' }}>{sev.map((s) => <Link key={s.name} to={`/triage?severity=${s.name}`} style={{ textDecoration: 'none' }}><SevBadge v={s.name} /> <span className="sm mono">{fmt(s.value)}</span></Link>)}</div>
          </Card>
        </div>
        <div className="grid g3" style={{ marginBottom: 16 }}>
          <Card title="Top attack categories" sub="Click a bar to filter the queue">
            <ResponsiveContainer width="100%" height={260}><BarChart data={cats} layout="vertical" margin={{ left: 20 }}><XAxis type="number" hide /><YAxis dataKey="name" type="category" width={110} fontSize={11} tickLine={false} axisLine={false} /><Tooltip cursor={{ fill: '#F3F7F8' }} />
              <Bar dataKey="value" fill="#0E8A8C" radius={[0, 6, 6, 0]} cursor="pointer" onClick={(e) => nav(`/triage?category=${encodeURIComponent(e.name)}`)} /></BarChart></ResponsiveContainer>
          </Card>
          <Card title="ATT&CK tactic radar" sub="Where attackers are in the kill chain">
            <ResponsiveContainer width="100%" height={260}><RadarChart data={radar} outerRadius="68%"><PolarGrid stroke="#DDE7EB" /><PolarAngleAxis dataKey="t" fontSize={9} /><Radar dataKey="v" stroke="#5B5BD6" fill="#5B5BD6" fillOpacity={0.3} /><Tooltip /></RadarChart></ResponsiveContainer>
          </Card>
          <Card title="Engine agreement" sub="How many engines flagged each alert">
            {[['1 engine', d.engine_votes[1], '#D99A00'], ['2 engines', d.engine_votes[2], '#E8590C'], ['All 3 engines', d.engine_votes[3], '#D64545']].map(([l, n, c]) => {
              const tot = d.engine_votes.reduce((a, b) => a + b, 0) || 1
              return <div key={l} style={{ marginBottom: 14 }}><div className="row sm"><b>{l}</b><span className="right mono">{fmt(n)} · {Math.round((n / tot) * 100)}%</span></div><div className="meter" style={{ '--c': c, marginTop: 5 }}><b style={{ width: (n / tot) * 100 + '%' }} /></div></div>
            })}
            <div className="muted sm">Alerts confirmed by several independent engines deserve attention first.</div>
            <div className="row wrap" style={{ marginTop: 14 }}>{Object.entries(d.status).map(([k, v]) => <span key={k}><StatusPill v={k} /> <b className="mono sm">{fmt(v)}</b></span>)}</div>
          </Card>
        </div>
        <Card title="Needs attention" sub="Highest-risk open incidents" right={<Link to="/triage" className="btn sm">Open queue</Link>}>
          {d.top.length === 0 ? <Empty title="All clear">No open alerts.</Empty> : <table className="tbl"><tbody>{d.top.map((i) => (
            <tr key={i.id} className="click" onClick={() => nav(`/triage?open=${i.id}`)}><td><Risk v={i.risk} sev={i.severity} /></td><td><b>{i.category}</b><div className="xs muted">#{i.id} · {ago(i.created_at)}</div></td><td><SevBadge v={i.severity} /></td><td><StatusPill v={i.status} /></td><td className="mono sm muted">{(i.threat_prob * 100).toFixed(0)}% threat</td></tr>))}</tbody></table>}
        </Card>
      </>)}
    </div>
  )
}
