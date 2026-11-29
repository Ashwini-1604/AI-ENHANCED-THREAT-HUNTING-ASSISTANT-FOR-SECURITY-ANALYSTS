import { useState } from 'react'
import { Bug, Globe2, MapPin, Search, ServerCrash, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import { Badge, Card, Empty, Notice, Spinner } from '../components/ui'

const cvss = (s) => (s == null ? ['#8093A0', '#EAF0F3'] : s >= 9 ? ['#C92A4B', '#FCE8ED'] : s >= 7 ? ['#E8590C', '#FFEDE0'] : s >= 4 ? ['#D99A00', '#FFF4D6'] : ['#2B8A9E', '#E2F2F6'])
const Kv = ({ k, v }) => v === undefined || v === null || v === '' ? null : <div className="row sm" style={{ padding: '4px 0', borderBottom: '1px solid var(--line2)' }}><span className="muted" style={{ width: 110 }}>{k}</span><b>{String(v)}</b></div>

export default function Intel() {
  const [ip, setIp] = useState(''); const [ipRes, setIpRes] = useState(null); const [ipErr, setIpErr] = useState(''); const [ipBusy, setIpBusy] = useState(false)
  const [cq, setCq] = useState(''); const [cRes, setCRes] = useState(null); const [cErr, setCErr] = useState(''); const [cBusy, setCBusy] = useState(false)
  const lookIp = async (e) => { e?.preventDefault(); setIpBusy(true); setIpErr(''); setIpRes(null); try { setIpRes(await api.get('/intel/ip/' + encodeURIComponent(ip.trim()))) } catch (x) { setIpErr(x.message) } finally { setIpBusy(false) } }
  const lookCve = async (q = cq, ev) => { ev?.preventDefault(); setCq(q); setCBusy(true); setCErr(''); setCRes(null); try { setCRes(await api.get('/intel/cve?q=' + encodeURIComponent(q.trim()))) } catch (x) { setCErr(x.message) } finally { setCBusy(false) } }
  const g = ipRes?.geo, sh = ipRes?.shodan
  return (
    <div className="page">
      <div className="page-h"><div><h1>Threat intel</h1><p>Enrich an indicator with free public sources — no API keys, no cost.</p></div></div>
      <Notice kind="info"><Globe2 size={16} style={{ flex: 'none' }} /><span>Sources: <b>ip-api.com</b> (geolocation & hosting), <b>Shodan InternetDB</b> (open ports & known CVEs), <b>NVD</b> (CVE database). Free tiers are rate-limited, so results are cached.</span></Notice>
      <div className="grid g2" style={{ marginTop: 16, alignItems: 'start' }}>
        <Card title="IP address lookup" sub="Where is it, who owns it, what does it expose?">
          <form className="row" onSubmit={lookIp}><input className="in" placeholder="e.g. 8.8.8.8 or 2001:4860:4860::8888" value={ip} onChange={(e) => setIp(e.target.value)} aria-label="IP address" /><button className="btn primary" disabled={ipBusy || !ip.trim()}>{ipBusy ? <Spinner /> : <Search size={15} />}Lookup</button></form>
          {ipErr && <div style={{ marginTop: 12 }}><Notice kind="bad">{ipErr}</Notice></div>}
          {ipRes?.private && <div style={{ marginTop: 12 }}><Notice>{ipRes.note}</Notice></div>}
          {ipRes && !ipRes.private && (
            <div className="col" style={{ marginTop: 14 }}>
              {ipRes.errors?.map((e) => <Notice key={e}>{e}</Notice>)}
              {g && <div><div className="row" style={{ marginBottom: 6 }}><MapPin size={15} color="#0E8A8C" /><b>{[g.city, g.regionName, g.country].filter(Boolean).join(', ')}</b>{g.proxy && <Badge c="#D64545" s="#FCEAEA">Proxy/VPN</Badge>}{g.hosting && <Badge c="#D99A00" s="#FFF4D6">Hosting</Badge>}{g.mobile && <Badge>Mobile</Badge>}</div>
                <Kv k="ISP" v={g.isp} /><Kv k="Organisation" v={g.org} /><Kv k="ASN" v={g.as} /><Kv k="Reverse DNS" v={g.reverse} /></div>}
              {sh && <div><div className="row" style={{ marginBottom: 6 }}><ServerCrash size={15} color="#5B5BD6" /><b>Exposure (Shodan InternetDB)</b></div>
                {sh.note && <div className="muted sm">{sh.note}</div>}
                {sh.ports?.length > 0 && <div className="row wrap" style={{ marginBottom: 8 }}><span className="sm muted">Open ports</span>{sh.ports.map((p) => <span key={p} className="chip mono">{p}</span>)}</div>}
                {sh.tags?.length > 0 && <div className="row wrap" style={{ marginBottom: 8 }}><span className="sm muted">Tags</span>{sh.tags.map((t) => <Badge key={t} c="#5B5BD6" s="#ECECFB">{t}</Badge>)}</div>}
                {sh.hostnames?.length > 0 && <Kv k="Hostnames" v={sh.hostnames.slice(0, 4).join(', ')} />}
                {sh.vulns?.length > 0 && <div style={{ marginTop: 8 }}><div className="sm muted" style={{ marginBottom: 6 }}>Known vulnerabilities — click to look up</div><div className="row wrap">{sh.vulns.slice(0, 24).map((v) => <button key={v} className="chip mono" onClick={() => lookCve(v)}><ShieldAlert size={12} color="#D64545" />{v}</button>)}</div></div>}</div>}
            </div>)}
        </Card>
        <Card title="CVE / vulnerability search" sub="Enter a CVE ID or a keyword (product, protocol, attack name)">
          <form className="row" onSubmit={(e) => lookCve(cq, e)}><input className="in" placeholder="CVE-2021-44228  or  openssl" value={cq} onChange={(e) => setCq(e.target.value)} aria-label="CVE or keyword" /><button className="btn primary" disabled={cBusy || cq.trim().length < 2}>{cBusy ? <Spinner /> : <Search size={15} />}Search</button></form>
          {cErr && <div style={{ marginTop: 12 }}><Notice kind="bad">{cErr}</Notice></div>}
          {cRes && (cRes.items.length === 0 ? <Empty icon={Bug} title="No CVEs found">Try a broader keyword.</Empty> : (
            <div className="col" style={{ marginTop: 14 }}>{cRes.items.map((c) => { const [fg, bg] = cvss(c.score); return (
              <div key={c.id} style={{ border: '1px solid var(--line)', borderRadius: 12, padding: 12 }}>
                <div className="row"><a href={c.url} target="_blank" rel="noreferrer"><b className="mono">{c.id}</b></a><Badge c={fg} s={bg}>{c.score != null ? `CVSS ${c.score}` : 'Unscored'}{c.severity ? ` · ${c.severity}` : ''}</Badge><span className="right xs muted">{c.published}</span></div>
                <div className="sm muted" style={{ marginTop: 6 }}>{c.summary}{c.summary.length >= 400 ? '…' : ''}</div></div>) })}</div>))}
        </Card>
      </div>
    </div>
  )
}
