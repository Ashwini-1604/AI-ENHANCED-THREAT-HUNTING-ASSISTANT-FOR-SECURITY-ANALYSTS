const KEY = 'sentinel_token'
export const getToken = () => localStorage.getItem(KEY)
export const setToken = (t) => (t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY))

async function req(method, path, body, isForm) {
  const h = {}
  const t = getToken()
  if (t) h.Authorization = 'Bearer ' + t
  if (body && !isForm) h['Content-Type'] = 'application/json'
  let r
  try {
    r = await fetch('/api' + path, { method, headers: h, body: isForm ? body : body ? JSON.stringify(body) : undefined })
  } catch {
    throw new Error('Cannot reach the server. Make sure the backend is running.')
  }
  if (r.status === 401 && !path.startsWith('/auth/login') && !path.startsWith('/auth/register')) {
    setToken(null)
    window.dispatchEvent(new Event('sentinel-logout'))
  }
  if (!r.ok) {
    let m = r.statusText || 'Request failed'
    try {
      const j = await r.json()
      m = typeof j.detail === 'string' ? j.detail : Array.isArray(j.detail) ? j.detail.map((d) => d.msg).join('; ') : m
    } catch {}
    throw new Error(m)
  }
  return r
}
const json = async (p) => (await p).json()
export const api = {
  get: (p) => json(req('GET', p)),
  post: (p, b) => json(req('POST', p, b)),
  patch: (p, b) => json(req('PATCH', p, b)),
  del: (p) => json(req('DELETE', p)),
  upload: (file) => { const f = new FormData(); f.append('file', file); return json(req('POST', '/scan/upload', f, true)) },
  async download(path, name) {
    const blob = await (await req('GET', path)).blob()
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click(); URL.revokeObjectURL(a.href)
  },
  async blob(path) { return (await req('GET', path)).blob() },
}
