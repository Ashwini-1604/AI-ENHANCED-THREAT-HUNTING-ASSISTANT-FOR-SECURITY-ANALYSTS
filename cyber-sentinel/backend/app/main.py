"""Cyber Sentinel API - FastAPI + JWT + SQLAlchemy. Run: uvicorn app.main:app  (from /backend)."""
import csv, io, ipaddress, json, os, re, tempfile, threading, time
from datetime import timedelta
from pathlib import Path
import httpx, numpy as np, pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, insert, or_, select
from sqlalchemy.orm import Session

from . import auth, engine as eng
from .db import (Base, Feedback, Incident, ModelVersion, ROOT, Scan, SessionLocal, User, engine, get_db, now)

MAX_BYTES = 25 * 1024 * 1024
MAX_ROWS = 20_000
MIN_FEEDBACK = int(os.getenv("MIN_FEEDBACK", "5"))
STATUSES = ["new", "investigating", "resolved", "false_positive"]
TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
           "Exfiltration", "Impact"]

app = FastAPI(title="Cyber Sentinel API", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(","),
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    return resp


@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if not db.scalar(select(User).where(User.username == "admin")):
            db.add(User(username="admin", password_hash=auth.hash_pw(os.getenv("ADMIN_PASSWORD", "Admin@123")), role="admin"))
        if not db.scalar(select(func.count(ModelVersion.id))):
            m = eng.get_detector().meta
            db.add(ModelVersion(version=m["version"], macro_f1=m["metrics"]["macro_f1"], accuracy=m["metrics"]["accuracy"], deployed=True))
        db.commit()


# ---------------------------------------------------------------- helpers
def clean_val(v):
    if v is None or (isinstance(v, float) and not np.isfinite(v)):
        return None
    return v.item() if isinstance(v, np.generic) else v


def inc_out(i: Incident, detail=False):
    d = {"id": i.id, "scan_id": i.scan_id, "row_index": i.row_index, "source": i.source, "verdict": i.verdict, "risk": i.risk,
         "severity": i.severity, "category": i.category, "confidence": i.confidence, "threat_prob": i.threat_prob,
         "anomaly": i.anomaly, "votes": i.votes, "status": i.status, "created_at": i.created_at.isoformat() + "Z",
         "truth": i.truth, "model_version": i.model_version, "rule_count": len(i.rules or [])}
    if detail:
        kb = eng.kb_for(i.category)
        d.update({"rules": i.rules, "top": i.top, "features": i.features, "notes": i.notes, "kb": kb,
                  "feedback": [{"kind": f.kind, "label": f.label, "comment": f.comment, "user_id": f.user_id,
                                "created_at": f.created_at.isoformat() + "Z", "used": f.used_in_version} for f in i.feedback]})
    return d


def apply_filters(stmt, verdict, severity, status, category, scan_id, min_risk, q):
    if verdict: stmt = stmt.where(Incident.verdict.in_(verdict.split(",")))
    if severity: stmt = stmt.where(Incident.severity.in_(severity.split(",")))
    if status: stmt = stmt.where(Incident.status.in_(status.split(",")))
    if category: stmt = stmt.where(Incident.category == category)
    if scan_id: stmt = stmt.where(Incident.scan_id == scan_id)
    if min_risk: stmt = stmt.where(Incident.risk >= min_risk)
    if q:
        q = q.strip()
        cond = [Incident.category.ilike(f"%{q}%"), Incident.notes.ilike(f"%{q}%")]
        if q.lstrip("#").isdigit(): cond.append(Incident.id == int(q.lstrip("#")))
        stmt = stmt.where(or_(*cond))
    return stmt


def record_from(res, feats, det, **extra):
    return {"verdict": res["verdict"], "risk": res["risk"], "severity": res["severity"], "category": res["category"],
            "confidence": res["confidence"], "threat_prob": res["threat_prob"], "anomaly": res["anomaly"], "votes": res["votes"],
            "rules": res["rules"], "top": res["top"], "features": feats, "status": "new" if res["verdict"] != "benign" else "resolved",
            "notes": "", "model_version": eng.version(), "created_at": now(), **extra}


# ---------------------------------------------------------------- auth
class Creds(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=128)


class PwChange(BaseModel):
    current: str
    new: str = Field(max_length=128)


@app.get("/api/health")
def health():
    return {"status": "ok", "model": eng.version()}


@app.post("/api/auth/register")
def register(c: Creds, db: Session = Depends(get_db)):
    if os.getenv("ALLOW_REGISTRATION", "true").lower() != "true":
        raise HTTPException(403, "Registration is disabled. Ask an administrator.")
    auth.check_password_policy(c.password)
    if db.scalar(select(User).where(func.lower(User.username) == c.username.lower())):
        raise HTTPException(409, "That username is taken.")
    u = User(username=c.username, password_hash=auth.hash_pw(c.password), role="analyst")
    db.add(u); db.commit()
    return {"token": auth.make_token(u), "user": {"id": u.id, "username": u.username, "role": u.role}}


@app.post("/api/auth/login")
def login(c: Creds, request: Request, db: Session = Depends(get_db)):
    key = f"{c.username.lower()}|{request.client.host if request.client else ''}"
    auth.throttle_check(key)
    u = db.scalar(select(User).where(func.lower(User.username) == c.username.lower()))
    if not u or not auth.verify_pw(c.password, u.password_hash):
        auth.throttle_fail(key)
        raise HTTPException(401, "Invalid username or password.")
    auth.throttle_ok(key)
    return {"token": auth.make_token(u), "user": {"id": u.id, "username": u.username, "role": u.role}}


@app.get("/api/auth/me")
def me(u: User = Depends(auth.current_user)):
    return {"id": u.id, "username": u.username, "role": u.role}


@app.post("/api/auth/password")
def change_password(p: PwChange, u: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if not auth.verify_pw(p.current, u.password_hash):
        raise HTTPException(403, "Current password is incorrect.")
    auth.check_password_policy(p.new)
    u.password_hash = auth.hash_pw(p.new); db.merge(u); db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- meta / template
@app.get("/api/meta")
def meta(_: User = Depends(auth.current_user)):
    det = eng.get_detector(); m = det.meta
    sp = det.dir / "samples.json"
    return {"version": eng.version(), "classes": det.classes, "raw_columns": m["raw_columns"], "selected_features": m["selected_features"],
            "feature_importance": m["feature_importance"], "metrics": m["metrics"], "trained_at": m["trained_at"],
            "threat_threshold": m["threat_threshold"], "rules": eng.RULE_INFO, "rule_thresholds": m["rule_thresholds"],
            "samples": json.loads(sp.read_text()) if sp.exists() else [], "limits": {"max_rows": MAX_ROWS, "max_mb": MAX_BYTES // 2**20},
            "min_feedback": MIN_FEEDBACK, "n_feedback_in_model": m.get("n_feedback", 0)}


@app.get("/api/template.csv")
def template(_: User = Depends(auth.current_user)):
    det = eng.get_detector(); cols = det.meta["raw_columns"]
    samples = json.loads((det.dir / "samples.json").read_text())[:6]
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(cols)
    for s in samples: w.writerow(["" if s["features"].get(c) is None else s["features"].get(c) for c in cols])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=sentinel_template.csv"})


# ---------------------------------------------------------------- scanning
@app.post("/api/scan/upload")
def upload(file: UploadFile = File(...), u: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if not (file.filename or "").lower().endswith(".csv"):
        raise HTTPException(422, "Please upload a .csv file.")
    content = file.file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES: raise HTTPException(413, f"File too large (limit {MAX_BYTES // 2**20} MB).")
    if not content.strip(): raise HTTPException(422, "The file is empty.")
    try:
        df = pd.read_csv(io.BytesIO(content), low_memory=False)
    except Exception as e:
        raise HTTPException(422, f"Could not read CSV: {str(e)[:150]}")
    if df.empty: raise HTTPException(422, "The CSV has a header but no rows.")
    if len(df) > MAX_ROWS: raise HTTPException(413, f"Too many rows ({len(df):,}). Limit is {MAX_ROWS:,} per upload - split the file.")
    det = eng.get_detector(); raw = det.meta["raw_columns"]
    present = [c for c in raw if c in df.columns]; missing = [c for c in raw if c not in df.columns]
    if len(present) < 0.6 * len(raw):
        raise HTTPException(422, f"This CSV doesn't look like network-flow data. Only {len(present)}/{len(raw)} expected columns found. "
                                 f"Missing: {', '.join(missing[:8])}{'...' if len(missing) > 8 else ''}. Download the template for the exact format.")
    warns = []
    if missing: warns.append(f"{len(missing)} column(s) missing and filled with training medians: {', '.join(missing[:6])}")
    df = df.replace([np.inf, -np.inf], np.nan)
    nans = int(df[present].isna().sum().sum())
    if nans: warns.append(f"{nans:,} empty/invalid cells were imputed with training medians")
    dups = int(df.duplicated().sum())
    if dups: warns.append(f"{dups:,} duplicate rows detected (kept - each row is scored)")
    results = det.analyze(df)
    feats = df.reindex(columns=raw).astype(object).where(df.reindex(columns=raw).notna(), None).to_dict("records")
    truth = df["Attack_Category"].astype(str).tolist() if "Attack_Category" in df else [None] * len(df)
    scan = Scan(filename=file.filename[:250], rows=len(df), warnings=warns, model_version=eng.version(), user_id=u.id,
                malicious=sum(r["verdict"] == "malicious" for r in results), suspicious=sum(r["verdict"] == "suspicious" for r in results))
    scan.benign = len(df) - scan.malicious - scan.suspicious
    db.add(scan); db.flush()
    recs = [record_from(r, {k: clean_val(v) for k, v in f.items()}, det, scan_id=scan.id, row_index=i, source="csv", truth=t)
            for i, (r, f, t) in enumerate(zip(results, feats, truth))]
    for k in range(0, len(recs), 2000): db.execute(insert(Incident), recs[k:k + 2000])
    db.commit()
    top = db.scalars(select(Incident).where(Incident.scan_id == scan.id, Incident.verdict != "benign").order_by(Incident.risk.desc()).limit(8)).all()
    sev = dict(db.execute(select(Incident.severity, func.count()).where(Incident.scan_id == scan.id).group_by(Incident.severity)).all())
    cats = dict(db.execute(select(Incident.category, func.count()).where(Incident.scan_id == scan.id, Incident.verdict != "benign")
                           .group_by(Incident.category)).all())
    return {"scan": {"id": scan.id, "filename": scan.filename, "rows": scan.rows, "malicious": scan.malicious,
                     "suspicious": scan.suspicious, "benign": scan.benign, "warnings": warns, "model_version": scan.model_version},
            "severity": sev, "categories": cats, "top": [inc_out(i) for i in top]}


@app.get("/api/scans")
def scans(_: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(50)).all()
    return [{"id": s.id, "filename": s.filename, "rows": s.rows, "malicious": s.malicious, "suspicious": s.suspicious, "benign": s.benign,
             "created_at": s.created_at.isoformat() + "Z", "model_version": s.model_version} for s in rows]


@app.delete("/api/scans/{sid}")
def delete_scan(sid: int, u: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    s = db.get(Scan, sid)
    if not s: raise HTTPException(404, "Scan not found")
    if u.role != "admin" and s.user_id != u.id: raise HTTPException(403, "Only the uploader or an admin can delete this scan.")
    db.delete(s); db.commit()
    return {"ok": True}


class Flow(BaseModel):
    features: dict
    save: bool = True


@app.post("/api/analyze")
def analyze(f: Flow, u: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    det = eng.get_detector(); raw = det.meta["raw_columns"]
    known = {k: v for k, v in f.features.items() if k in raw}
    if len(known) < 3: raise HTTPException(422, "Provide at least 3 recognised flow fields.")
    for k, v in known.items():
        if isinstance(v, (dict, list)): raise HTTPException(422, f"Field '{k}' must be a single value.")
    row = {c: (None if known.get(c) in ("", None) else known.get(c)) for c in raw}
    df = pd.DataFrame([row])
    for c in raw:
        if c not in ("protocol", "service"):
            df[c] = pd.to_numeric(df[c], errors="coerce")
    bad = [c for c in raw if c not in ("protocol", "service") and row[c] not in (None, "") and pd.isna(df[c].iloc[0])]
    if bad: raise HTTPException(422, f"Non-numeric value in: {', '.join(bad)}")
    res = det.analyze(df)[0]
    exp = det.explain(df, res["category"])
    out = {**res, "kb": eng.kb_for(res["category"]), "explain": exp, "features": {c: clean_val(df[c].iloc[0]) if c not in ("protocol", "service") else row[c] for c in raw}}
    if f.save:
        rec = record_from(res, out["features"], det, source="manual", row_index=0)
        i = Incident(**rec); db.add(i); db.commit(); out["incident_id"] = i.id
    return out


# ---------------------------------------------------------------- incidents
@app.get("/api/incidents")
def incidents(verdict: str = "", severity: str = "", status: str = "", category: str = "", scan_id: int = 0, min_risk: int = 0,
              q: str = "", sort: str = "risk", page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100),
              _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    base = apply_filters(select(Incident), verdict, severity, status, category, scan_id, min_risk, q)
    total = db.scalar(select(func.count()).select_from(base.subquery()))
    order = {"risk": [Incident.risk.desc(), Incident.id], "new": [Incident.id.desc()], "old": [Incident.id]}.get(sort, [Incident.risk.desc()])
    rows = db.scalars(base.order_by(*order).offset((page - 1) * size).limit(size)).all()
    return {"total": total, "page": page, "size": size, "items": [inc_out(i) for i in rows]}


@app.get("/api/incidents/{iid}")
def incident(iid: int, _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    i = db.get(Incident, iid)
    if not i: raise HTTPException(404, "Incident not found")
    return inc_out(i, detail=True)


@app.get("/api/incidents/{iid}/explain")
def explain(iid: int, _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    i = db.get(Incident, iid)
    if not i: raise HTTPException(404, "Incident not found")
    det = eng.get_detector()
    df = pd.DataFrame([{k: (np.nan if v is None else v) for k, v in i.features.items()}])
    for c in df.columns:
        if c not in ("protocol", "service"): df[c] = pd.to_numeric(df[c], errors="coerce")
    return det.explain(df, i.category)


class Patch(BaseModel):
    status: str | None = None
    notes: str | None = Field(None, max_length=2000)


@app.patch("/api/incidents/{iid}")
def patch_incident(iid: int, p: Patch, _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    i = db.get(Incident, iid)
    if not i: raise HTTPException(404, "Incident not found")
    if p.status is not None:
        if p.status not in STATUSES: raise HTTPException(422, f"Status must be one of {STATUSES}")
        i.status = p.status
    if p.notes is not None: i.notes = p.notes
    db.commit()
    return inc_out(i)


class Bulk(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    status: str


@app.post("/api/incidents/bulk")
def bulk(b: Bulk, _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if b.status not in STATUSES: raise HTTPException(422, f"Status must be one of {STATUSES}")
    rows = db.scalars(select(Incident).where(Incident.id.in_(b.ids))).all()
    for i in rows: i.status = b.status
    db.commit()
    return {"updated": len(rows)}


class FB(BaseModel):
    kind: str
    corrected_category: str | None = None
    comment: str = Field("", max_length=1000)


@app.post("/api/incidents/{iid}/feedback")
def feedback(iid: int, f: FB, u: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    i = db.get(Incident, iid)
    if not i: raise HTTPException(404, "Incident not found")
    classes = eng.get_detector().classes
    if f.kind == "confirm": label = i.category
    elif f.kind == "false_positive":
        if i.verdict == "benign": raise HTTPException(422, "This incident is already benign.")
        label = "BENIGN"; i.status = "false_positive"
    elif f.kind == "reclassify":
        if f.corrected_category not in classes: raise HTTPException(422, "Choose a valid category.")
        label = f.corrected_category
    else: raise HTTPException(422, "kind must be confirm, false_positive or reclassify")
    fb = db.scalar(select(Feedback).where(Feedback.incident_id == iid, Feedback.user_id == u.id))
    if fb and fb.used_in_version is None: fb.kind, fb.label, fb.comment = f.kind, label, f.comment
    else:
        db.add(Feedback(incident_id=iid, user_id=u.id, kind=f.kind, label=label, comment=f.comment))
    db.commit()
    return {"ok": True, "label": label, "pending": db.scalar(select(func.count(Feedback.id)).where(Feedback.used_in_version.is_(None)))}


@app.get("/api/feedback")
def feedback_list(_: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Feedback, Incident, User.username).join(Incident, Incident.id == Feedback.incident_id)
                      .join(User, User.id == Feedback.user_id).order_by(Feedback.id.desc()).limit(200)).all()
    kinds = dict(db.execute(select(Feedback.kind, func.count()).group_by(Feedback.kind)).all())
    pending = db.scalar(select(func.count(Feedback.id)).where(Feedback.used_in_version.is_(None)))
    return {"kinds": kinds, "pending": pending, "min_feedback": MIN_FEEDBACK,
            "items": [{"id": f.id, "incident_id": i.id, "predicted": i.category, "label": f.label, "kind": f.kind, "by": name,
                       "comment": f.comment, "used": f.used_in_version, "at": f.created_at.isoformat() + "Z"} for f, i, name in rows]}


@app.get("/api/export/incidents.csv")
def export(verdict: str = "", severity: str = "", status: str = "", category: str = "", scan_id: int = 0, min_risk: int = 0, q: str = "",
           _: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    rows = db.scalars(apply_filters(select(Incident), verdict, severity, status, category, scan_id, min_risk, q)
                      .order_by(Incident.risk.desc()).limit(50_000)).all()
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["id", "created_at", "verdict", "risk", "severity", "category", "confidence", "anomaly", "status", "mitre_tactic", "mitre_technique", "rules", "notes"])
    for i in rows:
        kb = eng.kb_for(i.category)
        w.writerow([i.id, i.created_at.isoformat(), i.verdict, i.risk, i.severity, i.category, i.confidence, i.anomaly, i.status,
                    kb["tactic"] or "", kb["technique_id"] or "", ";".join(r["id"] for r in i.rules or []), (i.notes or "").replace("\n", " ")])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=incidents_report.csv"})


# ---------------------------------------------------------------- dashboard / mitre
@app.get("/api/dashboard")
def dashboard(_: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    g = lambda col, *w: dict(db.execute(select(col, func.count()).where(*w).group_by(col)).all())
    nb = Incident.verdict != "benign"
    verdicts = g(Incident.verdict)
    since = now() - timedelta(days=13)
    tl = {}
    for d, v, n in db.execute(select(func.date(Incident.created_at), Incident.verdict, func.count()).where(Incident.created_at >= since)
                              .group_by(func.date(Incident.created_at), Incident.verdict)).all():
        tl.setdefault(str(d), {"malicious": 0, "suspicious": 0, "benign": 0})[v] = n
    timeline = []
    for k in range(14):
        d = str((since + timedelta(days=k)).date()); timeline.append({"date": d, **tl.get(d, {"malicious": 0, "suspicious": 0, "benign": 0})})
    cats = g(Incident.category, nb)
    tactics = {}
    for c, n in cats.items():
        t = eng.kb_for(c)["tactic"]
        if t: tactics[t] = tactics.get(t, 0) + n
    votes = [0, 0, 0, 0]
    for v, in db.execute(select(Incident.votes).where(nb).limit(20000)).all(): votes[min(3, v.get("count", 0))] += 1
    top = db.scalars(select(Incident).where(nb, Incident.status.in_(["new", "investigating"])).order_by(Incident.risk.desc(), Incident.id.desc()).limit(6)).all()
    fb = g(Feedback.kind)
    return {"verdicts": verdicts, "severity": g(Incident.severity, nb), "categories": cats, "status": g(Incident.status, nb), "tactics": tactics,
            "timeline": timeline, "engine_votes": votes, "top": [inc_out(i) for i in top], "feedback": fb,
            "avg_risk": db.scalar(select(func.avg(Incident.risk)).where(nb)) or 0, "total": sum(verdicts.values()),
            "scans": db.scalar(select(func.count(Scan.id))), "model": eng.version(),
            "pending_feedback": db.scalar(select(func.count(Feedback.id)).where(Feedback.used_in_version.is_(None)))}


@app.get("/api/mitre")
def mitre(_: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Incident.category, func.count()).where(Incident.verdict != "benign").group_by(Incident.category)).all())
    cols = {t: [] for t in TACTICS}
    for cat, kb in eng.KB.items():
        cols[kb["tactic"]].append({"id": kb["technique_id"], "name": kb["technique"], "url": kb["url"], "category": cat,
                                   "count": counts.get(cat, 0), "mitigation": kb["mitigation"], "description": kb["description"]})
    return [{"tactic": t, "techniques": sorted(v, key=lambda x: -x["count"])} for t, v in cols.items()]


# ---------------------------------------------------------------- free threat-intel APIs (no key, no cost)
_cache: dict = {}


def cached(key, ttl, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl: return hit[1]
    val = fn(); _cache[key] = (time.time(), val)
    return val


@app.get("/api/intel/ip/{ip}")
def intel_ip(ip: str, _: User = Depends(auth.current_user)):
    try: addr = ipaddress.ip_address(ip)
    except ValueError: raise HTTPException(422, "That is not a valid IPv4/IPv6 address.")
    if not addr.is_global:
        return {"ip": ip, "private": True, "note": "Private/reserved address - no external intelligence exists. Check internal asset inventory instead."}

    def fetch():
        out = {"ip": ip, "private": False, "geo": None, "shodan": None, "errors": []}
        with httpx.Client(timeout=7) as c:
            try:  # ip-api.com: free, no key (45 req/min)
                r = c.get(f"http://ip-api.com/json/{ip}", params={"fields": "status,message,country,regionName,city,isp,org,as,reverse,proxy,hosting,mobile,lat,lon"})
                j = r.json(); out["geo"] = j if j.get("status") == "success" else None
                if not out["geo"]: out["errors"].append("Geolocation: " + j.get("message", "no data"))
            except Exception: out["errors"].append("Geolocation service unreachable")
            try:  # Shodan InternetDB: free, no key
                r = c.get(f"https://internetdb.shodan.io/{ip}")
                out["shodan"] = r.json() if r.status_code == 200 else {"ports": [], "vulns": [], "tags": [], "hostnames": [], "note": "No exposure data for this IP"}
            except Exception: out["errors"].append("Shodan InternetDB unreachable")
        return out
    res = cached(("ip", ip), 3600, fetch)
    if res["geo"] is None and res["shodan"] is None: _cache.pop(("ip", ip), None); raise HTTPException(502, "; ".join(res["errors"]) or "Lookup failed")
    return res


@app.get("/api/intel/cve")
def intel_cve(q: str = Query(..., min_length=2, max_length=80), _: User = Depends(auth.current_user)):
    q = q.strip()
    params = {"cveId": q.upper()} if re.fullmatch(r"(?i)cve-\d{4}-\d{4,}", q) else {"keywordSearch": q, "resultsPerPage": 8}

    def fetch():
        r = httpx.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params=params, timeout=15)
        if r.status_code == 429: raise HTTPException(429, "NVD rate limit hit (free tier). Wait ~30 seconds and retry.")
        if r.status_code != 200: raise HTTPException(502, f"NVD returned HTTP {r.status_code}")
        items = []
        for v in r.json().get("vulnerabilities", []):
            c = v["cve"]; m = c.get("metrics", {}); score = sev = None
            for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                if m.get(key):
                    d = m[key][0]["cvssData"]; score = d.get("baseScore"); sev = d.get("baseSeverity") or m[key][0].get("baseSeverity"); break
            items.append({"id": c["id"], "published": c.get("published", "")[:10], "score": score, "severity": sev,
                          "summary": next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")[:400],
                          "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"})
        return {"query": q, "items": items}
    try: return cached(("cve", q.lower()), 1800, fetch)
    except httpx.HTTPError: raise HTTPException(502, "NVD service unreachable. Check your internet connection.")


# ---------------------------------------------------------------- feedback-driven retraining
RETRAIN = {"state": "idle", "log": [], "result": None, "started": None}
_rt_lock = threading.Lock()


def _retrain_job():
    sys_path = str(ROOT / "ml")
    import sys; sys.path.insert(0, sys_path)
    from retrain_feedback import retrain
    db = SessionLocal()
    try:
        rows = db.execute(select(Feedback, Incident).join(Incident, Incident.id == Feedback.incident_id).where(Feedback.used_in_version.is_(None))).all()
        data = [{**{k: v for k, v in i.features.items()}, "Attack_Category": f.label} for f, i in rows]
        tmp = Path(tempfile.gettempdir()) / "sentinel_feedback.csv"; pd.DataFrame(data).to_csv(tmp, index=False)
        RETRAIN["log"].append(f"Exported {len(data)} analyst-labelled flows")
        res = retrain(tmp, log=lambda m: RETRAIN["log"].append(str(m)))
        db.add(ModelVersion(version=res["version"], macro_f1=res["macro_f1"], accuracy=res["accuracy"], previous_macro_f1=res["previous_macro_f1"],
                            feedback_rows=res["feedback_rows"], deployed=res["deployed"]))
        if res["deployed"]:
            for f, _ in rows: f.used_in_version = res["version"]
            eng.reload()
            RETRAIN["log"].append("New model hot-loaded - no restart needed")
        db.commit(); RETRAIN.update(state="done", result=res)
    except Exception as e:
        RETRAIN.update(state="error", result={"error": str(e)[:300]}); RETRAIN["log"].append("ERROR: " + str(e)[:300])
    finally:
        db.close(); _rt_lock.release()


@app.post("/api/retrain")
def start_retrain(_: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    pending = db.scalar(select(func.count(Feedback.id)).where(Feedback.used_in_version.is_(None)))
    if pending < MIN_FEEDBACK: raise HTTPException(422, f"Need at least {MIN_FEEDBACK} pending feedback labels (have {pending}).")
    if not _rt_lock.acquire(blocking=False): raise HTTPException(409, "A retraining job is already running.")
    RETRAIN.update(state="running", log=[], result=None, started=time.time())
    threading.Thread(target=_retrain_job, daemon=True).start()
    return {"started": True}


@app.get("/api/retrain/status")
def retrain_status(_: User = Depends(auth.current_user)):
    return {**RETRAIN, "elapsed": round(time.time() - RETRAIN["started"]) if RETRAIN["started"] and RETRAIN["state"] == "running" else None}


@app.get("/api/models")
def models(_: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    vs = db.scalars(select(ModelVersion).order_by(ModelVersion.id.desc())).all()
    return [{"version": v.version, "macro_f1": v.macro_f1, "accuracy": v.accuracy, "previous_macro_f1": v.previous_macro_f1,
             "feedback_rows": v.feedback_rows, "deployed": v.deployed, "created_at": v.created_at.isoformat() + "Z"} for v in vs]


# ---------------------------------------------------------------- serve built frontend
DIST = ROOT / "frontend" / "dist"
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"): raise HTTPException(404, "Not found")
        f = (DIST / path).resolve()
        return FileResponse(f if f.is_file() and DIST in f.parents else DIST / "index.html")
