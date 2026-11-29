"""Multi-model detection engine: XGBoost + Isolation Forest + Rule engine -> hybrid vote -> risk score,
plus SHAP explanations (XGBoost native TreeSHAP), MITRE ATT&CK mapping and mitigation playbooks."""
import json
from pathlib import Path
import joblib, numpy as np, pandas as pd, xgboost as xgb

BENIGN = "BENIGN"
SEVERITY_BANDS = [(85, "Critical"), (65, "High"), (40, "Medium"), (20, "Low"), (0, "Info")]


def _k(tactic, tid, tname, weight, desc, steps):
    return {"tactic": tactic, "technique_id": tid, "technique": tname, "weight": weight, "description": desc,
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/", "mitigation": steps}


KB = {
    "Brute Force": _k("Credential Access", "T1110", "Brute Force", .75, "Repeated authentication attempts to guess credentials.",
        ["Enforce account lockout / progressive delays", "Require MFA on exposed services", "Block or rate-limit the source at the firewall", "Review auth logs for successful logins after the burst"]),
    "Botnet": _k("Command and Control", "T1071", "Application Layer Protocol", .85, "Host communicating with a botnet C2 channel.",
        ["Isolate the host from the network", "Block C2 destinations at DNS / egress firewall", "Run EDR scan and collect memory image", "Rotate credentials used on the host"]),
    "DDoS": _k("Impact", "T1498", "Network Denial of Service", .9, "Distributed traffic flood aimed at exhausting a service.",
        ["Enable upstream DDoS scrubbing / CDN rate limiting", "Apply SYN cookies and connection limits", "Blackhole or geo-filter top offending prefixes", "Scale out affected service and notify the ISP"]),
    "Infiltration": _k("Initial Access", "T1190", "Exploit Public-Facing Application", .85, "Attacker gaining or expanding a foothold inside the network.",
        ["Isolate affected segment", "Hunt for lateral movement and new accounts", "Patch exposed services", "Reset credentials of touched accounts"]),
    "Flooding": _k("Impact", "T1498.001", "Direct Network Flood", .8, "High-rate packet flood (SYN/UDP/ICMP) from few sources.",
        ["Rate-limit offending protocol at the edge", "Enable SYN cookies / ICMP throttling", "Drop traffic from offending sources", "Monitor bandwidth until baseline returns"]),
    "DoS": _k("Impact", "T1499", "Endpoint Denial of Service", .8, "Single-source attack degrading availability of an endpoint.",
        ["Block the source address", "Apply per-IP connection and request limits", "Enable WAF / reverse-proxy protections", "Check the service for resource exhaustion"]),
    "Malware": _k("Impact", "T1486", "Data Encrypted for Impact", .95, "Ransomware / malware traffic pattern.",
        ["Disconnect the host immediately", "Preserve disk + memory for forensics", "Restore from known-good offline backups", "Hunt for the same indicators across the fleet"]),
    "Fuzzers": _k("Reconnaissance", "T1595.002", "Vulnerability Scanning", .5, "Malformed/random input probing for software flaws.",
        ["Enable WAF input validation", "Rate-limit the source", "Review application error logs", "Patch any service that crashed or errored"]),
    "Reconnaissance": _k("Reconnaissance", "T1595", "Active Scanning", .45, "Active scanning to map hosts, ports and services.",
        ["Block scanner sources", "Close or filter unused ports", "Enable IDS scan signatures", "Review exposed attack surface"]),
    "Exploits": _k("Initial Access", "T1190", "Exploit Public-Facing Application", .85, "Exploitation attempt against a vulnerable service.",
        ["Patch the targeted service / apply virtual patch", "Isolate the target if compromise is suspected", "Block the source", "Check for post-exploitation activity"]),
    "R2L": _k("Initial Access", "T1078", "Valid Accounts", .7, "Remote user gaining local access (guessed or stolen credentials).",
        ["Force password reset on targeted accounts", "Enable MFA", "Review recent logins from unusual origins", "Restrict remote service exposure"]),
    "Analysis": _k("Discovery", "T1046", "Network Service Discovery", .5, "Port scanning / spam / HTML probing to analyse targets.",
        ["Filter scanning sources", "Harden banners and unused services", "Enable rate-limits on probes", "Review exposed services"]),
    "Backdoors": _k("Persistence", "T1505", "Server Software Component", .9, "Hidden remote-access channel for persistent control.",
        ["Isolate host and kill unknown listeners", "Compare binaries / web roots to known-good", "Rotate all credentials and keys", "Rebuild the host from a clean image"]),
    "Shellcode": _k("Execution", "T1059", "Command and Scripting Interpreter", .9, "Injected machine code attempting to run commands.",
        ["Isolate the host", "Enable memory protections (DEP/ASLR) and EDR", "Patch the exploited service", "Capture memory for analysis"]),
    "Man-in-the-Middle": _k("Credential Access", "T1557", "Adversary-in-the-Middle", .8, "Traffic interception / spoofing between two parties.",
        ["Enable dynamic ARP inspection / DHCP snooping", "Enforce TLS everywhere with HSTS", "Verify certificates and gateway MAC", "Reset credentials that crossed the link"]),
    "Web Attack": _k("Initial Access", "T1190", "Exploit Public-Facing Application", .75, "SQL injection / XSS / web brute-force against an app.",
        ["Enable WAF rules for OWASP Top 10", "Use parameterised queries and output encoding", "Block the source and review web logs", "Patch the vulnerable endpoint"]),
    "Generic": _k("Defense Evasion", "T1600", "Weaken Encryption", .6, "Generic attack against cryptographic primitives.",
        ["Enforce strong cipher suites", "Rotate keys and certificates", "Disable legacy protocols", "Monitor for repeated handshake failures"]),
    "OS Fingerprinting/Vulnerability Scanning": _k("Reconnaissance", "T1592", "Gather Victim Host Information", .5, "OS / service fingerprinting before an attack.",
        ["Normalise TCP/IP stack responses where possible", "Block scanning sources", "Limit banner disclosure", "Run an internal vulnerability scan first"]),
    "Worms": _k("Lateral Movement", "T1210", "Exploitation of Remote Services", .95, "Self-propagating malware spreading between hosts.",
        ["Quarantine the infected subnet", "Disable SMB/RDP between segments", "Patch the propagated vulnerability", "Sweep all hosts for the payload"]),
    "U2R": _k("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation", .95, "User gaining root/administrator privileges.",
        ["Isolate the host", "Audit privileged accounts and sudoers", "Patch local privilege-escalation flaws", "Rotate privileged credentials"]),
}
BENIGN_KB = {"tactic": None, "technique_id": None, "technique": None, "weight": 0.0, "url": None,
             "description": "Traffic consistent with normal behaviour.", "mitigation": ["No action required. Keep monitoring."]}


def kb_for(category):
    return KB.get(category, BENIGN_KB if category == BENIGN else {**BENIGN_KB, "description": "Unmapped category.", "mitigation": ["Investigate manually."]})


# ---------------------------------------------------------------- deterministic rules
def rule_thresholds(benign_df):
    """Data-driven thresholds: 99th percentile of benign traffic."""
    q = lambda c, p=0.99: float(pd.to_numeric(benign_df[c], errors="coerce").quantile(p)) if c in benign_df else None
    return {"pps": q("packets_per_sec"), "bps": q("bytes_per_sec"), "src_bytes": q("src_bytes"),
            "ratio": q("byte_ratio_src_dst"), "duration": q("duration"), "bps_low": q("bytes_per_sec", 0.10)}


def _n(d, c):
    return pd.to_numeric(d[c], errors="coerce") if c in d else pd.Series(np.nan, index=d.index)


RULES = [
    ("R01", "SYN flood pattern", .80, "T1498.001", "Direct Network Flood",
     lambda d, t: (_n(d, "flag_syn") > 0) & (_n(d, "flag_ack") == 0) & (_n(d, "packets_per_sec") >= t["pps"])),
    ("R02", "Volumetric one-way flood", .70, "T1498", "Network Denial of Service",
     lambda d, t: (_n(d, "bytes_per_sec") >= t["bps"]) & (_n(d, "is_symmetric_flow") == 0)),
    ("R03", "TCP NULL scan (no flags set)", .60, "T1595", "Active Scanning",
     lambda d, t: (d.get("protocol", pd.Series("", index=d.index)).astype(str).str.lower() == "tcp")
                  & (_n(d, "flag_total_count") == 0) & (_n(d, "total_packets") > 0)),
    ("R04", "Single-packet probe, no reply", .50, "T1046", "Network Service Discovery",
     lambda d, t: (_n(d, "is_single_packet_flow") == 1) & (_n(d, "dst_bytes").fillna(0) == 0)),
    ("R05", "RST without ACK (closed-port sweep)", .55, "T1595", "Active Scanning",
     lambda d, t: (_n(d, "flag_rst") > 0) & (_n(d, "flag_ack") == 0)),
    ("R06", "Exfiltration-like upload", .75, "T1048", "Exfiltration Over Alternative Protocol",
     lambda d, t: (_n(d, "src_bytes") >= t["src_bytes"]) & (_n(d, "byte_ratio_src_dst") >= t["ratio"])),
    ("R07", "Illegal SYN+FIN flag combination", .70, "T1595", "Active Scanning",
     lambda d, t: (_n(d, "flag_syn") > 0) & (_n(d, "flag_fin") > 0)),
    ("R08", "Slow low-rate long session", .40, "T1499", "Endpoint Denial of Service",
     lambda d, t: (_n(d, "duration") >= t["duration"]) & (_n(d, "bytes_per_sec") <= t["bps_low"])),
]
RULE_INFO = [{"id": r[0], "name": r[1], "severity": r[2], "mitre_id": r[3], "mitre": r[4]} for r in RULES]


def severity_for(risk):
    return next(name for lim, name in SEVERITY_BANDS if risk >= lim)


class Detector:
    def __init__(self, model_dir):
        d = Path(model_dir)
        self.dir = d
        self.meta = json.loads((d / "meta.json").read_text())
        self.pre = joblib.load(d / "preprocessor.joblib")
        self.iso = joblib.load(d / "iforest.joblib")
        self.clf = xgb.XGBClassifier(); self.clf.load_model(str(d / "xgb_model.json"))
        self.classes = self.meta["classes"]; self.bi = self.meta["benign_index"]
        self.tt = self.meta.get("threat_threshold", 0.5); self.cal = self.meta["iso_calibration"]; self.thr = self.meta["rule_thresholds"]

    # -- vectorised scoring for a raw dataframe
    def analyze(self, df):
        df = df.replace([np.inf, -np.inf], np.nan).reset_index(drop=True)
        X = self.pre.transform(df)
        P = self.clf.predict_proba(X)
        raw = -self.iso.score_samples(X)
        anom = np.clip((raw - self.cal["lo"]) / max(self.cal["hi"] - self.cal["lo"], 1e-9), 0, 1)
        hits = np.zeros((len(df), len(RULES)), dtype=bool)
        for j, r in enumerate(RULES):
            try: hits[:, j] = r[5](df, self.thr).fillna(False).to_numpy()
            except Exception: pass
        out = []
        for i in range(len(df)):
            p = P[i]; cat = self.classes[int(p.argmax())]; threat = float(1 - p[self.bi])
            rl = [{"id": RULES[j][0], "name": RULES[j][1], "severity": RULES[j][2], "mitre_id": RULES[j][3]}
                  for j in np.where(hits[i])[0]]
            rsev = max([r["severity"] for r in rl], default=0.0)
            tn = 0.5 * threat / self.tt if threat < self.tt else 0.5 + 0.5 * (threat - self.tt) / max(1 - self.tt, 1e-9)
            votes = {"xgboost": bool(threat >= self.tt), "isolation_forest": bool(anom[i] >= 0.5), "rules": bool(rl)}
            n = sum(votes.values())
            score = 0.55 * tn + 0.30 * float(anom[i]) + 0.15 * rsev
            if votes["xgboost"] or n >= 2:
                verdict = "malicious"; score = max(score, 0.60) + (0.10 if n == 3 else 0)
                score = max(score, 0.5 * score + 0.5 * tn)
                if cat == BENIGN:                                     # engines outvoted XGBoost: use runner-up class
                    cat = self.classes[int(np.argsort(p)[-2])]
            elif n == 1:
                verdict = "suspicious"; score = min(max(score, 0.25), 0.69)
            else:
                verdict = "benign"; score = min(score, 0.24)
            if verdict != "benign":
                score = min(1.0, score * (0.9 + 0.1 * kb_for(cat)["weight"] / 1.0))
            risk = int(round(100 * min(max(score, 0), 1)))
            top = [{"category": self.classes[k], "p": round(float(p[k]), 4)} for k in np.argsort(p)[::-1][:3]]
            out.append({"verdict": verdict, "risk": risk, "severity": severity_for(risk), "category": cat,
                        "confidence": round(float(p.max()), 4), "threat_prob": round(threat, 4),
                        "anomaly": round(float(anom[i]), 4), "votes": {**votes, "count": n}, "rules": rl, "top": top})
        return out

    # -- SHAP (XGBoost native TreeSHAP) for one row
    def explain(self, row_df, class_name=None, top_n=10):
        X = self.pre.transform(row_df)
        frame = self.pre.frame(row_df)
        if class_name is None or class_name not in self.classes:
            class_name = self.classes[int(self.clf.predict_proba(X)[0].argmax())]
        ci = self.classes.index(class_name)
        contrib = self.clf.get_booster().predict(xgb.DMatrix(X, feature_names=list(self.pre.selected)), pred_contribs=True)
        vals = contrib[0][ci] if contrib.ndim == 3 else contrib[0]
        rows = [{"feature": f, "value": float(frame.iloc[0][f]), "shap": float(vals[k])} for k, f in enumerate(self.pre.selected)]
        rows.sort(key=lambda r: -abs(r["shap"]))
        return {"class": class_name, "base": float(vals[-1]), "features": rows[:top_n]}
