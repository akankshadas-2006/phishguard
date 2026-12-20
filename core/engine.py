from pathlib import Path
import joblib, numpy as np
from .parser import parse, domain_of
from .rules import run_rules, vectorize, rule_score, legacy
from .intel import lookup

MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "model.joblib"
_model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None

def prepare(raw: bytes):
    m = parse(raw)
    hits = run_rules(m)
    s, why = legacy(m)
    if s:
        hits.append({"name": "Legacy detector", "weight": min(s, 30), "detail": "; ".join(why) or "flagged"})
    return m, hits, vectorize(m, hits)

def analyze(raw: bytes) -> dict:
    m, hits, vec = prepare(raw)
    urls = list(dict.fromkeys(u for _, u in m["links"]))
    intel = {u: lookup(u) for u in urls[:5]}
    for u, r in intel.items():
        if r and r["malicious"] > 0:
            hits.append({"name": "Flagged by VirusTotal", "weight": 30, "detail": f"{u} ({r['malicious']} engines)"})
    rs = rule_score(hits)
    ml = text_p = None
    if _model:
        p, t = _model.proba([m["subject"] + " " + m["text"]], np.array([vec]))
        ml, text_p = float(p[0]), float(t[0])
    score = round(0.4 * rs + 0.6 * ml * 100) if ml is not None else rs
    verdict = "Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Likely safe"
    return {
        "verdict": verdict, "score": score, "rule_score": rs,
        "ml_probability": ml, "text_probability": text_p, "model_loaded": _model is not None,
        "reasons": sorted(hits, key=lambda h: -h["weight"]),
        "summary": {"from": m["from"], "subject": m["subject"]},
        "iocs": {"sender_domain": domain_of(m["from"]), "urls": urls, "attachments": m["attachments"],
                 "virustotal": {u: r for u, r in intel.items() if r}},
    }
