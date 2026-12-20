"""Rule engine. Each rule: (name, weight, fn(msg) -> detail string or None)."""
import re
from urllib.parse import urlparse
from email.utils import parseaddr
from .parser import domain_of

try:  # PLUG YOUR OLD DETECTOR IN HERE: legacy_detector.score(text) -> (int 0-100, [reasons])
    from legacy_detector import score as legacy_score
except ImportError:
    legacy_score = None

BRANDS = {"paypal": "paypal.com", "microsoft": "microsoft.com", "google": "google.com",
          "amazon": "amazon.com", "apple": "apple.com", "netflix": "netflix.com",
          "facebook": "facebook.com", "linkedin": "linkedin.com", "sbi": "sbi.co.in",
          "hdfc": "hdfcbank.com", "icici": "icicibank.com", "paytm": "paytm.com"}
SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
BAD_TLD = {"zip", "xyz", "top", "click", "gq", "tk", "ml", "cf", "work", "support", "country", "rest"}
RISKY_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "jar", "lnk", "iso", "img", "hta", "ps1", "msi"}
MACRO_EXT = {"docm", "xlsm", "pptm", "xlsb"}
URGENT = re.compile(r"urgent|immediately|suspend|verify your|confirm your|action required|within 24|"
                    r"password (will )?expire|unusual (sign|activity)|locked|final notice|limited access", re.I)
CRED = re.compile(r"password|log ?in|sign ?in|\botp\b|\bpin\b|ssn|account number|credit card|bank details", re.I)
IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
DOUBLE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|js|vbs|bat|cmd|lnk|hta)$", re.I)

def host(u):
    try:
        return (urlparse(u if "//" in u else "//" + u).hostname or "").lower()
    except ValueError:
        return ""

def base(h):
    p = h.split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in {"co", "com", "org", "gov", "ac", "net"}:
        return ".".join(p[-3:])
    return ".".join(p[-2:])

def hosts(m):
    return [h for h in (host(u) for _, u in m["links"]) if h]

def _fail(k):
    return lambda m: f"{k.upper()} check failed" if f"{k}=fail" in m["auth"] or f"{k}=softfail" in m["auth"] else None

def _replyto(m):
    a, b = domain_of(m["from"]), domain_of(m["reply_to"])
    return f"Reply-To ({b}) differs from sender ({a})" if a and b and base(a) != base(b) else None

def _retpath(m):
    a, b = domain_of(m["from"]), domain_of(m["return_path"])
    return f"Return-Path ({b}) differs from sender ({a})" if a and b and base(a) != base(b) else None

def _spoof(m):
    name, _ = parseaddr(m["from"]); name = name.lower(); sd = base(domain_of(m["from"]))
    d = re.search(r"[a-z0-9-]+\.[a-z]{2,}", name)
    if d and sd and sd not in name:
        return f"Display name mentions '{d.group()}' but mail comes from {sd}"
    for b, real in BRANDS.items():
        if b in name and sd and sd != real:
            return f"Display name claims '{b}' but mail comes from {sd}"

def _mismatch(m):
    for t, u in m["links"]:
        if re.search(r"[a-z0-9-]+\.[a-z]{2,}", t.lower()) and " " not in t.strip():
            a, b = host(t), host(u)
            if a and b and base(a) != base(b):
                return f"Link text shows {a} but goes to {b}"

def _brand(m):
    for h in hosts(m):
        for b, real in BRANDS.items():
            if b in h and base(h) != real:
                return f"{h} imitates {b}"

def _first(pred, fmt):
    return lambda m: next((fmt.format(h) for h in hosts(m) if pred(h)), None)

def _flag(cond, text):
    return lambda m: text if cond(m) else None

def _att(pred, text):
    return lambda m: next((f"{text}: {a['name']}" for a in m["attachments"] if pred(a["name"].lower())), None)

RULES = [
    ("SPF failed", 15, _fail("spf")), ("DKIM failed", 15, _fail("dkim")), ("DMARC failed", 15, _fail("dmarc")),
    ("Reply-To mismatch", 15, _replyto), ("Return-Path mismatch", 10, _retpath),
    ("Display-name spoofing", 20, _spoof), ("Link text differs from destination", 25, _mismatch),
    ("Brand lookalike domain", 25, _brand),
    ("Link uses raw IP address", 20, _first(lambda h: IP.match(h), "Link points to IP {}")),
    ("URL shortener", 10, _first(lambda h: h in SHORT, "Shortened link via {}")),
    ("Punycode / lookalike characters", 20, _first(lambda h: "xn--" in h, "Punycode domain {}")),
    ("Suspicious TLD", 10, _first(lambda h: h.split(".")[-1] in BAD_TLD, "Risky TLD on {}")),
    ("Deeply nested subdomains", 8, _first(lambda h: h.count(".") >= 4, "Very long subdomain chain: {}")),
    ("Urgent language", 12, lambda m: "Pressure/urgency wording" if URGENT.search(m["subject"] + " " + m["text"]) else None),
    ("Credential request with links", 10, lambda m: "Asks for login/credentials and contains links" if m["links"] and CRED.search(m["text"]) else None),
    ("Form inside email", 20, _flag(lambda m: "<form" in m["html"].lower(), "Email embeds an HTML form")),
    ("Hidden content", 8, _flag(lambda m: any(x in m["html"].lower().replace(" ", "") for x in ("display:none", "font-size:0")), "Hidden HTML elements")),
    ("Risky attachment", 25, _att(lambda n: n.rsplit(".", 1)[-1] in RISKY_EXT, "Executable/script attachment")),
    ("Double extension", 25, _att(lambda n: bool(DOUBLE.search(n)), "Disguised file name")),
    ("Macro-enabled document", 20, _att(lambda n: n.rsplit(".", 1)[-1] in MACRO_EXT, "Macro document")),
]
NAMES = [r[0] for r in RULES]

def run_rules(m):
    hits = []
    for name, w, fn in RULES:
        d = fn(m)
        if d:
            hits.append({"name": name, "weight": w, "detail": d})
    return hits

def legacy(m):
    if not legacy_score:
        return 0, []
    s, why = legacy_score(m["subject"] + "\n" + m["text"])
    return int(s), list(why)

def vectorize(m, hits):
    fired = {h["name"] for h in hits}
    return [1.0 if n in fired else 0.0 for n in NAMES] + [
        len(m["links"]), len(set(hosts(m))), m["hops"], min(len(m["text"]), 5000) / 5000,
        1.0 if m["html"] else 0.0, legacy(m)[0] / 100]

def rule_score(hits):
    return min(100, sum(h["weight"] for h in hits))
