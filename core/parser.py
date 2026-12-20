import re, hashlib, email
from email import policy
from email.utils import parseaddr
from bs4 import BeautifulSoup

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)

def domain_of(addr):
    a = parseaddr(addr or "")[1].lower()
    return a.split("@")[-1] if "@" in a else ""

def parse(raw: bytes) -> dict:
    """Parse a raw email into plain data. Never fetches or renders anything."""
    m = email.message_from_bytes(raw, policy=policy.default)
    text, html, links = "", "", []
    try:
        body = m.get_body(preferencelist=("html", "plain"))
        content = body.get_content() if body is not None else ""
        if body is not None and body.get_content_type() == "text/html":
            html = content
            soup = BeautifulSoup(content, "html.parser")
            links = [(a.get_text(" ", strip=True), a["href"].strip()) for a in soup.find_all("a", href=True)]
            text = soup.get_text(" ", strip=True)
        else:
            text = content
            links = [("", u) for u in URL_RE.findall(content)]
    except Exception:
        pass
    atts = []
    for part in m.iter_attachments():
        data = part.get_payload(decode=True) or b""
        atts.append({"name": part.get_filename() or "", "type": part.get_content_type(),
                     "sha256": hashlib.sha256(data).hexdigest()})
    return {
        "from": str(m.get("From", "")), "reply_to": str(m.get("Reply-To", "")),
        "return_path": str(m.get("Return-Path", "")), "subject": str(m.get("Subject", "")),
        "hops": len(m.get_all("Received", [])),
        "auth": " ".join(str(x) for x in m.get_all("Authentication-Results", [])).lower(),
        "text": text, "html": html, "links": links, "attachments": atts,
    }
