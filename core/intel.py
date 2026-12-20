"""Optional VirusTotal lookup (set VT_API_KEY). Only queries the API, never visits the URL."""
import os, base64, functools, httpx

@functools.lru_cache(maxsize=512)
def lookup(url):
    key = os.getenv("VT_API_KEY")
    if not key:
        return None
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        r = httpx.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}, timeout=8)
        if r.status_code != 200:
            return None
        s = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": s.get("malicious", 0), "suspicious": s.get("suspicious", 0)}
    except Exception:
        return None
