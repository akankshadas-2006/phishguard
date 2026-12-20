from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse
from core.engine import analyze

WEB = Path(__file__).resolve().parent.parent / "web"
MAX = 5 * 1024 * 1024
app = FastAPI(title="PhishGuard")

@app.post("/api/analyze")
def api_analyze(file: UploadFile = File(None), text: str = Form(None)):
    raw = file.file.read(MAX + 1) if file else (text or "").encode()
    if not raw.strip():
        raise HTTPException(400, "Upload an .eml file or paste the raw email.")
    if len(raw) > MAX:
        raise HTTPException(413, "File too large (5 MB max).")
    return analyze(raw)

@app.get("/api/health")
def health():
    return {"ok": True}

@app.get("/")
def index():
    return FileResponse(WEB / "index.html")
