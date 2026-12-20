# PhishGuard
Web-based hybrid phishing email detector: rule engine + ML (TF-IDF/LogReg stacked into a Random Forest), with reasons, IOCs and JSON export.

## Run
    pip install -r requirements.txt
    uvicorn app.main:app --reload        # open http://127.0.0.1:8000
Works immediately in rules-only mode. Try `samples/phish.eml`.

## Add ML
1. Put phishing emails in `data/phish/` and legitimate ones in `data/ham/` (.eml files or .mbox; e.g. Nazario corpus vs SpamAssassin ham).
2. `python -m ml.train --phish data/phish --ham data/ham`  -> prints rules-only vs text-only vs hybrid metrics, saves `ml/model.joblib`.
3. Restart the server. For honest numbers also run a cross-dataset test (`--test-phish/--test-ham` from a different source).

## Plug in your old detector
Create `legacy_detector.py` in the project root with `score(text) -> (int 0-100, [reasons])`. It is added as a rule and as a model feature. Retrain after adding it.

## Optional
`VT_API_KEY=... uvicorn ...` enables VirusTotal lookups (API only; URLs are never visited).
