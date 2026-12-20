"""Train + evaluate. Usage:
  python -m ml.train --phish data/phish --ham data/ham
  python -m ml.train --phish A/phish --ham A/ham --test-phish B/phish --test-ham B/ham   (cross-dataset)
"""
import argparse, mailbox, joblib
from pathlib import Path
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from core.engine import prepare, MODEL_PATH
from core.model import HybridModel
from core.rules import rule_score

def load(d):
    for p in sorted(Path(d).rglob("*")):
        if p.is_file():
            if p.suffix == ".mbox":
                for m in mailbox.mbox(str(p)):
                    yield m.as_bytes()
            else:
                yield p.read_bytes()

def build(phish, ham):
    T, X, R, y = [], [], [], []
    for label, d in ((1, phish), (0, ham)):
        for raw in load(d):
            try:
                m, h, v = prepare(raw)
            except Exception:
                continue
            T.append(m["subject"] + " " + m["text"]); X.append(v); R.append(rule_score(h) / 100); y.append(label)
    return T, np.array(X), np.array(R), np.array(y)

def report(name, y, p):
    pred = (p >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    print(f"{name:<12} P={precision_score(y, pred, zero_division=0):.3f} R={recall_score(y, pred):.3f} "
          f"F1={f1_score(y, pred):.3f} AUC={roc_auc_score(y, p):.3f} FPR={fp / max(fp + tn, 1):.3f}  (TP{tp} FP{fp} FN{fn} TN{tn})")

if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--phish", required=True); a.add_argument("--ham", required=True)
    a.add_argument("--test-phish"); a.add_argument("--test-ham")
    a = a.parse_args()
    T, X, R, y = build(a.phish, a.ham)
    print(f"Loaded {len(y)} emails ({y.sum()} phishing)")
    if a.test_phish and a.test_ham:
        Tt, Xt, Rt, yt = build(a.test_phish, a.test_ham)
        Ttr, Xtr, ytr = T, X, y
        print("Evaluating on a DIFFERENT dataset (cross-dataset)")
    else:
        Ttr, Tt, Xtr, Xt, ytr, yt, _, Rt = train_test_split(T, X, y, R, test_size=0.25, stratify=y, random_state=42)
    model = HybridModel().fit(Ttr, Xtr, ytr)
    hyb, txt = model.proba(Tt, Xt)
    report("rules only", yt, np.array(Rt)); report("text only", yt, txt); report("hybrid", yt, hyb)
    joblib.dump(model, MODEL_PATH)
    print(f"Saved {MODEL_PATH}")
