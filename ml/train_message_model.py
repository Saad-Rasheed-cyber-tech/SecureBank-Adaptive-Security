"""Train and evaluate the SMS/email text model (TF-IDF + Logistic Regression) on a REAL dataset you supply.

Example for the UCI "SMS Spam Collection" (columns v1=ham/spam, v2=text):
  python ml/train_message_model.py --csv ml/data/spam.csv --text-col v2 --label-col v1 --phish-values spam --encoding latin-1

NOTE: that dataset is general spam, not banking phishing. The model flags spam-like text, which includes some
smishing. State this in your report; do not present it as a banking-specific phishing detector.
"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def metrics(model, X, y):
    proba = model.predict_proba(X)[:, list(model.classes_).index(1)]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y, proba)), "pr_auc": float(average_precision_score(y, proba)),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}, "rows": int(len(y))}


def build(C):
    return Pipeline([("tfidf", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
                     ("clf", LogisticRegression(C=C, max_iter=2000, class_weight="balanced"))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--text-col", required=True)
    ap.add_argument("--label-col", required=True)
    ap.add_argument("--phish-values", required=True)
    ap.add_argument("--encoding", default="utf-8")
    ap.add_argument("--dataset-name", default="(unnamed dataset - fill in source and licence in the report)")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    df = pd.read_csv(a.csv, usecols=[a.text_col, a.label_col], encoding=a.encoding).dropna()
    df[a.text_col] = df[a.text_col].astype(str).str.strip()
    df = df.drop_duplicates(subset=[a.text_col])
    phish = {v.strip().lower() for v in a.phish_values.split(",")}
    df["y"] = df[a.label_col].astype(str).str.lower().isin(phish).astype(int)
    print("rows:", len(df), "class counts:", df["y"].value_counts().to_dict())

    X, y = df[a.text_col], df["y"]
    X_tv, X_te, y_tv, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=a.seed)
    X_tr, X_va, y_tr, y_va = train_test_split(X_tv, y_tv, test_size=0.25, stratify=y_tv, random_state=a.seed)
    print(f"split sizes: train={len(X_tr)} validation={len(X_va)} test={len(X_te)}")

    validation = {}
    models = {}
    for C in (0.5, 1, 5, 10):
        m = build(C).fit(X_tr, y_tr)
        validation[f"C={C}"] = metrics(m, X_va, y_va)
        models[f"C={C}"] = m
        print(f"C={C}: validation PR-AUC={validation[f'C={C}']['pr_auc']:.4f}")
    best = max(validation, key=lambda k: validation[k]["pr_auc"])
    test = metrics(models[best], X_te, y_te)
    print(f"selected {best}; TEST (used once): {json.dumps(test, indent=2)}")

    out = os.path.join(ROOT, "ml", "artifacts")
    os.makedirs(out, exist_ok=True)
    version = datetime.now(timezone.utc).strftime("message-%Y%m%d-%H%M%S")
    joblib.dump({"model": models[best], "version": version, "model_name": f"tfidf+logreg ({best})"},
                os.path.join(out, "message_model.joblib"))
    json.dump({"version": version, "dataset": a.dataset_name,
               "dataset_sha256": hashlib.sha256(open(a.csv, "rb").read()).hexdigest(),
               "rows_used": int(len(df)), "split": "stratified random 60/20/20", "selected": best,
               "validation": validation, "test": test,
               "limitations": ["Trained on general spam data unless you supply a banking-phishing dataset.",
                               "Text-only; cannot judge sender identity or links' real destinations.",
                               "English-language data; other languages and Roman Urdu are not covered."]},
              open(os.path.join(out, "message_metrics.json"), "w"), indent=2)
    print("saved ml/artifacts/message_model.joblib and message_metrics.json")


if __name__ == "__main__":
    main()
