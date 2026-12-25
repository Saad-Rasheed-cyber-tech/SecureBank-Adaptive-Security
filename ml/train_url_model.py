"""Train a raw-URL character n-gram ML model on a labelled CSV.

Example for the UCI PhiUSIIL dataset (label 0 = phishing, 1 = legitimate):
  python ml/train_url_model.py --csv ml/data/urls.csv --url-col URL --label-col label --phish-values 0

The model learns character sequences from raw URLs using TF-IDF + Logistic Regression.
No manually weighted suspicious-word or special-character rules are used at inference.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def host_of(raw):
    value = str(raw).strip()
    return (urlparse(value if "://" in value else "http://" + value).hostname or value).lower()


def metrics(model, urls, y, threshold):
    p = model.predict_proba(urls)[:, list(model.classes_).index(1)]
    pred = (p >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, p)),
        "pr_auc": float(average_precision_score(y, p)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "rows": int(len(y)), "threshold": float(threshold),
    }


def choose_threshold(y, probabilities, max_fpr=0.01):
    """Choose the lowest threshold whose validation false-positive rate <= max_fpr."""
    fpr, tpr, thresholds = roc_curve(y, probabilities)
    eligible = np.where(fpr <= max_fpr)[0]
    if len(eligible) == 0:
        return 0.99
    # Among acceptable FPR points, maximize recall; ties use the higher threshold.
    best = max(eligible, key=lambda i: (tpr[i], thresholds[i]))
    return float(min(max(thresholds[best], 0.01), 0.99))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--url-col", required=True)
    parser.add_argument("--label-col", required=True)
    parser.add_argument("--phish-values", required=True, help="comma-separated labels meaning phishing")
    parser.add_argument("--dataset-name", default="Unspecified dataset; add citation and licence")
    parser.add_argument("--max-rows", type=int, default=200000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-fpr", type=float, default=0.01)
    args = parser.parse_args()

    frame = pd.read_csv(args.csv, usecols=[args.url_col, args.label_col]).dropna()
    frame[args.url_col] = frame[args.url_col].astype(str).str.strip()
    frame = frame[frame[args.url_col].str.len().between(3, 2048)]
    frame = frame.drop_duplicates(subset=[args.url_col])
    phishing_labels = {v.strip().lower() for v in args.phish_values.split(",")}
    frame["y"] = frame[args.label_col].astype(str).str.lower().isin(phishing_labels).astype(int)
    if len(frame) > args.max_rows:
        frame = frame.sample(args.max_rows, random_state=args.seed)
    if frame["y"].nunique() != 2:
        sys.exit("Dataset must contain both legitimate and phishing labels; check --phish-values.")
    urls = frame[args.url_col].to_numpy(dtype=str)
    y = frame["y"].to_numpy(dtype=int)
    groups = frame[args.url_col].map(host_of).to_numpy()

    outer = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed)
    train_val, test = next(outer.split(urls, y, groups))
    inner = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=args.seed + 1)
    train_rel, val_rel = next(inner.split(urls[train_val], y[train_val], groups[train_val]))
    train, val = train_val[train_rel], train_val[val_rel]

    model = Pipeline([
        ("char_tfidf", TfidfVectorizer(
            analyzer="char", ngram_range=(2, 5), min_df=2,
            max_features=300000, sublinear_tf=True, lowercase=True,
            dtype=np.float32,
        )),
        ("classifier", LogisticRegression(
            max_iter=2000, class_weight="balanced", solver="liblinear", random_state=args.seed,
        )),
    ])
    model.fit(urls[train], y[train])
    val_prob = model.predict_proba(urls[val])[:, list(model.classes_).index(1)]
    threshold = choose_threshold(y[val], val_prob, args.max_fpr)
    validation = metrics(model, urls[val], y[val], threshold)
    test_metrics = metrics(model, urls[test], y[test], threshold)
    print(f"train={len(train)} validation={len(val)} test={len(test)}")
    print("validation:", json.dumps(validation, indent=2))
    print("held-out test:", json.dumps(test_metrics, indent=2))

    artifacts = os.path.join(ROOT, "ml", "artifacts")
    os.makedirs(artifacts, exist_ok=True)
    with open(args.csv, "rb") as source:
        digest = hashlib.sha256(source.read()).hexdigest()
    version = datetime.now(timezone.utc).strftime("url-chargram-%Y%m%d-%H%M%S")
    bundle = {
        "model": model,
        "version": version,
        "model_name": "tfidf_char_ngrams_logistic_regression",
        "feature_type": "raw_url_char_ngrams_v1",
        "threshold": threshold,
        "suspicious_threshold": max(0.35, threshold * 0.65),
    }
    joblib.dump(bundle, os.path.join(artifacts, "url_model.joblib"))
    report = {
        "version": version, "dataset": args.dataset_name, "dataset_sha256": digest,
        "rows_used": int(len(frame)),
        "class_counts": {str(k): int(v) for k, v in frame["y"].value_counts().items()},
        "split": "hostname-grouped train/validation/test (60/20/20)",
        "model": bundle["model_name"], "feature_type": bundle["feature_type"],
        "threshold_selection": f"validation FPR <= {args.max_fpr}",
        "validation": validation, "held_out_test": test_metrics,
        "limitations": [
            "The model learns URL character patterns; it does not fetch or inspect web pages.",
            "It does not provide live domain reputation, DNS, certificate, or domain-age intelligence.",
            "Dataset performance does not guarantee detection of newly created phishing domains.",
            "The model must be retrained periodically with fresh, licensed, labelled data.",
        ],
    }
    with open(os.path.join(artifacts, "url_metrics.json"), "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
    print("Saved ml/artifacts/url_model.joblib and url_metrics.json")


if __name__ == "__main__":
    main()
