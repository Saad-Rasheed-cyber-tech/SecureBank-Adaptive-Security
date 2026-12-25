# URL / QR ML revision — verification report

## Implemented
- URL prediction now uses a trained raw-URL character-ngram TF-IDF + Logistic Regression pipeline.
- The prior `max(heuristic_probability, ml_probability)` fusion was removed from URL verdicts.
- URL and QR endpoints no longer force heuristic fallback.
- QR content is decoded locally and routed through the same URL model; the app does not open/fetch the decoded destination.
- An exact-host HTTPS allowlist is supported for explicitly trusted bank domains. In non-production development mode, `secure-bank.test` is included only as the controlled sample fixture. Production defaults to an empty allowlist.
- Model absence, obsolete model format, or model load/prediction errors fail closed instead of returning a fabricated SAFE verdict.
- Added UCI PhiUSIIL dataset downloader and training script with hostname-grouped train/validation/test splits, validation threshold selection, and held-out metrics.

## Checks actually run in this environment
- `python -m compileall -q app ml tests`: PASS.
- URL model training pipeline smoke test on a generated synthetic dataset (1,000 rows): PASS; pipeline trained, emitted validation/test metrics, and wrote a model artifact. The temporary synthetic artifact was deleted and is NOT shipped.
- Direct sklearn inference smoke test: PASS; it produced distinct scores for benign-like and phishing-like synthetic examples. This is only a plumbing test, not a real-world accuracy benchmark.

## Checks not run
- Full Flask API / QR upload / integration pytest suite: NOT RUN because Flask and Flask-SQLAlchemy are not installed in this execution environment and package installation was unavailable. The project test cases were updated, but not executed here.
- Real UCI dataset training and held-out evaluation: NOT RUN because the dataset could not be downloaded in this environment. No trained URL model artifact is included in this ZIP.

## Required before live demo
1. Install project requirements.
2. Run `python ml/download_uci_dataset.py`.
3. Run `python ml/train_url_model.py --csv ml/data/urls.csv --url-col URL --label-col label --phish-values 0 --dataset-name "UCI PhiUSIIL (CC BY 4.0)"`.
4. Review `ml/artifacts/url_metrics.json` and manually test known safe, phishing, and the six controlled URL/QR fixtures.
5. Run `pytest` in the full project environment.

## Security limits
No software can be honestly certified as having zero vulnerabilities from this review. This educational classifier only sees URL text; it does not validate live reputation, DNS, TLS certificate ownership, page content, redirects after navigation, or newly registered domains. Do not deploy as a production banking control without independent security review and live threat-intelligence integration. Only load locally trained, trusted `joblib` artifacts; never load user-uploaded model files.
