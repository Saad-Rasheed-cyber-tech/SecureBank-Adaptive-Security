# ML engine map

The currently integrated URL/message/QR classification and transaction-risk logic
lives in `app/phishing.py` and `app/fraud.py`. Training utilities are in `ml/`.
Model artefacts are optional and heuristics are explicitly marked as fallback;
never treat a heuristic verdict as a guaranteed malware determination.
