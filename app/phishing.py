"""Offline phishing protection for URLs, SMS/emails, and QR codes.

URL and QR verdicts use a trained raw-URL character-ngram ML model, with an optional
administrator-configured exact HTTPS hostname allowlist. URL destinations are never fetched.
Message scanning retains its separate message model and conservative signal checks.
"""
import math
import os
import re
from urllib.parse import parse_qsl, urlparse

import joblib
from flask import current_app

from .errors import ModelUnavailable, ValidationError

FEATURES = [
    "url_length", "hostname_length", "path_length", "query_length",
    "num_dots", "num_hyphens", "num_underscores", "num_slashes", "num_digits", "digit_ratio",
    "num_subdomains", "has_ip_host", "has_at_symbol", "has_port", "num_percent_encoded",
    "hostname_entropy", "num_query_params", "num_special_chars", "has_punycode", "path_depth",
]
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_HEXIP = re.compile(r"^0x[0-9a-f]+$", re.I)

PROTECTED_DOMAINS = [
    "hbl.com", "hblibank.com", "bankalfalah.com", "meezanbank.com", "ubldigital.com",
    "mcb.com.pk", "alliedbank.com", "faysalbank.com", "askaribank.com.pk",
    "securebank.pk", "paypal.com", "jazzcash.com.pk", "easypaisa.com.pk",
]
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov", "buzz", "work"}
REDIRECT_PARAMS = {"redirect", "redirect_uri", "url", "next", "target", "goto", "continue", "dest", "return"}
URL_IN_TEXT_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)


def _entropy(s):
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _normalize_confusables(host: str) -> str:
    return (host.replace("0", "o").replace("1", "l").replace("3", "e")
            .replace("5", "s").replace("rn", "m").replace("vv", "w"))


def extract_features(url: str) -> dict:
    url = url.strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    path, query = parsed.path or "", parsed.query or ""
    labels = [p for p in host.split(".") if p]
    digits = sum(c.isdigit() for c in url)
    try:
        port = parsed.port
    except ValueError:
        port = None
    return {
        "url_length": len(url), "hostname_length": len(host), "path_length": len(path),
        "query_length": len(query), "num_dots": url.count("."), "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"), "num_slashes": url.count("/"), "num_digits": digits,
        "digit_ratio": digits / len(url) if url else 0.0,
        "num_subdomains": max(len(labels) - 2, 0),
        "has_ip_host": int(bool(_IPV4.match(host) or _HEXIP.match(host))),
        "has_at_symbol": int("@" in url), "has_port": int(port is not None),
        "num_percent_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "hostname_entropy": _entropy(host),
        "num_query_params": len(parse_qsl(query, keep_blank_values=True)),
        "num_special_chars": sum(url.count(c) for c in "?=&%@~"),
        "has_punycode": int("xn--" in host),
        "path_depth": len([p for p in path.split("/") if p]),
    }


def vectorize(url: str):
    f = extract_features(url)
    return [f[name] for name in FEATURES]


def _try_load(name):
    path = os.path.join(current_app.config["MODEL_DIR"], f"{name}_model.joblib")
    if not os.path.exists(path):
        return None
    mtime = os.path.getmtime(path)
    cache = current_app.extensions.setdefault("qs_models", {})
    if name not in cache or cache[name][0] != mtime:
        try:
            # Model artifacts must be generated locally by the trusted training script.
            # Never load user-uploaded or otherwise untrusted joblib files.
            loaded = joblib.load(path)
        except Exception as exc:
            raise ModelUnavailable(f"The {name} model artifact could not be loaded; retrain it.") from exc
        if not isinstance(loaded, dict):
            raise ModelUnavailable(f"The {name} model artifact has an invalid format; retrain it.")
        cache[name] = (mtime, loaded)
    return cache[name][1]


def _verdict(p):
    cfg = current_app.config
    if p >= cfg["PHISHING_THRESHOLD"]:
        return "PHISHING"
    if p >= cfg["SUSPICIOUS_THRESHOLD"]:
        return "SUSPICIOUS"
    return "SAFE"


def _analyze_url_signals(url: str) -> tuple[float, list[str], dict]:
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    raw_lower = url.lower()
    score = 0.05
    reasons = []
    feats = extract_features(url)
    uses_https = raw_lower.startswith("https://")

    if feats["has_ip_host"]:
        score += 0.45
        reasons.append("Uses a raw IP address instead of a verified bank domain name")
    if feats["has_at_symbol"]:
        score += 0.40
        reasons.append("Contains '@' symbol which can mask the true destination website")
    if feats["has_punycode"] or any(ord(ch) > 127 for ch in host):
        score += 0.40
        reasons.append("Contains internationalized/lookalike characters (potential homograph attack)")

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        score += 0.22
        reasons.append(f"Uses a high-risk top-level domain (.{tld})")

    if feats["num_subdomains"] >= 3:
        score += 0.18
        reasons.append("Excessive subdomains often used to impersonate trusted brands")

    # Lookalike / typosquatting detection against known financial institutions
    norm_host = _normalize_confusables(host)
    for official in PROTECTED_DOMAINS:
        brand = official.split(".")[0]
        if host == official or host.endswith("." + official):
            break
        if brand in norm_host and not host.endswith("." + official):
            score += 0.45
            reasons.append(f"Impersonates or resembles official banking domain '{official}'")
            break
        host_base = host.split(".")[0] if host else ""
        if len(host_base) >= 4 and _levenshtein(norm_host.split(".")[0], brand) == 1:
            score += 0.40
            reasons.append(f"Possible typosquatting of '{official}'")
            break

    # Suspicious query parameters & open redirects
    params = parse_qsl(parsed.query or "", keep_blank_values=True)
    for k, v in params:
        kl = k.lower()
        if kl in REDIRECT_PARAMS and ("http" in v.lower() or "//" in v):
            score += 0.30
            reasons.append(f"Contains redirect parameter ('{k}') pointing to another destination")
            break
    if any(w in raw_lower for w in ("verify", "unlock", "suspend", "kyc", "otp", "login-update", "webscr")):
        score += 0.18
        reasons.append("URL contains urgent verification or credential-harvesting keywords")

    if uses_https:
        https_note = "Uses HTTPS, but HTTPS alone does not prove a website is legitimate."
    else:
        https_note = "Does not use HTTPS encryption."
        score += 0.10

    meta = {
        "destination_host": host or "(invalid host)",
        "uses_https": uses_https,
        "https_note": https_note,
        "reputation_intel_status": "unavailable_offline",
        "reputation_note": "External threat-reputation feed is not connected; assessment is based on structural and domain inspection.",
    }
    return min(0.99, score), reasons, meta


def _result(kind, p, reasons, bundle=None, extra=None):
    from .models import utcnow
    verdict = _verdict(p)
    if verdict == "SAFE" and not reasons:
        reasons = ["No structural phishing or impersonation indicators detected"]
    out = {
        "type": kind,
        "verdict": verdict,
        "phishing_probability": round(float(p), 4),
        "reasons": reasons,
        "model_version": (bundle or {}).get("version", "heuristic-v1"),
        "model_name": (bundle or {}).get("model_name", "domain-security-analyzer"),
        "analyzed_at": utcnow().isoformat() + "Z",
        "note": "Always verify links independently via the official bank app or website. HTTPS alone never guarantees safety.",
    }
    if extra:
        out.update(extra)
    return out


def predict_url(url: str, *, allow_fallback: bool | None = None):
    """Classify a URL with the trained character-ngram ML model only.

    No hand-written keyword/special-character score is mixed into this verdict.
    If the trained model is absent, fail closed with ModelUnavailable rather than
    pretending that a heuristic verdict is a model prediction.
    """
    if not isinstance(url, str) or not (3 <= len(url.strip()) <= 2048):
        raise ValidationError("url must be 3 to 2048 characters", "invalid_url")
    url = url.strip()
    parsed_url = urlparse(url if "://" in url else "http://" + url)
    request_host = (parsed_url.hostname or "").lower().rstrip(".")
    trusted_hosts = {str(host).strip().lower().rstrip(".") for host in current_app.config.get("TRUSTED_URL_DOMAINS", [])}
    # Explicit exact-host allowlisting is separate from ML. It is useful for bank-owned
    # domains and controlled .test fixtures; it never trusts suffixes or lookalike hosts.
    if parsed_url.scheme.lower() == "https" and request_host and request_host in trusted_hosts:
        return _result("url", 0.0, [
            "Exact HTTPS hostname matches the administrator-configured trusted-domain allowlist.",
            "This is an explicit trust decision, not an ML prediction or a guarantee against compromise.",
        ], bundle={"version": "exact-host-allowlist-v1", "model_name": "trusted-domain-allowlist"}, extra={
            "destination_host": request_host,
            "reputation_intel_status": "allowlisted_exact_host",
            "model_feature_type": "exact_https_host_allowlist",
        })

    bundle = _try_load("url")
    if bundle is None:
        raise ModelUnavailable(
            "The URL ML model is not installed. Download the labelled dataset and run "
            "python ml/train_url_model.py --csv ml/data/urls.csv --url-col URL "
            "--label-col label --phish-values 0."
        )
    if bundle.get("feature_type") != "raw_url_char_ngrams_v1":
        raise ModelUnavailable(
            "The installed URL model uses an obsolete feature format. Retrain it with ml/train_url_model.py."
        )
    model = bundle.get("model")
    if model is None or not hasattr(model, "predict_proba"):
        raise ModelUnavailable("The installed URL model is invalid; retrain it.")
    try:
        classes = list(model.classes_)
        if 1 not in classes:
            raise ValueError("model has no phishing class")
        phishing_probability = float(model.predict_proba([url])[0][classes.index(1)])
    except Exception as exc:
        raise ModelUnavailable("The URL model could not classify this input; retrain or validate the model.") from exc

    threshold = float(bundle.get("threshold", current_app.config["PHISHING_THRESHOLD"]))
    suspicious_threshold = float(bundle.get("suspicious_threshold", current_app.config["SUSPICIOUS_THRESHOLD"]))
    if phishing_probability >= threshold:
        verdict = "PHISHING"
    elif phishing_probability >= suspicious_threshold:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    reasons = [
        "Classification produced by the trained character-ngram URL model; no fixed keyword score was added.",
        f"Model probability: {phishing_probability:.1%} (thresholds: suspicious {suspicious_threshold:.2f}, phishing {threshold:.2f}).",
    ]
    meta = {
        "destination_host": (urlparse(url if "://" in url else "http://" + url).hostname or "(invalid host)"),
        "reputation_intel_status": "not_connected",
        "reputation_note": "This model classifies URL text only; it does not verify live domain reputation or website content.",
        "model_feature_type": "raw_url_character_ngrams",
    }
    result = _result("url", phishing_probability, reasons, bundle=bundle, extra=meta)
    result["verdict"] = verdict
    return result


def _analyze_message_signals(text: str) -> tuple[float, list[str], list[dict]]:
    low = text.lower()
    score = 0.05
    reasons = []

    checks = [
        (("otp", "one-time", "pin", "cvv", "password", "passcode"),
         0.40, "Requests confidential credentials (OTP, PIN, CVV, or password) — banks never ask for these"),
        (("suspend", "blocked", "deactivat", "locked", "freeze", "frozen", "terminated"),
         0.28, "Uses account suspension or lock threats to create panic"),
        (("urgent", "immediately", "within 24", "expire", "last warning", "verify now", "click here"),
         0.22, "Uses high-pressure urgency tactics common in social engineering"),
        (("kyc", "biometric update", "re-verify", "update your account", "tax refund", "prize", "won"),
         0.25, "Uses deceptive verification, KYC, or prize lure phrasing"),
        (("helpline", "call back", "call this number", "customer care"),
         0.15, "Prompts you to call an unverified phone number"),
    ]
    for terms, weight, msg in checks:
        if any(t in low for t in terms):
            score += weight
            reasons.append(msg)

    embedded_urls = URL_IN_TEXT_RE.findall(text)
    url_findings = []
    for u in embedded_urls[:3]:
        up, ur, meta = _analyze_url_signals(u)
        url_findings.append({"url": u, "verdict": _verdict(up), "host": meta["destination_host"], "reasons": ur})
        if up >= 0.45:
            score = max(score, up)
            reasons.append(f"Contains suspicious link ({meta['destination_host']})")

    return min(0.99, score), reasons, url_findings


def predict_message(text: str, *, allow_fallback: bool | None = None):
    if not isinstance(text, str) or not (1 <= len(text.strip()) <= 2000):
        raise ValidationError("text must be 1 to 2000 characters", "invalid_text")
    text = text.strip()
    bundle = _try_load("message")
    use_fb = current_app.config.get("ALLOW_HEURISTIC_SCAN_FALLBACK", True) if allow_fallback is None else allow_fallback

    if bundle is None and not use_fb:
        raise ModelUnavailable(
            "The message model has not been trained yet. Run the training script in ml/ "
            "with a real dataset first (see README)."
        )

    heur_p, heur_reasons, url_findings = _analyze_message_signals(text)
    ml_p = None
    ml_reasons = []
    if bundle is not None:
        pipe = bundle["model"]
        ml_p = float(pipe.predict_proba([text])[0][list(pipe.classes_).index(1)])
        vec, clf = pipe.named_steps["tfidf"], pipe.named_steps["clf"]
        row = vec.transform([text])
        names = vec.get_feature_names_out()
        coef = clf.coef_[0]
        contrib = sorted(((row[0, i] * coef[i], names[i]) for i in row.nonzero()[1]), reverse=True)
        ml_reasons = [f"Suspicious term \"{n}\" detected" for c, n in contrib[:2] if c > 0]

    final_p = max(heur_p, ml_p) if ml_p is not None else heur_p
    reasons = heur_reasons + ml_reasons
    return _result("message", final_p, reasons, bundle=bundle, extra={
        "embedded_urls": url_findings,
        "privacy_notice": "Never paste your real passwords, PINs, or active OTP codes for checking.",
    })


def route_qr_content(content: str, *, allow_fallback: bool | None = None):
    """Analyze decoded QR payload safely without ever opening or fetching the destination."""
    c = content.strip()
    if re.match(r"^https?://", c, re.I) or re.match(r"^[\w-]+(\.[\w-]+)+(/\S*)?$", c):
        res = predict_url(c, allow_fallback=allow_fallback)
        res["warning"] = (
            "Do NOT open this QR link unless you verified the domain is genuine."
            if res["verdict"] != "SAFE" else "Review the destination host carefully before visiting."
        )
        return res
    return predict_message(c, allow_fallback=allow_fallback)
