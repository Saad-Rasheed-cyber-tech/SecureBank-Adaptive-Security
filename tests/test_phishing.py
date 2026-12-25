"""Scanner tests."""
import io

import joblib
import pytest
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app import phishing
from app.errors import ModelUnavailable
from tests.helpers import PASSWORD, username_from_email


def headers(client, email="a@test.example"):
    uname = username_from_email(email)
    client.post("/api/v1/auth/register", json={"username": uname, "email": email, "full_name": "A User", "password": PASSWORD})
    token = client.post("/api/v1/auth/login", json={"username": uname, "password": PASSWORD}).get_json()["token"]
    return {"Authorization": "Bearer " + token}


def test_feature_extraction_is_offline_and_structural():
    ip = phishing.extract_features("http://192.168.0.1/login@verify")
    normal = phishing.extract_features("https://www.example.com/about")
    assert ip["has_ip_host"] == 1 and ip["has_at_symbol"] == 1
    assert normal["has_ip_host"] == 0 and normal["num_subdomains"] == 1
    assert phishing.extract_features("http://xn--pypal-4ve.com")["has_punycode"] == 1
    assert len(phishing.vectorize("example.com")) == len(phishing.FEATURES)


def test_scanner_refuses_to_invent_scores_without_a_trained_model(client):
    h = headers(client)
    for path, payload in (("/api/v1/scan/url", {"url": "http://example.com"}),
                          ("/api/v1/scan/message", {"text": "hello"})):
        r = client.post(path, headers=h, json=payload)
        assert r.status_code == 503 and r.get_json()["error"]["code"] == "model_unavailable"


def test_scanner_requires_login(client):
    assert client.post("/api/v1/scan/url", json={"url": "http://example.com"}).status_code == 401


def _tiny_models(path):
    urls = ["http://site%d.com/a" % i for i in range(30)] + ["http://10.0.0.%d/login@x?a=1&b=2" % i for i in range(30)]
    y = [0] * 30 + [1] * 30
    url_model = Pipeline([
        ("char_tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=1)),
        ("classifier", LogisticRegression(max_iter=500, random_state=0)),
    ]).fit(urls, y)
    joblib.dump({"model": url_model, "version": "plumbing-test", "model_name": "tiny",
                 "feature_type": "raw_url_char_ngrams_v1", "threshold": 0.75,
                 "suspicious_threshold": 0.45}, path / "url_model.joblib")
    texts = ["see you at lunch %d" % i for i in range(30)] + ["win free prize claim now %d" % i for i in range(30)]
    pipe = Pipeline([("tfidf", TfidfVectorizer(min_df=1)), ("clf", LogisticRegression(max_iter=500))]).fit(texts, y)
    joblib.dump({"model": pipe, "version": "plumbing-test", "model_name": "tiny"}, path / "message_model.joblib")


def test_scan_endpoints_return_full_structure_with_a_trained_model(client, app, tmp_path):
    _tiny_models(tmp_path)
    h = headers(client)
    r = client.post("/api/v1/scan/url", headers=h, json={"url": "http://10.0.0.5/login@x?a=1&b=2"}).get_json()
    assert r["verdict"] in {"SAFE", "SUSPICIOUS", "PHISHING"} and 0 <= r["phishing_probability"] <= 1
    assert r["model_version"] == "plumbing-test" and r["analyzed_at"] and isinstance(r["reasons"], list)
    m = client.post("/api/v1/scan/message", headers=h, json={"text": "win free prize claim now"}).get_json()
    assert m["verdict"] in {"SAFE", "SUSPICIOUS", "PHISHING"} and m["reasons"]
    assert client.post("/api/v1/scan/url", headers=h, json={"url": ""}).status_code == 400


def test_qr_image_is_decoded_and_routed_to_the_url_model(client, app, tmp_path):
    cv2 = pytest.importorskip("cv2")
    if not hasattr(cv2, "QRCodeEncoder"):
        pytest.skip("this OpenCV build cannot generate QR codes for the test")
    _tiny_models(tmp_path)
    img = cv2.QRCodeEncoder.create().encode("http://10.0.0.5/login@x?a=1&b=2")
    img = cv2.resize(img, None, fx=10, fy=10, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 60, 60, 60, 60, cv2.BORDER_CONSTANT, value=255)
    png = cv2.imencode(".png", img)[1].tobytes()
    h = headers(client)
    r = client.post("/api/v1/scan/qr", headers=h, data={"image": (io.BytesIO(png), "qr.png")},
                    content_type="multipart/form-data")
    body = r.get_json()
    assert r.status_code == 200 and body["type"] == "url" and body["decoded_content"].startswith("http://10.0.0.5")
    junk = client.post("/api/v1/scan/qr", headers=h, data={"image": (io.BytesIO(b"not an image"), "x.png")},
                       content_type="multipart/form-data")
    assert junk.status_code == 400



def test_exact_https_allowlist_accepts_controlled_safe_test_url(app):
    with app.app_context():
        app.config["TRUSTED_URL_DOMAINS"] = ["secure-bank.test"]
        result = phishing.predict_url("https://secure-bank.test/transaction/verify")
        assert result["verdict"] == "SAFE"
        assert result["model_name"] == "trusted-domain-allowlist"
        # HTTP is not eligible for this HTTPS-only trust exception.
        with pytest.raises(ModelUnavailable):
            phishing.predict_url("http://secure-bank.test/transaction/verify")
        # A lookalike hostname does not inherit trust from the exact allowed host.
        with pytest.raises(ModelUnavailable):
            phishing.predict_url("https://secure-bank-login.test/urgent-transaction-verify")

def test_url_verdict_comes_from_model_not_keyword_heuristics(client, app, tmp_path):
    fixed_model = DummyClassifier(strategy="prior").fit(["sample"] * 10, [0] * 9 + [1])
    joblib.dump({"model": fixed_model, "version": "model-only-test", "model_name": "fixed-test",
                 "feature_type": "raw_url_char_ngrams_v1", "threshold": 0.75,
                 "suspicious_threshold": 0.45}, tmp_path / "url_model.joblib")
    with app.app_context():
        app.config["MODEL_DIR"] = str(tmp_path)
        result = phishing.predict_url("http://ordinary.example/urgent-login-verify")
        assert result["verdict"] == "SAFE"
        assert result["phishing_probability"] == 0.1
        assert result["model_feature_type"] == "raw_url_character_ngrams"

def test_model_status_reports_not_trained_then_trained(client, app, tmp_path):
    h = headers(client)
    before = client.get("/api/v1/models/status", headers=h).get_json()
    assert before["url"]["trained"] is False and before["message"]["trained"] is False
    _tiny_models(tmp_path)
    after = client.get("/api/v1/models/status", headers=h).get_json()
    assert after["url"]["trained"] is True and after["message"]["trained"] is True
