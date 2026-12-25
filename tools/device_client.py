"""Simulated customer device for QuantumShield.

The ML-DSA-65 PRIVATE key is created and kept HERE, on the device side. The server only ever receives the
public key and signatures. (This demo stores the key in a local JSON file; a real mobile app would use the
platform keystore / secure hardware, which is a documented limitation.)

Commands:
  python tools/device_client.py keygen
  python tools/device_client.py register --username alice --name "My laptop"
  python tools/device_client.py agent      (lets the web page ask you to sign; you confirm in this terminal)
  python tools/device_client.py sign --payload "<canonical_payload from the web page>"
  python tools/device_client.py transfer --username alice --from-account-id 1 --to QS1234567890 --amount 100.00
"""
import argparse
import base64
import getpass
import json
import os
import sys
import uuid

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import pqc  # noqa: E402

KEY_FILE = "device_key.json"


def load_key():
    if not os.path.exists(KEY_FILE):
        sys.exit("No device key found. Run: python tools/device_client.py keygen")
    return json.load(open(KEY_FILE))


def save_key(k):
    json.dump(k, open(KEY_FILE, "w"))


def get_code(base, challenge):
    """Dev inbox mode: the 'message' is fetched automatically. Real delivery: type the code you received."""
    if challenge.get("channel") == "dev_inbox":
        r = requests.get(f"{base}/api/v1/dev/inbox/{challenge['challenge_id']}")
        if r.status_code == 200:
            print("(simulated inbox, DEV ONLY) code:", r.json()["code"])
            return r.json()["code"]
    return input(f"One-time code (valid {challenge['expires_in_seconds']} seconds): ").strip()


def login(base, username):
    r = requests.post(f"{base}/api/v1/auth/login", json={"username": username, "password": getpass.getpass("Password: ")})
    data = r.json()
    if r.status_code != 200:
        sys.exit(f"Login failed: {data}")
    if data.get("status") == "mfa_required":
        v = requests.post(f"{base}/api/v1/auth/login/verify",
                          json={"challenge_id": data["challenge_id"], "code": get_code(base, data)})
        data = v.json()
        if v.status_code != 200:
            sys.exit(f"Second factor failed: {data}")
    if data.get("status") == "held":
        sys.exit("Your account is on hold. Unlock it in the web page with your biometric.")
    return {"Authorization": "Bearer " + data["token"]}


def cmd_keygen(a):
    if os.path.exists(KEY_FILE):
        sys.exit(f"{KEY_FILE} already exists; refusing to overwrite it.")
    pk, sk = pqc.generate_signing_keypair()
    save_key({"public_key": base64.b64encode(pk).decode(), "secret_key": base64.b64encode(sk).decode(),
              "device_id": None})
    print(f"Created {KEY_FILE}. Keep this file private and never share or commit it.")


def cmd_register(a):
    k = load_key()
    h = login(a.base, a.username)
    me = requests.get(f"{a.base}/api/v1/me", headers=h).json()
    sk = base64.b64decode(k["secret_key"])
    proof = pqc.sign(sk, pqc.registration_message(me["id"], a.name))
    r = requests.post(f"{a.base}/api/v1/devices", headers=h,
                      json={"name": a.name, "public_key": k["public_key"], "proof": base64.b64encode(proof).decode()})
    print(r.status_code, r.json())
    if r.status_code == 201:
        k["device_id"] = r.json()["id"]
        save_key(k)


def cmd_sign(a):
    k = load_key()
    sig = pqc.sign(base64.b64decode(k["secret_key"]), a.payload.encode())
    print("device_id:", k["device_id"])
    print("signature:", base64.b64encode(sig).decode())


def cmd_transfer(a):
    k = load_key()
    h = login(a.base, a.username)
    accts = requests.get(f"{a.base}/api/v1/accounts", headers=h).json()
    mine = next((x for x in accts if x["id"] == a.from_account_id), None)
    if not mine:
        sys.exit("That is not one of your accounts.")
    r = requests.post(f"{a.base}/api/v1/transfers/prepare", headers=h, json={
        "from_account_id": a.from_account_id, "to_account_number": a.to, "amount": a.amount,
        "idempotency_key": str(uuid.uuid4())})
    if r.status_code != 201:
        sys.exit(f"Prepare failed: {r.json()}")
    data = r.json()
    payload = json.loads(data["canonical_payload"].split("|", 1)[1])
    # The device checks that what it is about to sign is exactly what the customer asked for.
    expected = {"from": mine["account_number"], "to": a.to, "amount": f"{float(a.amount):.2f}"}
    if any(payload[f] != v for f, v in expected.items()):
        sys.exit(f"REFUSING TO SIGN: server payload {payload} does not match your request {expected}")
    sig = pqc.sign(base64.b64decode(k["secret_key"]), data["canonical_payload"].encode())
    tx_id = data["transaction"]["id"]
    o = requests.post(f"{a.base}/api/v1/transfers/{tx_id}/otp", headers=h)  # request the code AFTER signing: it expires fast
    if o.status_code != 201:
        sys.exit(f"Could not request a code: {o.json()}")
    challenge = o.json()
    r = requests.post(f"{a.base}/api/v1/transfers/{tx_id}/submit", headers=h, json={
        "device_id": k["device_id"], "signature": base64.b64encode(sig).decode(),
        "otp_challenge_id": challenge["challenge_id"], "otp_code": get_code(a.base, challenge)})
    print(r.status_code, json.dumps(r.json(), indent=2))


ALLOWED_ORIGINS = {"http://localhost:5000", "http://127.0.0.1:5000"}


def cmd_agent(a):
    """Local signing agent: lets the web page ask THIS process to sign, after you confirm in this terminal."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    k = load_key()
    if not k.get("device_id"):
        sys.exit("Register this device first: python tools/device_client.py register ...")
    sk = base64.b64decode(k["secret_key"])

    class Agent(BaseHTTPRequestHandler):
        def _send(self, code, obj=None):
            origin = self.headers.get("Origin")
            self.send_response(code)
            if origin in ALLOWED_ORIGINS:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if obj is not None:
                self.wfile.write(json.dumps(obj).encode())

        def _origin_ok(self):
            return self.headers.get("Origin") in ALLOWED_ORIGINS  # blocks curl and other websites

        def do_OPTIONS(self):
            self._send(204 if self._origin_ok() else 403)

        def do_GET(self):
            if self.path == "/status" and self._origin_ok():
                return self._send(200, {"ready": True, "device_id": k["device_id"]})
            self._send(403, {"error": "forbidden"})

        def do_POST(self):
            if self.path != "/sign" or not self._origin_ok():
                return self._send(403, {"error": "forbidden"})
            try:
                payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))["payload"]
                details = json.loads(payload.split("|", 1)[1])
                assert payload.startswith("QS-TX-v1|")
            except Exception:
                return self._send(400, {"error": "bad payload"})
            print("\n=== The web page asks you to SIGN this transfer ===")
            for field in ("from", "to", "amount", "currency", "expires_at", "tx_id"):
                print(f"  {field:10s}: {details.get(field)}")
            if input("Sign it with your post-quantum key? [y/N] ").strip().lower() != "y":
                return self._send(403, {"error": "declined"})
            sig = pqc.sign(sk, payload.encode())
            print("signed.")
            self._send(200, {"device_id": k["device_id"], "signature": base64.b64encode(sig).decode()})

        def log_message(self, *args):
            pass  # no request logging: payloads and signatures stay out of logs

    print("Signing agent running on http://127.0.0.1:8765  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 8765), Agent).serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5000")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").set_defaults(fn=cmd_keygen)
    p = sub.add_parser("register"); p.add_argument("--username", required=True); p.add_argument("--name", required=True)
    p.set_defaults(fn=cmd_register)
    sub.add_parser("agent").set_defaults(fn=cmd_agent)
    p = sub.add_parser("sign"); p.add_argument("--payload", required=True); p.set_defaults(fn=cmd_sign)
    p = sub.add_parser("transfer"); p.add_argument("--username", required=True)
    p.add_argument("--from-account-id", type=int, required=True); p.add_argument("--to", required=True)
    p.add_argument("--amount", required=True); p.set_defaults(fn=cmd_transfer)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
