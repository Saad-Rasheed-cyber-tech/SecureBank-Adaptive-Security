"use strict";

/* ---------------------------------------------------------------- helpers */
const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el[k] = v;
    else if (v !== false && v !== null && v !== undefined) el.setAttribute(k, v === true ? "" : v);
  }
  kids.flat().forEach((c) => {
    if (c !== null && c !== undefined && c !== false) {
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
  });
  return el;
}

const S = {
  token: sessionStorage.getItem("qs_token"),
  csrf: sessionStorage.getItem("qs_csrf"),
  me: null,
  view: "dashboard",
  preselectTo: null,
};

function getCookie(name) {
  const m = document.cookie.match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
  return m ? decodeURIComponent(m[1]) : null;
}

function toast(msg, kind = "info") {
  const t = h("div", { class: "toast " + kind, role: "status" }, msg);
  $("toasts").append(t);
  if (typeof playBankTone === "function") playBankTone(kind === "bad" ? "warning" : kind === "ok" ? "success" : "notice");
  setTimeout(() => t.remove(), 5000);
}

async function api(path, method = "GET", data = null, isForm = false, token = S.token) {
  const headers = {};
  if (token) headers["Authorization"] = "Bearer " + token;
  const csrf = getCookie("qs_csrf") || S.csrf;
  if (csrf && ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase())) {
    headers["X-CSRF-Token"] = csrf;
  }
  let body;
  if (data && !isForm) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(data);
  }
  if (data && isForm) body = data;
  const r = await fetch("/api/v1" + path, { method, headers, body, credentials: "same-origin" });
  const json = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error((json.error && json.error.message) || ("Request failed (" + r.status + ")"));
    e.code = json.error && json.error.code;
    e.status = r.status;
    throw e;
  }
  return json;
}

const badge = (text, kind) => h("span", { class: "badge " + (kind || "") }, text);
const statusKind = (s) => ({
  COMPLETED: "ok", verified: "ok", active: "ok", ACTIVE: "ok", LOW: "ok", SUCCESS: "ok", PASSKEY_SUCCESS: "ok",
  APPROVED: "ok", RESOLVED: "ok", SAFE: "ok",
  PENDING_SIGNATURE: "warn", PENDING_REVIEW: "warn", unverified: "warn", MEDIUM: "warn", SUSPICIOUS: "warn",
  FROZEN: "warn", REVERSED: "warn", RESTRICTED: "warn", IN_PROGRESS: "info", OPEN: "info", APPEALED: "warn",
  FAILED: "bad", EXPIRED: "bad", revoked: "bad", HELD: "bad", BLOCKED: "bad", HIGH: "bad", CRITICAL: "bad",
  PHISHING: "bad", DEACTIVATED: "bad", REJECTED: "bad",
}[s] || "");

const fmtDate = (s) => (s || "").slice(0, 19).replace("T", " ");
const fmtPKR = (v) => "PKR " + Number(v || 0).toLocaleString("en-PK", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

function passwordInput(placeholder, autocomplete = "current-password") {
  const inp = h("input", { type: "password", placeholder, autocomplete });
  const btn = h("button", {
    type: "button",
    class: "pw-toggle",
    onclick: () => {
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    },
  }, "Show");
  return { wrap: h("div", { class: "pw-wrap" }, inp, btn), input: inp };
}

function table(headers, rows, onRowClick = null) {
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.length ? rows.map((r, idx) => h("tr", {
      class: onRowClick ? "clickable" : "",
      onclick: onRowClick ? () => onRowClick(idx) : null,
    }, r.map((c) => h("td", {}, c)))) : [h("tr", {}, h("td", { colspan: headers.length, class: "muted" }, "No records found."))])));
}

function showModal(title, contentEl) {
  const root = $("modalRoot");
  root.textContent = "";
  const close = () => root.classList.add("hidden");
  const card = h("div", { class: "modal-card" },
    h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
      h("h2", { style: "margin:0" }, title),
      h("button", { class: "btn sec small fit", onclick: close }, "Close")),
    contentEl);
  root.onclick = (e) => { if (e.target === root) close(); };
  root.append(card);
  root.classList.remove("hidden");
  return close;
}

function guarded(fn) {
  return async (ev) => {
    const btn = ev && ev.currentTarget;
    if (btn) btn.disabled = true;
    try { await fn(ev); }
    catch (e) {
      if (e.status === 423 || e.code === "account_held") { toast(e.message, "bad"); logoutLocal(); }
      else if (e.status === 401 && /session|credentials/i.test(e.message) && S.token) { toast("Your session expired. Please sign in again.", "bad"); logoutLocal(); }
      else toast(e.message, "bad");
    } finally { if (btn) btn.disabled = false; }
  };
}

/* ---------------------------------------------------------------- WebAuthn / Passkeys */
const b64uToBuf = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function webAuthnSupported() {
  return Boolean(window.PublicKeyCredential) && (location.hostname === "localhost" || location.protocol === "https:");
}

function needWebAuthn() {
  if (!window.PublicKeyCredential) throw new Error("This browser does not support passkey/biometric authentication.");
  if (location.hostname !== "localhost" && location.protocol !== "https:") {
    throw new Error("Biometric passkeys require http://localhost:5000 (not 127.0.0.1) or HTTPS.");
  }
}

async function enrollBiometric(label, password, token = S.token) {
  needWebAuthn();
  const o = await api("/webauthn/register/options", "POST", { password }, false, token);
  const cred = await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: b64uToBuf(o.challenge),
      user: { ...o.user, id: b64uToBuf(o.user.id) },
      excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
    },
  });
  const r = cred.response;
  await api("/webauthn/register/verify", "POST", {
    label,
    credential: {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64u(r.clientDataJSON),
        attestationObject: bufToB64u(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [],
      },
      clientExtensionResults: {},
    },
  }, false, token);
}

async function getAssertionCredential(o) {
  needWebAuthn();
  const cred = await navigator.credentials.get({
    publicKey: {
      ...o,
      challenge: b64uToBuf(o.challenge),
      allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
    },
  });
  const r = cred.response;
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufToB64u(r.authenticatorData),
      clientDataJSON: bufToB64u(r.clientDataJSON),
      signature: bufToB64u(r.signature),
      userHandle: r.userHandle ? bufToB64u(r.userHandle) : null,
    },
    clientExtensionResults: {},
  };
}

async function unlockWithBiometric(token) {
  const o = await api("/unlock/options", "POST", {}, false, token);
  const credential = await getAssertionCredential(o);
  return api("/unlock/verify", "POST", { credential }, false, token);
}

/* ---------------------------------------------------------------- per-session transaction signing */
function keyStore(mode, run) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("securebank", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const req = run(tx.objectStore("keys"));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
    };
  });
}

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
let pendingKey = null;

function signingKey() {
  if (!pendingKey) {
    pendingKey = (async () => {
      const info = await api("/security/session-key");
      if (info.registered) {
        const saved = await keyStore("readonly", (s) => s.get(info.session_id));
        if (!saved) throw new Error("Signing key missing. Sign out and sign in again.");
        return saved;
      }
      const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
      await keyStore("readwrite", (s) => s.put(pair.privateKey, info.session_id));
      await api("/security/session-key", "POST", { public_key: toB64(await crypto.subtle.exportKey("spki", pair.publicKey)) });
      return pair.privateKey;
    })().finally(() => { pendingKey = null; });
  }
  return pendingKey;
}

/* Signs exactly what was reviewed; refuses if the server payload shows another amount or account. */
async function signTransfer(prep, typedAmount) {
  const payload = prep.canonical_payload;
  const data = JSON.parse(payload.slice(payload.indexOf("|") + 1));
  if (Number(data.amount) !== Number(typedAmount) || data.to !== prep.transaction.to_account) {
    throw new Error("Transfer details do not match what you entered. Transfer stopped.");
  }
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await signingKey(), new TextEncoder().encode(payload));
  return toB64(sig);
}

/* ---------------------------------------------------------------- OTP verification component */
function otpPanel({ challenge, onSubmit, onResend, submitLabel }) {
  const input = h("input", {
    class: "otp-input",
    inputmode: "numeric",
    autocomplete: "one-time-code",
    maxlength: "6",
    placeholder: "••••••",
    "aria-label": "Verification code",
  });
  const fill = h("i", {});
  const bar = h("div", { class: "bar" }, fill);
  const left = h("small", {}, "");
  const info = h("div", {});
  const attempts = h("small", { class: "muted" }, "You have up to 3 incorrect-code attempts. The third failure places the account on security hold.");
  const btn = h("button", { class: "btn" }, submitLabel || "Verify Code");
  const resend = h("button", { class: "btn sec hidden" }, "Resend Code");
  const dev = h("div", { class: "devbox hidden" });
  const root = h("div", {}, info, attempts, input, bar, left, h("div", {}, btn, resend), dev);

  const ttl = Math.max(1, Number(challenge.expires_in_seconds) || 15);
  const started = performance.now();
  let expired = false;
  let submitting = false;
  let resending = false;

  info.append(h("p", { class: "muted" },
    challenge.channel === "smtp"
      ? `A 6-digit verification code was sent to your registered email. Valid for ${ttl} seconds.`
      : challenge.channel === "sms"
        ? `A 6-digit verification code was sent to your registered mobile number. Valid for ${ttl} seconds.`
        : `Enter the 6-digit single-use verification code (valid for ${ttl} seconds).`));

  if (challenge.channel === "dev_inbox") {
    api("/dev/inbox/" + challenge.challenge_id).then((m) => {
      if (!root.isConnected || expired) return;
      dev.classList.remove("hidden");
      dev.append(
        h("div", {}, "Development Mode — Simulated Code Delivery (no external SMS/email provider configured):"),
        h("strong", { class: "code" }, m.code), " ",
        h("button", { class: "btn small sec", onclick: () => {
          if (expired) return;
          input.value = m.code;
          input.focus();
        } }, "Fill Code"),
      );
    }).catch(() => {});
  }

  const timer = setInterval(() => {
    if (!root.isConnected) return clearInterval(timer);
    const rem = Math.max(ttl - (performance.now() - started) / 1000, 0);
    fill.style.width = (100 * rem / ttl) + "%";
    bar.className = "bar" + (rem < 5 ? " low" : "");
    left.textContent = rem > 0 ? `Code expires in ${rem.toFixed(1)}s` : "Verification code expired — request a new code.";
    if (rem <= 0 && !expired) {
      expired = true;
      input.disabled = true;
      btn.disabled = true;
      left.style.color = "var(--bad)";
      resend.classList.remove("hidden");
      clearInterval(timer);
    }
  }, 100);

  // Prevent double submissions and never let the generic handler re-enable an expired button.
  btn.onclick = async () => {
    if (expired || submitting || btn.disabled) return;
    submitting = true;
    btn.disabled = true;
    try {
      await onSubmit(input.value.trim());
    } catch (e) {
      if (e.status === 423 || e.code === "account_held") {
        toast(e.message, "bad");
        logoutLocal();
      } else if (e.status === 401 && /session|credentials/i.test(e.message) && S.token) {
        toast("Your session expired. Please sign in again.", "bad");
        logoutLocal();
      } else {
        toast(e.message, "bad");
      }
    } finally {
      submitting = false;
      btn.disabled = expired;
    }
  };
  resend.onclick = async () => {
    if (resending) return;
    resending = true;
    resend.disabled = true;
    try {
      clearInterval(timer);
      await onResend();
    } catch (e) {
      toast(e.message, "bad");
      resend.disabled = false;
      resending = false;
    }
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !btn.disabled) btn.click(); });
  setTimeout(() => { if (!expired && input.isConnected) input.focus(); }, 50);
  return root;
}

/* ---------------------------------------------------------------- authentication screens */
function setSession(token, csrf, role) {
  S.token = token;
  S.csrf = csrf || "";
  sessionStorage.setItem("qs_token", token);
  if (csrf) sessionStorage.setItem("qs_csrf", csrf);
  sessionStorage.setItem("qs_role", role || "");
  boot();
}

function logoutLocal() {
  closeCelebration();
  S.token = null;
  S.csrf = null;
  S.me = null;
  sessionStorage.clear();
  boot();
}

function authLayout(title, subtitle, ...kids) {
  const a = $("auth");
  a.textContent = "";
  a.append(
    h("div", { class: "hero" },
      h("div", {},
        h("div", { class: "brand-row" },
          h("div", { class: "logo-mark" }, "SB"),
          h("div", {}, h("strong", { style: "font-size:1.1rem" }, "Secure Bank"), h("div", { style: "font-size:.8rem;color:#ffd9dc" }, "Digital Banking"))),
        h("h2", {}, "Modern digital banking built around your security"),
        h("p", { class: "hero-lead" }, "Manage accounts, instant fund transfers, debit cards, utility bills, and real-time account protection from one unified banking portal."),
        h("ul", { class: "hero-list" },
          h("li", {}, "Username-protected sign-in with multi-factor verification"),
          h("li", {}, "Biometric & passkey support (Windows Hello, Face ID, Touch ID)"),
          h("li", {}, "Instant PKR transfers with verified beneficiaries & downloadable receipts"),
          h("li", {}, "Built-in link, SMS & QR code safety protection"))),
      h("div", { class: "hero-foot" }, "Secure Bank Customer Portal \u2022 Always verify you are on the official banking address before signing in.")),
    h("div", { class: "auth-panel" },
      h("div", { class: "auth-card" },
        h("div", { class: "brand-row" },
          h("div", { class: "logo-mark" }, "SB"),
          h("div", {}, h("strong", {}, "Secure Bank"), h("div", { class: "muted", style: "font-size:.8rem" }, subtitle))),
        h("h2", {}, title),
        ...kids)));
}

function showLogin(mode = "login") {
  const tabs = h("div", { class: "tabs" },
    h("button", { class: mode === "login" ? "active" : "", onclick: () => showLogin("login") }, "Sign In"),
    h("button", { class: mode === "register" ? "active" : "", onclick: () => showLogin("register") }, "Open Account"),
    h("button", { class: mode === "forgot" ? "active" : "", onclick: () => showLogin("forgot") }, "Reset Password"));

  if (mode === "forgot") {
    const uname = h("input", { placeholder: "Enter your username", autocomplete: "username" });
    const stage = h("div", {});
    const sendBtn = h("button", { class: "btn full" }, "Send Verification Code");
    sendBtn.onclick = guarded(async () => {
      const r = await api("/auth/forgot-password/request", "POST", { username: uname.value });
      if (r.status !== "otp_required") {
        stage.textContent = "";
        stage.append(h("div", { class: "msg info" }, r.message));
        return;
      }
      const newPw = passwordInput("New password (12+ characters)", "new-password");
      stage.textContent = "";
      stage.append(
        h("label", {}, "New Password"), newPw.wrap,
        otpPanel({
          challenge: r,
          submitLabel: "Reset Password",
          onResend: async () => sendBtn.click(),
          onSubmit: async (code) => {
            await api("/auth/forgot-password/confirm", "POST", {
              challenge_id: r.challenge_id, code, new_password: newPw.input.value,
            });
            toast("Password reset successfully. Please sign in.", "ok");
            showLogin("login");
          },
        }));
    });
    return authLayout("Account Recovery", "Reset your banking password", tabs,
      h("label", {}, "Username"), uname, sendBtn, stage);
  }

  const username = h("input", { placeholder: "Username (e.g. ali.khan)", autocomplete: "username" });
  const email = h("input", { type: "email", placeholder: "Email address", autocomplete: "email", class: mode === "login" ? "hidden" : "" });
  const name = h("input", { placeholder: "Full legal name", class: mode === "login" ? "hidden" : "" });
  const phone = h("input", { placeholder: "Mobile number (optional, e.g. +923001234567)", class: mode === "login" ? "hidden" : "" });
  const pw = passwordInput("Password", mode === "login" ? "current-password" : "new-password");
  const remember = h("input", { type: "checkbox" });
  const rememberRow = mode === "login"
    ? h("label", { class: "check-row" }, remember, "Remember this trusted device for 30 days")
    : null;

  const go = h("button", { class: "btn full" }, mode === "login" ? "Sign In" : "Create Digital Banking Profile");
  go.onclick = guarded(async () => {
    if (mode === "register") {
      await api("/auth/register", "POST", {
        username: username.value,
        email: email.value,
        full_name: name.value,
        phone: phone.value || null,
        password: pw.input.value,
      });
      toast("Profile created! Signing you in...", "ok");
    }
    await passwordStep(username.value, pw.input.value, remember.checked);
  });
  pw.input.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });

  const passkeyBtn = mode === "login" ? h("button", {
    class: "btn sec full",
    onclick: guarded(async () => {
      if (!webAuthnSupported()) {
        throw new Error("Biometric passkey sign-in requires http://localhost:5000 (or HTTPS) in a WebAuthn-capable browser. Use your username & password instead.");
      }
      const opts = await api("/auth/passkey/options", "POST", username.value.trim() ? { username: username.value.trim() } : {});
      const credential = await getAssertionCredential(opts);
      const r = await api("/auth/passkey/verify", "POST", {
        challenge_id: opts.challenge_id, credential, remember_device: remember.checked,
      });
      if (r.status === "held") return showHeld(r);
      if (r.device_approval_required) toast(r.message, "warn");
      setSession(r.token, r.csrf_token, r.role);
    }),
  }, "Sign in with Biometric / Passkey") : null;

  const demo = h("div", {});
  if (mode === "login") {
    api("/demo-accounts").then((list) => {
      if (!list.length) return;
      demo.append(h("div", { class: "devbox" },
        h("strong", {}, "Demo accounts (test money)"),
        list.map((d) => h("div", { class: "demo-row" },
          h("div", {}, h("b", {}, d.username), h("div", {}, d.about), d.account ? h("div", {}, `${d.name}: ${d.account}`) : null),
          h("button", { class: "btn small", type: "button", onclick: () => { username.value = d.username; pw.input.value = d.password; go.focus(); } }, "Use")))));
    }).catch(() => {});
  }

  return authLayout(
    mode === "login" ? "Sign in to Digital Banking" : "Open Your Banking Profile",
    "Use your banking username to sign in",
    tabs,
    h("label", {}, "Username"), username,
    mode === "register" ? h("div", {}, h("label", {}, "Full Name"), name, h("label", {}, "Email Address"), email, h("label", {}, "Mobile Number"), phone) : null,
    h("label", {}, "Password"), pw.wrap,
    rememberRow,
    go,
    passkeyBtn,
    mode === "login" && !webAuthnSupported()
      ? h("div", { class: "msg info" }, "Biometric passkeys are unavailable on this address/browser. Sign in with your username, password, and one-time verification code.")
      : null,
    demo,
  );
}

async function passwordStep(username, password, rememberDevice = false) {
  const r = await api("/auth/login", "POST", { username, password, remember_device: rememberDevice });
  if (r.status === "ok") return setSession(r.token, r.csrf_token, r.role);
  if (r.status === "mfa_required") return showMfa(username, password, rememberDevice, r);
  if (r.status === "passkey_required") return showPasskeyStep(r, rememberDevice);
  if (r.status === "held") return showHeld(r);
}

function showPasskeyStep(challenge, rememberDevice) {
  const btn = h("button", { class: "btn full" }, "Verify with fingerprint, face or PIN");
  btn.onclick = guarded(async () => {
    const credential = await getAssertionCredential(challenge.options);
    const r = await api("/auth/passkey/second-factor", "POST", {
      challenge_id: challenge.challenge_id, credential, remember_device: rememberDevice,
    });
    if (r.device_approval_required) toast(r.message, "warn");
    setSession(r.token, r.csrf_token, r.role);
  });
  authLayout(
    "Confirm with your passkey",
    "Password accepted",
    h("p", { class: "muted" }, "No code is sent. Use this device's fingerprint, face or PIN."),
    btn,
    h("button", { class: "btn sec full", onclick: () => showLogin("login") }, "Back to Sign In"),
    h("small", {}, "Lost the passkey device? Use Reset Password to go back to one-time codes."),
  );
}

function showMfa(username, password, rememberDevice, challenge) {
  authLayout(
    "Verify Your Sign-In",
    "Two-step security verification",
    challenge.new_device_detected
      ? h("div", { class: "msg warn" }, "New device or browser detected. Complete verification to protect your account.")
      : null,
    otpPanel({
      challenge,
      submitLabel: "Verify & Sign In",
      onSubmit: async (code) => {
        try {
          const r = await api("/auth/login/verify", "POST", {
            challenge_id: challenge.challenge_id, code, remember_device: rememberDevice,
          });
          if (r.status === "passkey_required") return showPasskeyStep(r, rememberDevice);
          if (r.device_approval_required) toast(r.message, "warn");
          setSession(r.token, r.csrf_token, r.role);
        } catch (e) {
          if (e.status === 423) {
            toast(e.message, "bad");
            const r = await api("/auth/login", "POST", { username, password });
            if (r.status === "held") return showHeld(r);
          }
          throw e;
        }
      },
      onResend: async () => passwordStep(username, password, rememberDevice),
    }),
    h("button", { class: "btn sec", onclick: () => showLogin("login") }, "Back to Sign In"),
  );
}

function showHeld(info) {
  const unlock = h("button", { class: "btn full" }, "Unlock with Biometric / Passkey");
  unlock.onclick = guarded(async () => {
    await unlockWithBiometric(info.token);
    toast("Security hold lifted. Please sign in again.", "ok");
    showLogin("login");
  });
  authLayout(
    "Account Security Hold",
    "Immediate verification required",
    h("div", { class: "msg bad" }, info.message || "Your account was temporarily placed on hold after repeated failed verification attempts."),
    info.has_biometric
      ? unlock
      : h("div", { class: "msg warn" }, "No passkey is enrolled on this account. Please contact Secure Bank Support for identity verification."),
    h("button", { class: "btn sec", onclick: () => showLogin("login") }, "Back to Sign In"),
  );
}

/* ---------------------------------------------------------------- navigation & shell */
const NAV_GROUPS = [
  ["", [["dashboard", "Home", "home"], ["accounts", "Accounts", "wallet"]]],
  ["Money", [["transfer", "Send Money", "send"], ["beneficiaries", "Payees", "users"], ["history", "Transactions", "list"],
    ["cards", "Cards", "card"], ["bills", "Bill Payments", "bill"], ["topups", "Mobile Top-up", "phone"]]],
  ["Scam protection", [["linkcheck", "Verify Link", "link"], ["msgcheck", "Verify Message", "message"], ["qrcheck", "Verify QR", "qr"]]],
  ["Account", [["password", "Change Password", "lock"], ["passkey", "Passkey & Biometric", "finger"], ["security", "Security Center", "shield"],
    ["notifications", "Notifications", "bell"], ["profile", "Profile & Settings", "user"], ["support", "Help & Support", "help"]]],
];
const NAV = NAV_GROUPS.flatMap(([, items]) => items);
const TABS = [["dashboard", "Home", "home"], ["transfer", "Send", "send"], ["qrcheck", "Scan QR", "qr"], ["history", "History", "list"], ["password", "Password", "lock"]];
const STAFF_NAV = ["admin", "Fraud & Operations"];
const views = {};

async function boot() {
  if (!S.token && !getCookie("qs_csrf")) {
    $("shell").classList.add("hidden");
    $("auth").classList.remove("hidden");
    showLogin();
    return;
  }
  try {
    S.me = await api("/me");
  } catch (e) {
    S.token = null;
    sessionStorage.clear();
    $("shell").classList.add("hidden");
    $("auth").classList.remove("hidden");
    showLogin();
    return;
  }
  $("auth").classList.add("hidden");
  $("shell").classList.remove("hidden");
  renderNav();
  updateHeaderUser();
  signingKey().catch((e) => toast(e.message, "bad"));
  go(S.view in views ? S.view : "dashboard");
}

function updateHeaderUser() {
  $("who").textContent = S.me.full_name;
  $("whoRole").textContent = S.me.role === "customer" ? `@${S.me.username}` : S.me.role.replace("_", " ");
  $("avatar").textContent = (S.me.full_name || "U").trim().charAt(0).toUpperCase();
  const bb = $("bellBadge");
  if (S.me.unread_notifications > 0) {
    bb.textContent = S.me.unread_notifications;
    bb.classList.remove("hidden");
  } else {
    bb.classList.add("hidden");
  }
}

function navButton(k, label, ic, extra) {
  return h("button", { "data-view": k, onclick: () => { $("sidebar").classList.remove("open"); go(k); } },
    icon(ic), h("span", {}, label), extra);
}

function renderNav() {
  const nav = $("nav");
  nav.textContent = "";
  NAV_GROUPS.forEach(([group, items]) => {
    if (group) nav.append(h("div", { class: "nav-group" }, group));
    items.forEach(([k, label, ic]) => {
      const extra = k === "notifications" && S.me.unread_notifications > 0
        ? badge(S.me.unread_notifications, "bad")
        : k === "security" && S.me.open_alerts > 0 ? badge(S.me.open_alerts, "warn") : null;
      nav.append(navButton(k, label, ic, extra));
    });
  });
  if (S.me.role !== "customer") {
    nav.append(h("div", { class: "nav-sep" }));
    nav.append(navButton(STAFF_NAV[0], STAFF_NAV[1], "shield", badge("Staff", "info")));
  }
  $("tabbar").textContent = "";
  TABS.forEach(([k, label, ic]) => $("tabbar").append(navButton(k, label, ic)));
}

async function go(name) {
  S.view = name;
  document.querySelectorAll("#nav button, #tabbar button").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  const titleMap = Object.fromEntries([...NAV, STAFF_NAV]);
  $("title").textContent = titleMap[name] || "Dashboard";
  $("subtitle").textContent = S.me.status === "RESTRICTED"
    ? "Account outgoing activity restricted — review Security Center"
    : `Signed in as @${S.me.username}`;

  const v = $("view");
  v.textContent = "";
  v.append(h("div", { class: "loader", role: "status", "aria-label": "Loading" }));
  try {
    const el = await views[name]();
    v.textContent = "";
    v.append(el);
    replay(v, "view-in");
    window.scrollTo(0, 0);
    S.me = await api("/me").catch(() => S.me);
    updateHeaderUser();
  } catch (e) {
    v.textContent = "";
    v.append(h("div", { class: "msg bad" }, e.message));
    if (e.status === 401 || e.status === 423) logoutLocal();
  }
}

$("btnMenu").onclick = () => $("sidebar").classList.toggle("open");
$("btnBell").onclick = () => go("notifications");
$("btnLogout").onclick = guarded(async () => {
  try { await api("/auth/logout", "POST"); } catch (e) { /* ignore */ }
  logoutLocal();
});

/* ---------------------------------------------------------------- Dashboard */
function chart(series) {
  const W = 720, H = 210, pad = 28, ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.style.width = "100%";
  const max = Math.max(1, ...series.flatMap((p) => [parseFloat(p.in), parseFloat(p.out)]));
  const bw = (W - 2 * pad) / Math.max(1, series.length);
  series.forEach((p, i) => {
    [[p.in, "#0f766e", 0, "Inflow"], [p.out, "#c1121f", 1, "Outflow"]].forEach(([v, color, k, lbl]) => {
      const hh = (parseFloat(v) / max) * (H - 2 * pad);
      const r = document.createElementNS(ns, "rect");
      r.setAttribute("x", pad + i * bw + k * bw / 2.2);
      r.setAttribute("y", H - pad - hh);
      r.setAttribute("width", Math.max(bw / 2.5, 4));
      r.setAttribute("height", Math.max(hh, 0));
      r.setAttribute("fill", color);
      r.setAttribute("rx", 3);
      r.setAttribute("class", "grow");
      r.style.animationDelay = (i * 35) + "ms";
      const t = document.createElementNS(ns, "title");
      t.textContent = `${p.date}: ${lbl} PKR ${v}`;
      r.append(t);
      svg.append(r);
    });
    if (i % 2 === 0) {
      const tx = document.createElementNS(ns, "text");
      tx.setAttribute("x", pad + i * bw);
      tx.setAttribute("y", H - 8);
      tx.setAttribute("font-size", "9");
      tx.setAttribute("fill", "#64748b");
      tx.textContent = p.date.slice(5);
      svg.append(tx);
    }
  });
  return svg;
}

const kpi = (label, value) => h("div", { class: "card kpi" }, h("div", { class: "l" }, label), h("div", { class: "v" }, value));

views.dashboard = async () => {
  const [d, accts, txs, bens, cards, alerts] = await Promise.all([
    api("/dashboard"), api("/accounts"), api("/transactions?per_page=6"),
    api("/beneficiaries"), api("/cards"), api("/security/alerts"),
  ]);
  const openAlerts = alerts.filter((a) => !a.acknowledged);
  const verifiedBens = bens.filter((b) => b.status === "verified");

  const quickAmt = h("input", { placeholder: "Amount (PKR)", inputmode: "decimal" });
  const quickBen = h("select", {}, verifiedBens.map((b) => h("option", { value: b.account_number }, `${b.name} (${b.account_number})`)));
  const quickGo = h("button", { class: "btn" }, "Continue to Transfer");
  quickGo.onclick = () => {
    S.preselectTo = quickBen.value || null;
    go("transfer");
  };

  return h("div", {},
    balanceHero(S.me.full_name, d.available_balance, fmtPKR),
    h("div", { class: "tiles" }, [
      ["transfer", "Send Money", "send"], ["bills", "Pay Bills", "bill"], ["topups", "Top-up", "phone"], ["cards", "Cards", "card"],
      ["linkcheck", "Verify Link", "link"], ["msgcheck", "Verify Message", "message"], ["qrcheck", "Verify QR", "qr"], ["password", "Password", "lock"],
    ].map(([k, label, ic]) => h("button", { class: "tile", onclick: () => go(k) }, h("span", {}, icon(ic)), label))),

    openAlerts.length ? h("div", { class: "msg warn" },
      h("strong", {}, `Security Notice (${openAlerts.length}): `),
      openAlerts[0].title + " — " + openAlerts[0].message, " ",
      h("button", { class: "btn small sec", onclick: () => go("security") }, "Review in Security Center")) : null,

    h("div", { class: "grid g3" },
      kpi("Total Balance", fmtPKR(d.total_balance)),
      kpi("Monthly Inflow", fmtPKR(d.monthly_inflow)),
      kpi("Monthly Spending", fmtPKR(d.monthly_outflow))),

    h("div", { class: "grid g2" },
      h("div", { class: "card" },
        h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:10px" },
          h("h2", { style: "margin:0" }, "My Accounts"),
          h("button", { class: "btn sec small fit", onclick: () => go("accounts") }, "Manage Accounts")),
        accts.length
          ? h("div", { class: "grid" }, accts.slice(0, 2).map((a) => h("div", { class: "acct-card" },
              h("div", { class: "t" }, `${a.account_type} Account`),
              h("div", { class: "n" }, a.masked_number),
              h("div", { class: "iban" }, `IBAN: ${a.iban || a.account_number}`),
              h("div", { class: "b" }, fmtPKR(a.balance)),
              h("div", { class: "avail" }, `Available: ${fmtPKR(a.available_balance)}`))))
          : h("div", { class: "msg info" }, "Open your first PKR digital account to start banking.",
              h("div", {}, h("button", {
                class: "btn small",
                onclick: guarded(async () => { await api("/accounts", "POST", { account_type: "Current" }); toast("Account opened.", "ok"); go("dashboard"); }),
              }, "Open Current Account")))),

      h("div", { class: "card" },
        h("h2", {}, "Quick Transfer & Beneficiaries"),
        accts.length && verifiedBens.length
          ? h("div", {},
              h("label", {}, "Recipient"), quickBen,
              h("label", {}, "Amount (optional preview)"), quickAmt,
              quickGo)
          : h("p", { class: "muted" }, "Add a verified beneficiary to enable one-click transfers."),
        verifiedBens.length ? h("div", { style: "margin-top:14px" },
          h("small", { class: "muted" }, "Saved Beneficiaries:"),
          h("div", { class: "quick-actions", style: "margin-top:6px" }, verifiedBens.slice(0, 4).map((b) =>
            h("button", { class: "chip-btn", onclick: () => { S.preselectTo = b.account_number; go("transfer"); } }, b.nickname || b.name)))) : null)),

    h("div", { class: "grid g2" },
      h("div", { class: "card" },
        h("h2", {}, "14-Day Cash Flow"),
        chart(d.series),
        h("small", {}, "Green: money received. Red: money sent.")),
      h("div", { class: "card" },
        h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
          h("h2", { style: "margin:0" }, "Cards Overview"),
          h("button", { class: "btn sec small fit", onclick: () => go("cards") }, "Manage Cards")),
        cards.length
          ? cards.slice(0, 2).map((c) => h("div", { class: "feed" }, h("li", {},
              h("div", {}, h("strong", {}, `${c.network} ${c.card_label}`), h("div", { class: "muted" }, `${c.masked_pan} \u2022 Exp ${c.expiry}`)),
              badge(c.status, statusKind(c.status)))))
          : h("p", { class: "muted" }, "No debit cards issued yet. Request an instant card in the Cards section."))),

    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:10px" },
        h("h2", { style: "margin:0" }, "Recent Transactions"),
        h("button", { class: "btn sec small fit", onclick: () => go("history") }, "View All")),
      table(["Date", "Reference", "Type", "From", "To", "Amount", "Status"],
        txs.map((t) => [fmtDate(t.created_at), t.reference, t.kind.replace("_", " "), t.from_account_masked,
          t.to_account_masked, fmtPKR(t.amount), badge(t.status, statusKind(t.status))]))),
  );
};

/* ---------------------------------------------------------------- Accounts & Statements */
views.accounts = async () => {
  const accts = await api("/accounts");
  const typeSel = h("select", {}, ["Current", "Savings", "Asaan Digital"].map((t) => h("option", { value: t }, t)));
  const openBtn = h("button", { class: "btn fit" }, "Open Account");
  openBtn.onclick = guarded(async () => {
    await api("/accounts", "POST", { account_type: typeSel.value });
    toast("New account opened.", "ok");
    go("accounts");
  });

  const reveal = {};
  const cardsBox = h("div", { class: "grid g2" });
  function renderAcctCards() {
    cardsBox.textContent = "";
    accts.forEach((a) => {
      const shown = Boolean(reveal[a.id]);
      const toggleBtn = h("button", {
        class: "btn small sec",
        style: "margin-top:10px",
        onclick: () => { reveal[a.id] = !shown; renderAcctCards(); },
      }, shown ? "Mask Number" : "Show Account Number");
      cardsBox.append(h("div", { class: "acct-card" },
        h("div", { class: "t" }, `${a.account_type} \u2022 ${a.status}`),
        h("div", { class: "n" }, shown ? a.account_number : a.masked_number),
        h("div", { class: "iban" }, `IBAN: ${a.iban || "-"}`),
        h("div", { class: "b" }, fmtPKR(a.balance)),
        h("div", { class: "avail" }, `Available: ${fmtPKR(a.available_balance)}  |  On Hold: ${fmtPKR(a.held_balance)}`),
        toggleBtn));
    });
  }
  renderAcctCards();

  const stOut = h("div", {});
  let stCard = null;
  if (accts.length) {
    const sel = h("select", {}, accts.map((a) => h("option", { value: a.id }, `${a.account_type} (${a.masked_number})`)));
    const from = h("input", { type: "date" });
    const to = h("input", { type: "date" });
    const qs = (extra) => `?from=${from.value}&to=${to.value}` + (extra || "");
    const show = h("button", { class: "btn fit" }, "View Statement");
    const dl = h("button", { class: "btn sec fit" }, "Download CSV");
    show.onclick = guarded(async () => {
      const st = await api(`/accounts/${sel.value}/statement` + qs());
      stOut.textContent = "";
      stOut.append(
        h("div", { class: "grid g3", style: "margin-top:14px" },
          kpi("Opening Balance", fmtPKR(st.opening_balance)),
          kpi("Closing Balance", fmtPKR(st.closing_balance)),
          kpi("Available Balance", fmtPKR(st.available_balance))),
        table(["Date", "Reference", "Description", "Debit", "Credit", "Balance"],
          st.rows.map((r) => [fmtDate(r.date), r.reference, r.description, r.debit, r.credit, r.balance])));
    });
    dl.onclick = guarded(async () => {
      const r = await fetch(`/api/v1/accounts/${sel.value}/statement` + qs("&format=csv"), {
        headers: S.token ? { Authorization: "Bearer " + S.token } : {},
        credentials: "same-origin",
      });
      if (!r.ok) throw new Error("Could not download the statement.");
      const a = h("a", { href: URL.createObjectURL(await r.blob()), download: "statement.csv" });
      document.body.append(a); a.click(); a.remove();
    });
    stCard = h("div", { class: "card" },
      h("h2", {}, "Account Statement"),
      h("div", { class: "row" },
        h("div", {}, h("label", {}, "Account"), sel),
        h("div", {}, h("label", {}, "From"), from),
        h("div", {}, h("label", {}, "To"), to),
        show, dl),
      stOut);
  }

  return h("div", {},
    h("div", { class: "card" },
      h("h2", {}, "Open a New Bank Account"),
      h("div", { class: "row" }, h("div", {}, h("label", {}, "Account Type"), typeSel), openBtn)),
    accts.length ? cardsBox : h("div", { class: "msg info" }, "You do not have an account yet."),
    stCard);
};

/* ---------------------------------------------------------------- Transfer Money */
views.transfer = async () => {
  const [accts, allBens] = await Promise.all([api("/accounts"), api("/beneficiaries")]);
  const bens = allBens.filter((b) => b.status === "verified");
  if (!accts.length) return h("div", { class: "msg warn" }, "Open an account first before making a transfer.");

  const root = h("div", {});
  const T = { step: 1 };
  const stepper = (step) => {
    const names = ["Transfer Details", "Summary & Risk Check", "Confirm with Code", "Receipt"];
    return h("div", { class: "stepper" }, names.map((n, i) =>
      h("div", { class: "step " + (i + 1 === step ? "on" : i + 1 < step ? "done" : "") }, h("b", {}, "Step " + (i + 1)), n)));
  };

  function step1() {
    const from = h("select", {}, accts.map((a) => h("option", { value: a.id },
      `${a.account_type} ${a.masked_number} \u2014 Avail: ${fmtPKR(a.available_balance)}`)));
    const toSel = h("select", {},
      [h("option", { value: "" }, "-- Select verified beneficiary --"),
        ...bens.map((b) => h("option", { value: b.account_number, selected: S.preselectTo === b.account_number },
          `${b.name} (${b.account_number})`))]);
    const manualAcct = h("input", { placeholder: "Or enter Account Number / IBAN (must be verified beneficiary)", value: S.preselectTo || "" });
    toSel.onchange = () => { if (toSel.value) manualAcct.value = toSel.value; };
    const amount = h("input", { placeholder: "Amount in PKR, e.g. 5000.00", inputmode: "decimal" });
    const note = h("input", { placeholder: "Payment description / purpose (optional)" });
    const go1 = h("button", { class: "btn" }, "Review Transfer");
    go1.onclick = guarded(async () => {
      const target = (manualAcct.value || toSel.value).trim();
      if (!target) throw new Error("Select a beneficiary or enter an account/IBAN.");
      const r = await api("/transfers/prepare", "POST", {
        from_account_id: parseInt(from.value, 10),
        to_account_number: target,
        amount: amount.value,
        note: note.value,
        idempotency_key: crypto.randomUUID(),
      });
      S.preselectTo = null;
      T.prep = r;
      T.tx = r.transaction;
      T.typedAmount = amount.value;
      T.step = 2;
      render();
    });

    root.append(h("div", { class: "card" },
      h("h2", {}, "Transfer Funds"),
      !bens.length ? h("div", { class: "msg warn" }, "Add a verified beneficiary on the Beneficiaries page before sending funds.") : null,
      h("label", {}, "From Account"), from,
      h("label", {}, "Beneficiary"), toSel,
      h("label", {}, "Recipient Account / IBAN"), manualAcct,
      h("div", { class: "grid g2" },
        h("div", {}, h("label", {}, "Amount (PKR)"), amount),
        h("div", {}, h("label", {}, "Description"), note)),
      go1));
  }

  function step2() {
    const tx = T.tx;
    const risk = T.prep.risk;
    const nextBtn = h("button", { class: "btn" }, "Proceed to Verification");
    const cancelBtn = h("button", { class: "btn sec" }, "Cancel Transfer");
    nextBtn.onclick = () => { T.step = 3; render(); };
    // Scam (APP fraud) check: shown when the risk engine flags the transfer.
    const checks = risk && risk.decision !== "ALLOW" ? [
      "Nobody on a call or chat is telling me to send this money.",
      "I am not sharing my screen or a verification code with anyone.",
      "I know this recipient, and this is not for a prize, job or quick-profit offer.",
    ].map((label) => ({ box: h("input", { type: "checkbox" }), label })) : [];
    checks.forEach((c) => {
      c.box.onchange = () => { nextBtn.disabled = !checks.every((x) => x.box.checked); };
    });
    nextBtn.disabled = checks.length > 0;
    cancelBtn.onclick = guarded(async () => {
      await api(`/transfers/${tx.id}/cancel`, "POST");
      toast("Transfer cancelled.", "info");
      go("transfer");
    });

    root.append(h("div", { class: "card" },
      h("h2", {}, "Confirm Transfer Summary"),
      risk && risk.decision !== "ALLOW"
        ? h("div", { class: "msg warn" },
            h("strong", {}, risk.decision === "HOLD_FOR_REVIEW" ? "This transfer will be held for checking" : "Extra verification needed"),
            h("ul", {}, risk.reasons.map((x) => h("li", {}, x))),
            risk.decision === "HOLD_FOR_REVIEW"
              ? "After you verify, the money is reserved but not sent until bank staff approve it."
              : "You will need your " + (risk.stepup_method === "passkey" ? "passkey" : "password") + " as well as the code.")
        : null,
      h("dl", { class: "kv" }, [
        ["Reference", tx.reference],
        ["From Account", tx.from_account_masked],
        ["Beneficiary", T.prep.beneficiary_name],
        ["To Account", tx.to_account_masked],
        ["Transfer Amount", fmtPKR(tx.amount)],
        ["Bank Charges", fmtPKR(tx.fee)],
        ["Total Debit", fmtPKR(tx.amount)],
        ["Description", tx.note || "-"],
      ].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      checks.map((c) => h("label", { class: "check-row" }, c.box, c.label)),
      h("div", { style: "margin-top:16px" }, nextBtn, cancelBtn)));
  }

  function step3() {
    const holder = h("div", {});
    const method = T.prep.risk.stepup_method;
    const pw = method === "password" ? passwordInput("Your sign-in password") : null;
    let proof = {};
    const send = async () => {
      if (method === "passkey") {
        const o = await api(`/transfers/${T.tx.id}/stepup-passkey`, "POST", {});
        proof = { passkey_challenge_id: o.challenge_id, passkey_credential: await getAssertionCredential(o) };
      }
      T.challenge = await api(`/transfers/${T.tx.id}/otp`, "POST", {});
      holder.textContent = "";
      holder.append(otpPanel({
        challenge: T.challenge,
        submitLabel: "Authorize & Send Money",
        onResend: send,
        onSubmit: async (code) => {
          if (pw) proof = { password: pw.input.value };
          T.result = await api(`/transfers/${T.tx.id}/submit`, "POST", {
            otp_challenge_id: T.challenge.challenge_id,
            otp_code: code,
            client_signature: await signTransfer(T.prep, T.typedAmount),
            ...proof,
          });
          T.step = 4;
          render();
          if (T.result.status === "COMPLETED") {
            celebrate("Money sent", fmtPKR(T.result.amount), `to ${T.prep.beneficiary_name}`, T.result.reference);
          }
        },
      }));
    };
    const ask = h("button", { class: "btn" }, method === "passkey" ? "Verify passkey and send code" : "Send One-Time Verification Code");
    ask.onclick = guarded(async () => {
      if (pw && !pw.input.value) throw new Error("Enter your password first.");
      await send();
      ask.classList.add("hidden");
    });
    root.append(h("div", { class: "card" },
      h("h2", {}, "Authorize Transaction"),
      h("p", { class: "muted" }, `Confirm your transfer of ${fmtPKR(T.tx.amount)} to ${T.prep.beneficiary_name}. The code expires in ${S.me.otp_ttl_seconds} seconds.`),
      pw ? h("div", {}, h("label", {}, "Extra verification: your password"), pw.wrap) : null,
      ask, holder));
  }

  function step4() {
    const r = T.result;
    const isHeld = r.status === "PENDING_REVIEW";
    const dlBtn = h("button", { class: "btn sec" }, "Download PDF Receipt");
    dlBtn.onclick = guarded(async () => {
      const resp = await fetch(`/api/v1/transactions/${r.id}/receipt.pdf`, {
        headers: S.token ? { Authorization: "Bearer " + S.token } : {},
        credentials: "same-origin",
      });
      if (!resp.ok) throw new Error("Receipt could not be downloaded.");
      const a = h("a", { href: URL.createObjectURL(await resp.blob()), download: `receipt-${r.reference}.pdf` });
      document.body.append(a); a.click(); a.remove();
    });

    root.append(h("div", { class: "card" },
      isHeld ? h("div", { class: "hourglass", "aria-hidden": "true" }, "⏳") : null,
      h("h2", {}, isHeld ? "Transfer Held for Security Review" : "Transfer Completed"),
      h("div", { class: "msg " + (isHeld ? "warn" : "ok") },
        isHeld
          ? "Your transfer has been placed on a temporary security review to protect your account. You can view status or submit an appeal in Security Center."
          : `PKR ${r.amount} has been transferred successfully.`),
      h("dl", { class: "kv" }, [
        ["Reference", r.reference],
        ["Status", r.status],
        ["From", r.from_account_masked],
        ["To", r.to_account_masked],
        ["Amount", fmtPKR(r.amount)],
        ["Date", fmtDate(r.completed_at || r.created_at)],
      ].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      h("div", { style: "margin-top:14px" }, dlBtn, h("button", { class: "btn", onclick: () => go("transfer") }, "Make Another Transfer"))));
  }

  function render() { root.textContent = ""; root.append(stepper(T.step)); [null, step1, step2, step3, step4][T.step](); }
  render();
  return root;
};

/* ---------------------------------------------------------------- Beneficiaries */
views.beneficiaries = async () => {
  const bens = await api("/beneficiaries");
  const num = h("input", { placeholder: "Account number or IBAN (e.g. QS... or PK36QSHB...)" });
  const name = h("input", { placeholder: "Account holder full name" });
  const nick = h("input", { placeholder: "Nickname (optional)" });
  const lookupInfo = h("div", { class: "msg info hidden" });

  const verifyBtn = h("button", { class: "btn sec fit" }, "Verify Account");
  verifyBtn.onclick = guarded(async () => {
    const r = await api("/accounts/lookup?q=" + encodeURIComponent(num.value.trim()));
    name.value = r.holder_name;
    lookupInfo.classList.remove("hidden");
    lookupInfo.textContent = `Account found: ${r.holder_name} (${r.account_type} \u2022 ${r.account_number})`;
  });

  const addBtn = h("button", { class: "btn fit" }, "Add Beneficiary");
  addBtn.onclick = guarded(async () => {
    const b = await api("/beneficiaries", "POST", {
      account_number: num.value, name: name.value, nickname: nick.value,
    });
    toast(`Beneficiary added (${b.status}).`, b.status === "verified" ? "ok" : "info");
    go("beneficiaries");
  });

  return h("div", {},
    h("div", { class: "card" },
      h("h2", {}, "Add New Beneficiary"),
      h("div", { class: "row" },
        h("div", {}, h("label", {}, "Account Number / IBAN"), num),
        verifyBtn),
      lookupInfo,
      h("div", { class: "row" },
        h("div", {}, h("label", {}, "Account Holder Name"), name),
        h("div", {}, h("label", {}, "Nickname"), nick),
        addBtn),
      h("small", {}, "Account-title verification confirms the details only. Every first transfer to a new beneficiary still requires extra security checks.")),
    h("div", { class: "card" },
      h("h2", {}, "Saved Beneficiaries"),
      table(["Name", "Nickname", "Account / IBAN", "Status", "Action"], bens.map((b) => [
        b.name, b.nickname || "-", b.iban || b.account_number, badge(b.status, statusKind(b.status)),
        h("div", {},
          b.status === "verified" ? h("button", { class: "btn small", onclick: () => { S.preselectTo = b.account_number; go("transfer"); } }, "Send") : null,
          h("button", { class: "btn small danger", onclick: guarded(async () => { await api("/beneficiaries/" + b.id, "DELETE"); toast("Beneficiary removed.", "ok"); go("beneficiaries"); }) }, "Remove")),
      ]))));
};

/* ---------------------------------------------------------------- Transaction History */
views.history = async () => {
  const root = h("div", {});
  let page = 1;
  const search = h("input", { placeholder: "Search reference or description..." });
  const kind = h("select", {}, [
    ["", "All Types"], ["transfer", "Transfer"], ["bill_payment", "Bill Payment"],
    ["mobile_topup", "Mobile Top-up"], ["card_payment", "Card Purchase"], ["deposit", "Deposit"], ["reversal", "Reversal"],
  ].map(([v, l]) => h("option", { value: v }, l)));
  const status = h("select", {}, [
    ["", "All Statuses"], ["COMPLETED", "Completed"], ["PENDING_REVIEW", "Under Review"],
    ["PENDING_SIGNATURE", "Pending"], ["FAILED", "Failed"], ["BLOCKED", "Blocked"], ["REVERSED", "Reversed"],
  ].map(([v, l]) => h("option", { value: v }, l)));
  const fromD = h("input", { type: "date" });
  const toD = h("input", { type: "date" });
  const listBox = h("div", {});

  async function downloadPdf(tx) {
    const resp = await fetch(`/api/v1/transactions/${tx.id}/receipt.pdf`, {
      headers: S.token ? { Authorization: "Bearer " + S.token } : {},
      credentials: "same-origin",
    });
    if (!resp.ok) throw new Error("Receipt unavailable.");
    const a = h("a", { href: URL.createObjectURL(await resp.blob()), download: `receipt-${tx.reference}.pdf` });
    document.body.append(a); a.click(); a.remove();
  }

  async function load() {
    const q = new URLSearchParams({ page, per_page: 15 });
    if (search.value.trim()) q.set("search", search.value.trim());
    if (kind.value) q.set("kind", kind.value);
    if (status.value) q.set("status", status.value);
    if (fromD.value) q.set("from", fromD.value);
    if (toD.value) q.set("to", toD.value);
    const rows = await api("/transactions?" + q.toString());

    listBox.textContent = "";
    listBox.append(
      table(["Date", "Reference", "Type", "Direction", "Amount", "Status", "Receipt"],
        rows.map((t) => [
          fmtDate(t.created_at), t.reference, t.kind.replace("_", " "),
          badge(t.direction || "-", t.direction === "CREDIT" ? "ok" : "info"),
          fmtPKR(t.amount), badge(t.status, statusKind(t.status)),
          h("button", {
            class: "btn sec small",
            onclick: guarded(async (ev) => { ev.stopPropagation(); await downloadPdf(t); }),
          }, "PDF"),
        ]),
        (idx) => {
          const t = rows[idx];
          showModal("Transaction Details", h("div", {},
            h("dl", { class: "kv" }, [
              ["Reference", t.reference], ["Transaction ID", t.id], ["Type", t.kind.replace("_", " ")],
              ["From", t.from_account_masked], ["To", t.to_account_masked],
              ["Amount", fmtPKR(t.amount)], ["Charges", fmtPKR(t.fee)],
              ["Status", t.status], ["Description", t.note || "-"],
              ["Created", fmtDate(t.created_at)],
            ].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
            h("button", { class: "btn", onclick: guarded(() => downloadPdf(t)) }, "Download PDF Receipt")));
        }),
      h("div", { style: "margin-top:10px" },
        h("button", { class: "btn sec small", disabled: page === 1, onclick: () => { page--; load(); } }, "Previous"),
        h("button", { class: "btn sec small", disabled: rows.length < 15, onclick: () => { page++; load(); } }, "Next"),
        h("small", {}, ` Page ${page}`)));
  }

  const filterBtn = h("button", { class: "btn fit", onclick: guarded(async () => { page = 1; await load(); }) }, "Apply Filters");
  root.append(
    h("div", { class: "card" },
      h("h2", {}, "Search & Filter Transactions"),
      h("div", { class: "row" },
        h("div", {}, h("label", {}, "Search"), search),
        h("div", {}, h("label", {}, "Type"), kind),
        h("div", {}, h("label", {}, "Status"), status),
        h("div", {}, h("label", {}, "From"), fromD),
        h("div", {}, h("label", {}, "To"), toD),
        filterBtn)),
    h("div", { class: "card" }, h("h2", {}, "Transaction History"), listBox));
  await load();
  return root;
};

/* ---------------------------------------------------------------- Cards */
views.cards = async () => {
  const [accts, cards, txs] = await Promise.all([api("/accounts"), api("/cards"), api("/transactions?kind=card_payment&per_page=10")]);
  const acctSel = h("select", {}, accts.map((a) => h("option", { value: a.id }, `${a.account_type} (${a.masked_number})`)));
  const netSel = h("select", {}, ["Visa", "Mastercard", "PayPak"].map((n) => h("option", { value: n }, n)));
  const lbl = h("input", { placeholder: "Card label (e.g. Everyday Debit)", value: "Everyday Debit" });
  const issueBtn = h("button", { class: "btn fit" }, "Issue Debit Card");
  issueBtn.onclick = guarded(async () => {
    await api("/cards", "POST", { account_id: parseInt(acctSel.value, 10), network: netSel.value, card_label: lbl.value });
    toast("Debit card issued.", "ok");
    go("cards");
  });

  const cardGrid = h("div", { class: "grid g2" });
  cards.forEach((c) => {
    const lim = h("input", { value: c.daily_limit, inputmode: "decimal" });
    const saveLim = h("button", { class: "btn sec small fit" }, "Update Limit");
    saveLim.onclick = guarded(async () => {
      await api("/cards/" + c.id, "PATCH", { daily_limit: lim.value });
      toast("Card limit updated.", "ok");
    });

    const toggleFlag = (field, labelText) => {
      const cb = h("input", { type: "checkbox", checked: c[field] });
      cb.onchange = guarded(async () => {
        await api("/cards/" + c.id, "PATCH", { [field]: cb.checked });
        toast(`${labelText} updated.`, "ok");
      });
      return h("label", { class: "check-row", style: "margin:4px 0" }, cb, labelText);
    };

    cardGrid.append(h("div", { class: "card" },
      h("div", { class: "debit-card " + (c.status !== "ACTIVE" ? "frozen" : "") },
        h("div", { class: "debit-card-top" }, h("span", { style: "font-weight:700" }, c.network), badge(c.status, statusKind(c.status))),
        h("div", { class: "chip" }),
        h("div", { class: "pan" }, c.masked_pan),
        h("div", { class: "debit-card-bot" },
          h("div", {}, h("small", { style: "color:#bfdbfe;display:block" }, c.card_label), h("strong", {}, S.me.full_name)),
          h("div", {}, h("small", { style: "color:#bfdbfe;display:block" }, "EXPIRES"), h("strong", {}, c.expiry)))),
      h("div", { style: "margin-top:12px" },
        c.status === "ACTIVE"
          ? h("button", { class: "btn small sec", onclick: guarded(async () => { await api("/cards/" + c.id, "PATCH", { status: "FROZEN" }); toast("Card temporarily frozen.", "ok"); go("cards"); }) }, "Freeze Card")
          : c.status === "FROZEN"
            ? h("button", { class: "btn small ok", onclick: guarded(async () => { await api("/cards/" + c.id, "PATCH", { status: "ACTIVE" }); toast("Card unfrozen.", "ok"); go("cards"); }) }, "Unfreeze Card")
            : null,
        c.status !== "DEACTIVATED"
          ? h("button", { class: "btn small danger", onclick: guarded(async () => { await api("/cards/" + c.id, "PATCH", { status: "DEACTIVATED" }); toast("Card permanently deactivated.", "ok"); go("cards"); }) }, "Deactivate")
          : null),
      toggleFlag("online_enabled", "Online / E-Commerce Payments"),
      toggleFlag("international_enabled", "International Usage"),
      toggleFlag("contactless_enabled", "Contactless Tap-to-Pay"),
      h("label", {}, "Daily Card Spending Limit (PKR)"),
      h("div", { class: "row" }, lim, saveLim)));
  });

  // Sandbox POS / E-Commerce purchase test
  let purchaseCard = null;
  const activeCards = cards.filter((c) => c.status === "ACTIVE");
  if (activeCards.length) {
    const pCard = h("select", {}, activeCards.map((c) => h("option", { value: c.id }, `${c.network} \u2022\u2022\u2022\u2022${c.last4}`)));
    const merch = h("input", { placeholder: "Merchant name, e.g. Metro Cash & Carry", value: "City Supermarket" });
    const pAmt = h("input", { placeholder: "Amount (PKR)", inputmode: "decimal" });
    const isOnline = h("input", { type: "checkbox" });
    const pBtn = h("button", { class: "btn" }, "Simulate Card Payment (Sandbox)");
    pBtn.onclick = guarded(async () => {
      const tx = await api(`/cards/${pCard.value}/purchase`, "POST", {
        merchant_name: merch.value, amount: pAmt.value, is_online: isOnline.checked,
      });
      toast(`Card purchase completed (Ref: ${tx.reference}).`, "ok");
      go("cards");
    });
    purchaseCard = h("div", { class: "card" },
      h("h2", {}, "Card Payment Simulator (Sandbox)"),
      h("p", { class: "muted" }, "Test card freeze controls, online toggles, and daily card limits against your real ledger balance."),
      h("div", { class: "row" }, h("div", {}, h("label", {}, "Card"), pCard), h("div", {}, h("label", {}, "Merchant"), merch), h("div", {}, h("label", {}, "Amount (PKR)"), pAmt)),
      h("label", { class: "check-row" }, isOnline, "Online / E-Commerce transaction"),
      pBtn);
  }

  return h("div", {},
    accts.length
      ? h("div", { class: "card" },
          h("h2", {}, "Issue New Debit Card"),
          h("div", { class: "row" },
            h("div", {}, h("label", {}, "Linked Account"), acctSel),
            h("div", {}, h("label", {}, "Network"), netSel),
            h("div", {}, h("label", {}, "Card Label"), lbl),
            issueBtn))
      : h("div", { class: "msg warn" }, "Open an account first before issuing a debit card."),
    cards.length ? cardGrid : h("div", { class: "msg info" }, "You have no debit cards yet."),
    purchaseCard,
    h("div", { class: "card" }, h("h2", {}, "Recent Card Transactions"),
      table(["Date", "Reference", "Merchant", "Amount", "Status"],
        txs.map((t) => [fmtDate(t.created_at), t.reference, t.note || "-", fmtPKR(t.amount), badge(t.status, statusKind(t.status))]))));
};

/* ---------------------------------------------------------------- Bill Payments & Mobile Top-ups */
views.bills = async () => {
  const [accts, meta, txs] = await Promise.all([api("/accounts"), api("/payments/billers"), api("/transactions?kind=bill_payment&per_page=10")]);
  if (!accts.length) return h("div", { class: "msg warn" }, "Open an account first to pay bills.");

  const acctSel = h("select", {}, accts.map((a) => h("option", { value: a.id }, `${a.account_type} ${a.masked_number} (${fmtPKR(a.available_balance)})`)));
  const billerSel = h("select", {}, meta.billers.map((b) => h("option", { value: b.code }, `${b.name} (${b.category})`)));
  const cnum = h("input", { placeholder: "Consumer / Reference Number (e.g. 1234567890)" });
  const amt = h("input", { placeholder: "Amount (PKR)", inputmode: "decimal" });
  const billInfo = h("div", { class: "msg info hidden" });

  const fetchBtn = h("button", { class: "btn sec fit" }, "Fetch Bill");
  fetchBtn.onclick = guarded(async () => {
    const r = await api("/payments/bill-inquiry", "POST", { biller_code: billerSel.value, consumer_number: cnum.value });
    amt.value = r.amount_due;
    billInfo.classList.remove("hidden");
    billInfo.textContent = `${r.biller_name} \u2022 Due: ${fmtPKR(r.amount_due)} \u2022 Charges: ${fmtPKR(r.fee)} \u2022 Status: ${r.bill_status}`;
  });

  const payBtn = h("button", { class: "btn" }, "Pay Bill Now");
  payBtn.onclick = guarded(async () => {
    const tx = await api("/payments/pay-bill", "POST", {
      from_account_id: parseInt(acctSel.value, 10),
      biller_code: billerSel.value,
      consumer_number: cnum.value,
      amount: amt.value,
      idempotency_key: crypto.randomUUID(),
    });
    if (tx.status === "COMPLETED") celebrate("Bill paid", fmtPKR(tx.amount), billerSel.selectedOptions[0].textContent, tx.reference);
    else toast(`Your bill payment is ${tx.status.replace("_", " ").toLowerCase()} (Ref: ${tx.reference}).`, "info");
    go("bills");
  });

  return h("div", {},
    h("div", { class: "msg info" }, "Sandbox Biller Integration: Utility bill inquiry and settlement run in sandbox mode while posting real ledger entries on your account."),
    h("div", { class: "card" },
      h("h2", {}, "Pay Utility & Government Bills"),
      h("label", {}, "Pay From Account"), acctSel,
      h("div", { class: "row" },
        h("div", {}, h("label", {}, "Biller"), billerSel),
        h("div", {}, h("label", {}, "Consumer Number"), cnum),
        fetchBtn),
      billInfo,
      h("label", {}, "Payment Amount (PKR)"), amt,
      payBtn),
    h("div", { class: "card" }, h("h2", {}, "Recent Bill Payments"),
      table(["Date", "Reference", "Biller", "Amount", "Status"],
        txs.map((t) => [fmtDate(t.created_at), t.reference, t.note || "-", fmtPKR(t.amount), badge(t.status, statusKind(t.status))]))));
};

views.topups = async () => {
  const [accts, meta, txs] = await Promise.all([api("/accounts"), api("/payments/billers"), api("/transactions?kind=mobile_topup&per_page=10")]);
  if (!accts.length) return h("div", { class: "msg warn" }, "Open an account first for mobile top-ups.");

  const acctSel = h("select", {}, accts.map((a) => h("option", { value: a.id }, `${a.account_type} ${a.masked_number} (${fmtPKR(a.available_balance)})`)));
  const telcoSel = h("select", {}, meta.telcos.map((t) => h("option", { value: t.code }, t.name)));
  const phone = h("input", { placeholder: "03XXXXXXXXX" });
  const amt = h("input", { placeholder: "Amount (PKR)", inputmode: "decimal" });
  const presets = h("div", { class: "quick-actions", style: "margin:8px 0" },
    ["100.00", "300.00", "500.00", "1000.00"].map((p) =>
      h("button", { class: "chip-btn", onclick: () => { amt.value = p; } }, "PKR " + p)));

  const goBtn = h("button", { class: "btn" }, "Send Mobile Top-up");
  goBtn.onclick = guarded(async () => {
    const tx = await api("/payments/mobile-topup", "POST", {
      from_account_id: parseInt(acctSel.value, 10),
      telco_code: telcoSel.value,
      phone_number: phone.value,
      amount: amt.value,
      idempotency_key: crypto.randomUUID(),
    });
    if (tx.status === "COMPLETED") celebrate("Top-up sent", fmtPKR(tx.amount), `to ${phone.value}`, tx.reference);
    else toast(`Your top-up is ${tx.status.replace("_", " ").toLowerCase()} (Ref: ${tx.reference}).`, "info");
    go("topups");
  });

  return h("div", {},
    h("div", { class: "msg info" }, "Sandbox Telecom Integration: Top-ups run in sandbox simulation while deducting from your real account ledger."),
    h("div", { class: "card" },
      h("h2", {}, "Mobile Prepaid & Postpaid Top-up"),
      h("label", {}, "Pay From Account"), acctSel,
      h("div", { class: "grid g2" },
        h("div", {}, h("label", {}, "Network Provider"), telcoSel),
        h("div", {}, h("label", {}, "Mobile Number"), phone)),
      h("label", {}, "Top-up Amount (PKR)"), amt, presets,
      goBtn),
    h("div", { class: "card" }, h("h2", {}, "Recent Mobile Top-ups"),
      table(["Date", "Reference", "Details", "Amount", "Status"],
        txs.map((t) => [fmtDate(t.created_at), t.reference, t.note || "-", fmtPKR(t.amount), badge(t.status, statusKind(t.status))]))));
};

/* ---------------------------------------------------------------- Scam protection: one page per check */
function checkPage({ heading, help, field, buttonLabel, run }) {
  const out = h("div", { "aria-live": "polite" });
  const btn = h("button", { class: "btn full" }, buttonLabel);
  btn.onclick = guarded(async () => {
    const r = await withScan(out, run);
    renderSafetyResult(out, r, r.decoded_content);
    replay(out, r.verdict === "SAFE" ? "pop-in" : "shake");
  });
  return h("div", { class: "card narrow" }, h("h2", {}, heading), h("p", { class: "muted" }, help), field, btn, out);
}

views.linkcheck = async () => {
  const input = h("input", { placeholder: "https://example.com/login", "aria-label": "Link to check" });
  return checkPage({
    heading: "Is this link safe?", help: "Paste the link. It is inspected without being opened.", field: input, buttonLabel: "Verify Link",
    run: () => api("/security/check-url", "POST", { url: input.value }),
  });
};

views.msgcheck = async () => {
  const input = h("textarea", { rows: "6", placeholder: "Paste the SMS or email text", "aria-label": "Message to check" });
  return checkPage({
    heading: "Is this message a scam?", help: "Paste the whole message. Never include your password or verification code.", field: input, buttonLabel: "Verify Message",
    run: () => api("/security/check-message", "POST", { text: input.value }),
  });
};

views.qrcheck = async () => {
  const file = h("input", { type: "file", accept: "image/*", "aria-label": "QR image" });
  const preview = h("img", { class: "qr-preview hidden", alt: "Selected QR code" });
  file.onchange = () => {
    if (!file.files[0]) return preview.classList.add("hidden");
    const reader = new FileReader();
    reader.onload = () => { preview.src = reader.result; preview.classList.remove("hidden"); };
    reader.readAsDataURL(file.files[0]);
  };
  return checkPage({
    heading: "Check a QR code before you scan", help: "Upload a photo or screenshot of the QR code to see where it leads.",
    field: h("div", {}, h("div", { class: "drop" }, icon("qr"), file), preview), buttonLabel: "Verify QR",
    run: async () => {
      if (!file.files[0]) throw new Error("Choose a QR image file first.");
      const fd = new FormData();
      fd.append("image", file.files[0]);
      return api("/security/check-qr", "POST", fd, true);
    },
  });
};

/* ---------------------------------------------------------------- Change Password */
views.password = async () => {
  const cur = passwordInput("Current password", "current-password");
  const next = passwordInput("New password (12+ characters)", "new-password");
  const again = passwordInput("Type the new password again", "new-password");
  const meter = h("i", {});
  const hint = h("small", {}, "Use 12 or more characters.");
  next.input.addEventListener("input", () => {
    const v = next.input.value;
    const score = [v.length >= 12, /[a-z]/.test(v) && /[A-Z]/.test(v), /\d/.test(v), /[^A-Za-z0-9]/.test(v)].filter(Boolean).length;
    meter.style.width = (score * 25) + "%";
    meter.style.background = score < 2 ? "var(--bad)" : score < 4 ? "var(--warn)" : "var(--ok)";
    hint.textContent = v.length < 12 ? `${12 - v.length} more characters needed.` : score < 4 ? "Add mixed case, numbers or symbols." : "Strong password.";
  });
  const otpBox = h("div", {});
  const btn = h("button", { class: "btn full" }, "Change Password");
  btn.onclick = guarded(async () => {
    if (!cur.input.value) throw new Error("Enter your current password.");
    if (next.input.value.length < 12) throw new Error("The new password needs at least 12 characters.");
    if (next.input.value !== again.input.value) throw new Error("The new passwords do not match.");
    const ch = await api("/auth/stepup/otp", "POST", { purpose: "password_change" });
    otpBox.textContent = "";
    otpBox.append(otpPanel({
      challenge: ch,
      submitLabel: "Confirm Password Change",
      onResend: async () => btn.click(),
      onSubmit: async (code) => {
        await api("/auth/change-password", "POST", {
          current_password: cur.input.value, new_password: next.input.value,
          otp_challenge_id: ch.challenge_id, otp_code: code,
        });
        cur.input.value = next.input.value = again.input.value = "";
        next.input.dispatchEvent(new Event("input"));
        otpBox.textContent = "";
        celebrate("Password changed", "", "Your other sessions have been signed out.");
      },
    }));
  });
  return h("div", { class: "card narrow" },
    h("h2", {}, "Change your password"),
    h("label", {}, "Current password"), cur.wrap,
    h("label", {}, "New password"), next.wrap,
    h("div", { class: "bar" }, meter), hint,
    h("label", {}, "Confirm new password"), again.wrap,
    btn, otpBox);
};

/* ---------------------------------------------------------------- Passkey & Biometric */
views.passkey = async () => {
  const [me, creds] = await Promise.all([api("/me"), api("/webauthn/credentials")]);
  const label = h("input", { placeholder: "My laptop" });
  const pw = passwordInput("Your sign-in password");
  const add = h("button", { class: "btn full" }, "Add passkey");
  add.onclick = guarded(async () => {
    needWebAuthn();
    if (!pw.input.value) throw new Error("Enter your password first.");
    await enrollBiometric(label.value || "My device", pw.input.value);
    toast("Passkey added. Next sign-in asks for it instead of a code.", "ok");
    go("passkey");
  });
  const usesPasskey = creds.length > 0 && me.preferred_mfa !== "otp";
  return h("div", { class: "card narrow" },
    h("h2", {}, "Fingerprint, face or PIN sign-in"),
    h("div", { class: "msg " + (usesPasskey ? "ok" : "info") }, usesPasskey
      ? "On. After your password you confirm with your passkey, with no code. The passkey button on the sign-in page skips the password too."
      : creds.length ? "You have a passkey but still receive codes. Change this in Profile & Settings."
        : "Off. You currently sign in with a password and a code."),
    !webAuthnSupported() ? h("div", { class: "msg warn" }, "Open the app at http://localhost:5000, not 127.0.0.1, to add a passkey.") : null,
    h("ol", {},
      h("li", {}, "Turn on a screen lock first. On Windows: Settings, Accounts, Sign-in options, then set up a PIN, fingerprint or face."),
      h("li", {}, "Name this device, enter your password and press Add passkey."),
      h("li", {}, "Approve the prompt from your computer or phone.")),
    h("label", {}, "Device name"), label,
    h("label", {}, "Password"), pw.wrap, add,
    h("h3", {}, "Your passkeys"),
    table(["Name", "Added", ""], creds.map((c) => [c.label, fmtDate(c.created_at),
      h("button", { class: "btn danger small", onclick: guarded(async () => { await api("/webauthn/credentials/" + c.id, "DELETE"); toast("Passkey removed.", "ok"); go("passkey"); }) }, "Remove")])));
};

/* ---------------------------------------------------------------- Security Center */
function renderSafetyResult(box, r, decoded) {
  box.textContent = "";
  const verdict = ["SAFE", "SUSPICIOUS", "PHISHING"].includes(r.verdict) ? r.verdict : "SUSPICIOUS";
  const label = verdict === "SAFE" ? "SAFE LINK" : verdict === "SUSPICIOUS" ? "CAUTION — CHECK THIS LINK" : "UNSAFE LINK — PHISHING WARNING";
  const message = verdict === "SAFE"
    ? "No immediate threat was detected. Only continue if you trust the sender."
    : verdict === "SUSPICIOUS"
      ? "This link may be unsafe. Do not enter your password, PIN, or banking details."
      : "This link may be a phishing attempt. Do not open it or share any banking information.";
  box.append(h("div", { class: "msg " + (verdict === "SAFE" ? "ok" : verdict === "SUSPICIOUS" ? "warn" : "bad") },
    h("div", { class: "verdict " + verdict }, label),
    h("p", { style: "margin:8px 0 0" }, message)));
}

views.security = async () => {
  const [me, sessions, trustedDevs, logins, alerts, cases] = await Promise.all([
    api("/me"), api("/sessions"),
    api("/security/trusted-devices"), api("/security/login-activity"),
    api("/security/alerts"), api("/security/cases"),
  ]);
  S.me = me;

  // 4. Appeals
  const appealNote = h("input", { placeholder: "Explain why this activity was legitimate..." });
  const appealBtn = h("button", { class: "btn sec fit" }, "Submit Appeal");
  appealBtn.onclick = guarded(async () => {
    await api("/security/appeals", "POST", { note: appealNote.value });
    toast("Security appeal submitted.", "ok");
    go("security");
  });

  return h("div", {},
    h("div", { class: "grid g4" },
      kpi("Account Status", me.status),
      kpi("Two-Step Sign-In", me.mfa_on_login ? "Enabled" : "Off"),
      kpi("Registered Passkeys", String(me.biometric_enrolled)),
      kpi("Daily Limit", fmtPKR(me.daily_limit))),

    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
        h("h2", { style: "margin:0" }, "Active Sessions"),
        h("button", { class: "btn sec small fit", onclick: guarded(async () => { await api("/sessions/revoke-others", "POST"); toast("All other sessions signed out.", "ok"); go("security"); }) }, "Sign Out Other Sessions")),
      table(["Device", "IP Address", "Last Active", "Status", "Action"], sessions.map((s) => [
        s.device_label, s.ip_address || "-", fmtDate(s.last_seen_at),
        s.is_current ? badge("Current Session", "ok") : badge("Active", "info"),
        s.is_current ? "-" : h("button", { class: "btn danger small", onclick: guarded(async () => { await api(`/sessions/${s.id}/revoke`, "POST"); toast("Session revoked.", "ok"); go("security"); }) }, "Revoke"),
      ]))),

    h("div", { class: "grid g2" },
      h("div", { class: "card" },
        h("h2", {}, "Remembered Trusted Devices"),
        table(["Device", "Last Used", "Expires", "Action"], trustedDevs.map((d) => [
          d.label, fmtDate(d.last_used_at), fmtDate(d.trusted_until),
          h("div", { class: "row" },
            !d.approved && d.can_manage ? h("button", { class: "btn small", onclick: guarded(async () => { await api(`/security/trusted-devices/${d.id}/approve`, "POST", {}); toast("Device approved.", "ok"); go("security"); }) }, "Approve") : null,
            !d.approved && d.can_manage ? h("button", { class: "btn danger small", onclick: guarded(async () => { await api(`/security/trusted-devices/${d.id}/reject`, "POST", {}); toast("Device request rejected.", "info"); go("security"); }) }, "Reject") : null,
            d.can_manage ? h("button", { class: "btn danger small", onclick: guarded(async () => { await api("/security/trusted-devices/" + d.id, "DELETE"); toast("Device removed.", "ok"); go("security"); }) }, "Forget") : h("span", { class: "muted" }, "Awaiting approval")),
        ]))),
      h("div", { class: "card" },
        h("h2", {}, "Security Alerts & Appeals"),
        alerts.length
          ? alerts.slice(0, 5).map((a) => h("div", { class: "msg " + (a.severity === "CRITICAL" ? "bad" : "warn") },
              h("strong", {}, a.title + ": "), a.message, " ",
              !a.acknowledged ? h("button", { class: "btn small sec", onclick: guarded(async () => { await api(`/security/alerts/${a.id}/ack`, "POST"); go("security"); }) }, "Dismiss") : null))
          : h("p", { class: "muted" }, "No active security alerts."),
        cases.length ? h("div", {}, h("h3", {}, "Review Cases"),
          table(["Case", "Status", "Summary"], cases.map((c) => ["#" + c.id, badge(c.status, statusKind(c.status)), c.summary]))) : null,
        h("div", { class: "row", style: "margin-top:10px" }, appealNote, appealBtn))),

    h("div", { class: "card" },
      h("h2", {}, "Recent Sign-In Activity"),
      table(["Time", "IP Address", "Device", "Outcome", "Risk"], logins.map((l) => [
        fmtDate(l.created_at), l.ip_address || "-", (l.user_agent || "").slice(0, 48),
        badge(l.outcome, statusKind(l.outcome)), badge(l.risk_level, statusKind(l.risk_level)),
      ]))),
  );
};

/* ---------------------------------------------------------------- Notifications, Profile, Support */
views.notifications = async () => {
  const rows = await api("/notifications");
  const markAll = h("button", { class: "btn sec small fit" }, "Mark All as Read");
  markAll.onclick = guarded(async () => { await api("/notifications/read", "POST", {}); go("notifications"); });
  return h("div", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:10px" },
      h("h2", { style: "margin:0" }, "Notifications"), markAll),
    rows.length ? h("ul", { class: "feed" }, rows.map((n) => h("li", {},
      h("div", {},
        h("strong", {}, n.title), " ", !n.is_read ? badge("New", "info") : null,
        h("div", { class: "muted" }, n.message),
        h("small", {}, fmtDate(n.created_at))),
      !n.is_read ? h("button", { class: "btn sec small", onclick: guarded(async () => { await api("/notifications/read", "POST", { id: n.id }); go("notifications"); }) }, "Mark Read") : null)))
      : h("p", { class: "muted" }, "You have no notifications."));
};

views.profile = async () => {
  const me = await api("/me");
  const phone = h("input", { value: me.phone || "", placeholder: "+923001234567" });
  const mfaOn = h("input", { type: "checkbox", checked: me.mfa_enabled });
  const prefMfa = h("select", {}, [
    ["otp", "One-time code"], ["passkey", "Passkey only, no code"], ["both", "Code and passkey"],
  ].map(([v, l]) => h("option", { value: v, selected: me.preferred_mfa === v }, l)));
  const daily = h("input", { value: me.daily_limit, inputmode: "decimal" });
  const perTx = h("input", { value: me.per_tx_limit, inputmode: "decimal" });
  const otpHolder = h("div", {});

  const saveBtn = h("button", { class: "btn" }, "Save Profile & Limit Settings");
  saveBtn.onclick = guarded(async () => {
    const ch = await api("/auth/stepup/otp", "POST", { purpose: "security_change" });
    otpHolder.textContent = "";
    otpHolder.append(otpPanel({
      challenge: ch,
      submitLabel: "Confirm Settings Update",
      onResend: async () => saveBtn.click(),
      onSubmit: async (code) => {
        await api("/profile", "PATCH", {
          phone: phone.value, mfa_enabled: mfaOn.checked, preferred_mfa: prefMfa.value,
          daily_limit: daily.value, per_tx_limit: perTx.value,
          otp_challenge_id: ch.challenge_id, otp_code: code,
        });
        toast("Profile and limits updated.", "ok");
        go("profile");
      },
    }));
  });

  return h("div", { class: "grid g2" },
    h("div", { class: "card" },
      h("h2", {}, "Customer Profile"),
      h("dl", { class: "kv" }, [
        ["Username", "@" + me.username], ["Full Name", me.full_name],
        ["Email Address", me.email], ["Account Status", me.status],
      ].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]))),
    h("div", { class: "card" },
      h("h2", {}, "Preferences & Transaction Limits"),
      h("label", {}, "Registered Mobile Number"), phone,
      h("label", { class: "check-row" }, mfaOn, "Require Multi-Factor Verification on Sign-In"),
      h("label", {}, "Preferred Verification Factor"), prefMfa,
      h("div", { class: "grid g2" },
        h("div", {}, h("label", {}, "Daily Transfer Limit (PKR)"), daily),
        h("div", {}, h("label", {}, "Per-Transaction Limit (PKR)"), perTx)),
      saveBtn, otpHolder));
};

views.support = async () => {
  const [tickets, cards] = await Promise.all([api("/support/tickets"), api("/cards")]);
  const cat = h("select", {}, [
    ["fraud_report", "Report Suspicious Activity / Scam"],
    ["dispute", "Transaction Dispute"],
    ["card", "Card Issue / Lost Card"],
    ["account", "Account Inquiry"],
    ["general", "General Support"],
  ].map(([v, l]) => h("option", { value: v }, l)));
  const subj = h("input", { placeholder: "Subject" });
  const msg = h("textarea", { rows: "4", placeholder: "Describe how we can assist you..." });
  const sendBtn = h("button", { class: "btn" }, "Submit Support Request");
  sendBtn.onclick = guarded(async () => {
    await api("/support/tickets", "POST", { category: cat.value, subject: subj.value, message: msg.value });
    toast("Support request submitted.", "ok");
    go("support");
  });

  const activeCards = cards.filter((c) => c.status === "ACTIVE");
  const freezeAll = activeCards.length ? h("button", {
    class: "btn danger small",
    onclick: guarded(async () => {
      for (const c of activeCards) await api("/cards/" + c.id, "PATCH", { status: "FROZEN" });
      toast("All active debit cards frozen immediately.", "ok");
      go("support");
    }),
  }, "Emergency: Freeze All Active Cards") : null;

  return h("div", {},
    h("div", { class: "grid g2" },
      h("div", { class: "card" },
        h("h2", {}, "Contact Bank Support"),
        h("label", {}, "Category"), cat,
        h("label", {}, "Subject"), subj,
        h("label", {}, "Details"), msg,
        sendBtn),
      h("div", { class: "card" },
        h("h2", {}, "Banking Safety & Emergency Actions"),
        h("ul", { style: "padding-left:18px;margin:0 0 14px" },
          h("li", {}, "Secure Bank staff will never ask for your password, PIN, or one-time verification code."),
          h("li", {}, "Always verify payment QR codes and URLs in Security Center before proceeding."),
          h("li", {}, "If you suspect unauthorized card or account activity, freeze your cards immediately below.")),
        freezeAll)),
    h("div", { class: "card" },
      h("h2", {}, "My Support Requests"),
      table(["ID", "Category", "Subject", "Status", "Bank Response"], tickets.map((t) => [
        "#" + t.id, t.category.replace("_", " "), t.subject, badge(t.status, statusKind(t.status)),
        t.staff_reply || "Awaiting response",
      ]))));
};

/* ---------------------------------------------------------------- Staff / Fraud Analyst / Admin Panel */
views.admin = async () => {
  if (S.me.role === "customer") return h("div", { class: "msg bad" }, "Authorized bank staff only.");
  const [ov, users, cases, assessments, logins, tickets] = await Promise.all([
    api("/admin/overview"), api("/admin/users"), api("/admin/fraud/cases"),
    api("/admin/fraud/assessments"), api("/admin/login-anomalies"), api("/admin/support/tickets"),
  ]);

  const reason = h("input", { placeholder: "Mandatory decision/audit reason" });
  const depA = h("input", { placeholder: "Customer account number or IBAN" });
  const depM = h("input", { placeholder: "Amount (PKR)" });
  const bDep = h("button", { class: "btn" }, "Credit Sandbox Funds");
  bDep.onclick = guarded(async () => {
    await api("/admin/deposit", "POST", { account_number: depA.value, amount: depM.value });
    toast("Funds credited.", "ok");
    go("admin");
  });

  const revId = h("input", { placeholder: "Transaction UUID" });
  const revR = h("input", { placeholder: "Reversal reason" });
  const bRev = h("button", { class: "btn danger" }, "Reverse Completed Transfer");
  bRev.onclick = guarded(async () => {
    await api(`/admin/transactions/${revId.value.trim()}/reverse`, "POST", { reason: revR.value });
    toast("Transfer reversed.", "ok");
  });

  const diagOut = h("pre", { class: "hidden", style: "background:#0f172a;color:#e2e8f0;padding:12px;border-radius:10px;overflow:auto" });
  const showDiag = (o) => { diagOut.classList.remove("hidden"); diagOut.textContent = JSON.stringify(o, null, 2); };

  const cryptoBox = (S.me.role === "admin" || S.me.role === "security_analyst") ? h("div", { class: "card" },
    h("h2", {}, "Cryptographic Key Management & Ledger Integrity"),
    h("button", { class: "btn sec", onclick: guarded(async () => showDiag(await api("/admin/reconcile"))) }, "Reconcile Double-Entry Ledger"),
    h("button", { class: "btn sec", onclick: guarded(async () => showDiag(await api("/admin/audit/verify"))) }, "Verify Audit Hash Chain"),
    h("button", { class: "btn sec", onclick: guarded(async () => showDiag(await api("/admin/crypto/status"))) }, "Inspect PQC Key Status"),
    S.me.role === "admin" ? h("button", { class: "btn", onclick: guarded(async () => { showDiag(await api("/admin/crypto/rotate", "POST", {})); toast("Keys rotated.", "ok"); }) }, "Rotate Active Keys") : null,
    diagOut) : null;

  return h("div", {},
    h("div", { class: "grid g4" },
      kpi("Open Fraud Cases", String(ov.open_fraud_cases)),
      kpi("Transfers Pending Review", String(ov.pending_review_transfers)),
      kpi("Held / Restricted Accounts", `${ov.held_users} / ${ov.restricted_users}`),
      kpi("Open Support Tickets", String(ov.open_support_tickets))),

    h("div", { class: "card" },
      h("h2", {}, "Fraud Cases & Held Transfer Queue"),
      h("label", {}, "Reviewer Decision Note (required before approving/rejecting/unlocking)"), reason,
      table(["Case", "User", "Tx Ref", "Amount", "Severity", "Status", "Summary / Appeal", "Actions"], cases.map((c) => [
        "#" + c.id, "@" + c.username, c.tx_reference || "-", c.tx_amount ? fmtPKR(c.tx_amount) : "-",
        badge(c.severity, statusKind(c.severity)), badge(c.status, statusKind(c.status)),
        c.appeal_note ? `${c.summary} | Appeal: ${c.appeal_note}` : c.summary,
        h("div", {},
          c.tx_status === "PENDING_REVIEW" ? h("button", { class: "btn ok small", onclick: guarded(async () => { await api(`/admin/fraud/cases/${c.id}/decide`, "POST", { decision: "APPROVE", reason: reason.value }); toast("Transfer approved.", "ok"); go("admin"); }) }, "Approve") : null,
          c.tx_status === "PENDING_REVIEW" ? h("button", { class: "btn danger small", onclick: guarded(async () => { await api(`/admin/fraud/cases/${c.id}/decide`, "POST", { decision: "REJECT", reason: reason.value }); toast("Transfer rejected.", "ok"); go("admin"); }) }, "Reject") : null,
          c.status !== "CLOSED" && c.tx_status !== "PENDING_REVIEW" ? h("button", { class: "btn sec small", onclick: guarded(async () => { await api(`/admin/fraud/cases/${c.id}/decide`, "POST", { decision: "CLOSE", reason: reason.value }); toast("Case closed.", "ok"); go("admin"); }) }, "Close") : null),
      ]))),

    h("div", { class: "card" },
      h("h2", {}, "Customer Accounts & Security Holds"),
      table(["ID", "Username", "Name", "Role", "Status", "Reason", "Action"], users.map((u) => [
        u.id, "@" + u.username, u.full_name, u.role, badge(u.status, statusKind(u.status)), u.hold_reason || "-",
        u.status !== "ACTIVE"
          ? h("button", { class: "btn small ok", onclick: guarded(async () => { await api(`/admin/users/${u.id}/unlock`, "POST", { reason: reason.value }); toast("Account unlocked.", "ok"); go("admin"); }) }, "Release")
          : u.role === "customer"
            ? h("button", { class: "btn small danger", onclick: guarded(async () => { await api(`/admin/users/${u.id}/restrict`, "POST", { reason: reason.value }); toast("Account restricted.", "ok"); go("admin"); }) }, "Restrict")
            : "-",
      ]))),

    h("div", { class: "grid g2" },
      S.me.role === "admin" ? h("div", { class: "card" }, h("h2", {}, "Sandbox Funding (Admin)"), depA, depM, bDep) : null,
      h("div", { class: "card" }, h("h2", {}, "Reverse Completed Transfer"), revId, revR, bRev)),

    h("div", { class: "card" },
      h("h2", {}, "Recent Risk Assessments & Login Anomalies"),
      table(["Time", "User ID", "Rule / Combined", "Decision", "Reasons"], assessments.slice(0, 12).map((a) => [
        fmtDate(a.created_at), a.user_id, `${a.rule_score} / ${a.combined_score}`,
        badge(a.decision, statusKind(a.decision === "ALLOW" ? "COMPLETED" : a.decision === "BLOCK" ? "BLOCKED" : "PENDING_REVIEW")),
        (a.reasons || []).join("; "),
      ])),
      h("h3", {}, "Recent Login Events"),
      table(["Time", "Username", "IP", "New Device", "Risk", "Outcome"], logins.slice(0, 12).map((l) => [
        fmtDate(l.created_at), l.username, l.ip_address || "-", l.is_new_device ? "Yes" : "No",
        badge(l.risk_level, statusKind(l.risk_level)), l.outcome,
      ]))),

    h("div", { class: "card" },
      h("h2", {}, "Customer Support Queue"),
      table(["ID", "Category", "Subject", "Status", "Action"], tickets.map((t) => [
        "#" + t.id, t.category, t.subject, badge(t.status, statusKind(t.status)),
        h("button", {
          class: "btn sec small",
          onclick: () => {
            const rep = h("textarea", { rows: "3", placeholder: "Write reply to customer..." });
            const sendRep = h("button", { class: "btn" }, "Send & Resolve");
            sendRep.onclick = guarded(async () => {
              await api(`/admin/support/tickets/${t.id}/reply`, "POST", { reply: rep.value, status: "RESOLVED" });
              toast("Ticket resolved.", "ok");
              $("modalRoot").classList.add("hidden");
              go("admin");
            });
            showModal(`Ticket #${t.id}: ${t.subject}`, h("div", {}, h("p", {}, t.message), rep, sendRep));
          },
        }, "Reply"),
      ]))),

    cryptoBox,
  );
};

boot();
