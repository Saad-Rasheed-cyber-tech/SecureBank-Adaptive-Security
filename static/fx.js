"use strict";
/* Icons and animations. Loaded before app.js; uses its h() helper at call time. */
const ICONS = {
  home: "M3 11l9-8 9 8M5 10v10h14V10",
  wallet: "M3 7h18v12H3zM3 7l3-3h12v3M16 13h2",
  send: "M21 3L3 10l7 3 3 7zM10 13l4-4",
  users: "M9 11a4 4 0 100-8 4 4 0 000 8zM2 21c0-4 3-6 7-6s7 2 7 6M16 4a4 4 0 010 7M18 15c2 1 4 3 4 6",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  card: "M3 5h18v14H3zM3 10h18M7 15h4",
  bill: "M6 3h12v18l-3-2-3 2-3-2-3 2zM9 8h6M9 12h6",
  phone: "M7 2h10v20H7zM11 18h2",
  link: "M10 14a4 4 0 006 0l3-3a4 4 0 00-6-6l-1 1M14 10a4 4 0 00-6 0l-3 3a4 4 0 006 6l1-1",
  message: "M4 4h16v13H9l-5 4zM8 9h8M8 13h5",
  qr: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h-3zM21 14v7h-7",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 018 0v4M12 15v2",
  shield: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM9 12l2 2 4-4",
  bell: "M6 16V10a6 6 0 0112 0v6l2 2H4zM10 21h4",
  user: "M12 12a5 5 0 100-10 5 5 0 000 10zM3 22c0-5 4-7 9-7s9 2 9 7",
  finger: "M7 11a5 5 0 0110 0v3M4 12a8 8 0 0116 0M12 11v5c0 2 1 3 2 4M9 13v3c0 2 0 3 1 4M17 16v1",
  help: "M12 22a10 10 0 100-20 10 10 0 000 20zM9 9a3 3 0 115 2c-1 1-2 1-2 3M12 18h.01",
};

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "ico");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", ICONS[name] || ICONS.home);
  svg.append(path);
  return svg;
}

const calmMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* Short, quiet banking-style tones. No external audio files or network requests. */
let bankAudioContext = null;
function playBankTone(kind = "notice") {
  try {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextClass) return;
    bankAudioContext = bankAudioContext || new AudioContextClass();
    if (bankAudioContext.state === "suspended") bankAudioContext.resume();
    const now = bankAudioContext.currentTime;
    const notes = kind === "success" ? [660, 880] : kind === "warning" ? [520, 390] : [740];
    notes.forEach((frequency, index) => {
      const osc = bankAudioContext.createOscillator();
      const gain = bankAudioContext.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(frequency, now + index * 0.12);
      gain.gain.setValueAtTime(0.0001, now + index * 0.12);
      gain.gain.exponentialRampToValueAtTime(0.045, now + index * 0.12 + 0.018);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + index * 0.12 + 0.2);
      osc.connect(gain); gain.connect(bankAudioContext.destination);
      osc.start(now + index * 0.12); osc.stop(now + index * 0.12 + 0.22);
    });
  } catch (_) { /* Audio is optional; banking actions must never depend on it. */ }
}

function replay(el, cls) {
  el.classList.remove("view-in", "pop-in", "shake");
  void el.offsetWidth; // restart the CSS animation
  el.classList.add(cls);
}

function closeCelebration() {
  document.querySelectorAll(".party").forEach((p) => p.remove());
}

/* Calm banking-style success animation, shown only after server confirmation. */
function celebrate(title, amount, detail, reference) {
  closeCelebration();
  playBankTone("success");
  const done = h("button", { class: "btn", onclick: closeCelebration }, "Done");
  const mark = h("div", { class: "success-mark", "aria-hidden": "true" },
    h("span", { class: "success-check" }, "✓"));
  const layer = h("div", { class: "party success-overlay", role: "dialog", "aria-modal": "true", "aria-label": title },
    mark,
    h("div", { class: "success-kicker" }, "SECURE BANK"),
    h("h2", {}, title),
    amount ? h("div", { class: "sum" }, amount) : null,
    detail ? h("p", {}, detail) : null,
    reference ? h("p", { class: "success-reference" }, "Reference: " + reference) : null,
    done);
  layer.onkeydown = (e) => { if (e.key === "Escape") closeCelebration(); };
  document.body.append(layer);
  done.focus();
}

/* Shows a scanning line while a safety check runs (at least 0.9s so it is visible). */
async function withScan(box, task) {
  box.textContent = "";
  box.append(h("div", { class: "scan", role: "status", "aria-label": "Checking" }, icon("shield")));
  try {
    const [result] = await Promise.all([task(), new Promise((ok) => setTimeout(ok, calmMotion() ? 0 : 900))]);
    return result;
  } catch (e) {
    box.textContent = "";
    throw e;
  }
}

/* Home balance: counts up once, and can be hidden. */
function balanceHero(name, value, format) {
  const target = Number(value) || 0;
  const amount = h("div", { class: "amount" }, format(calmMotion() ? target : 0));
  let hidden = false;
  if (!calmMotion()) {
    const start = performance.now();
    const tick = (now) => {
      if (hidden) return;
      const p = Math.min((now - start) / 900, 1);
      amount.textContent = format(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
  const toggle = h("button", { type: "button" }, "Hide balance");
  toggle.onclick = () => {
    hidden = !hidden;
    amount.textContent = hidden ? "PKR ••••••" : format(target);
    toggle.textContent = hidden ? "Show balance" : "Hide balance";
  };
  return h("div", { class: "balance" }, h("div", {}, "Assalam-o-Alaikum, " + name), h("small", { style: "color:#ffd9dc" }, "Available balance"), amount, toggle);
}
