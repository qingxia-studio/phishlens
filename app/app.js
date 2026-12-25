/* PhishLens UI + analyst agent. All inference is local (core.js + model.js). */
(function () {
  "use strict";
  const C = window.PhishLensCore;
  const M = window.PHISHLENS_MODEL;
  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (p) => Math.round(p * 100) + "%";

  const PRESETS = [
    { id: "official", title: "Official PayPal sign-in", hint: "https://www.paypal.com/signin", text: "https://www.paypal.com/signin" },
    { id: "typo", title: "Typosquat look-alike", hint: "https://paypa1.com/account/verify", text: "https://paypa1.com/account/verify" },
    { id: "subdomain", title: "Brand hidden in subdomain", hint: "http://paypal.com.secure-login-update.tk/verify", text: "http://paypal.com.secure-login-update.tk/verify" },
    { id: "attrick", title: "The '@' redirect trick", hint: "http://www.apple.com@account-unlock.xyz/icloud", text: "http://www.apple.com@account-unlock.xyz/icloud" },
    { id: "sms", title: "Fake delivery SMS", hint: "USPS: parcel held, pay $1.99 fee…", text: "USPS: Your parcel is on hold due to an incomplete address. Pay the $1.99 redelivery fee within 24 hours to avoid return: http://usps-redelivery-fee.top/confirm" },
    { id: "ceo", title: "CEO gift-card scam", hint: "Hi, this is your CEO. I need you to buy…", text: "Hi, this is your CEO. I need you to buy gift cards for a client urgently. Reply ASAP and keep this confidential." },
    { id: "otp", title: "Legit verification code", hint: "Your verification code is 482913…", text: "Your verification code is 482913. It expires in 10 minutes. If you didn't request this, you can ignore this message." },
    { id: "lure", title: "Polite 'shared document' lure", hint: "Could you take a quick look at this…", text: "Hi Sam, could you take a quick look at this document I shared with you? https://docs-shared-view.000webhostapp.com/login" },
  ];

  const CHALLENGE = [
    { kind: "Link", text: "https://www.microsoft.com/en-us/account", phish: false, why: "The registrable domain is microsoft.com, served over HTTPS." },
    { kind: "Link", text: "http://micros0ft-account-verify.support-team.xyz/login", phish: true, why: "Look-alike brand spelling, hyphens, an abuse-prone .xyz domain and no HTTPS." },
    { kind: "SMS", text: "Your appointment with Dr. Chen is confirmed for Jan 3 at 10:30. Reply C to confirm.", phish: false, why: "No link, no pressure to pay or share credentials." },
    { kind: "SMS", text: "You have an unpaid toll of $6.99. Pay now to avoid a late fee of $50: http://toll-pay-notice.top/billing", phish: true, why: "Small fee + threat of penalty + link to an unrelated .top domain." },
    { kind: "Link", text: "https://github.com/torvalds/linux", phish: false, why: "Well-formed github.com URL with a normal path." },
    { kind: "Link", text: "http://www.google.com@dhl-parcel-tracking.icu/verify", phish: true, why: "Everything before '@' is ignored by browsers; the real host is dhl-parcel-tracking.icu." },
    { kind: "Email", text: "Hi team, the project deadline moved to next Tuesday. Please update your slides before the review.", phish: false, why: "Ordinary workplace message." },
    { kind: "Email", text: "Shared a file with you via OneDrive. Open: https://k3x9-share.000webhostapp.com/outlook/signin", phish: true, why: "Polite lure pointing to a free-hosting page impersonating an Outlook sign-in." },
    { kind: "Link", text: "https://arnazon.com/login", phish: true, why: "'rn' visually imitates 'm' — a classic homoglyph typosquat of amazon.com." },
    { kind: "SMS", text: "Your verification code is 193044. It expires in 10 minutes. If you didn't request this, you can ignore this message.", phish: false, why: "A normal one-time code message that asks for nothing." },
  ];

  // ---------- helpers ----------
  const URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"']+/gi;
  const BARE_DOMAIN_RE = /^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[\/?#][^\s]*)?$/i;
  function extractUrls(text) {
    const found = (text.match(URL_RE) || []).map((u) => u.replace(/[.,;!)\]]+$/, ""));
    return Array.from(new Set(found));
  }
  function detectKind(text, mode) {
    const t = text.trim();
    if (mode === "url") return "url";
    if (mode === "message") return "message";
    if (!/\s/.test(t) && (/^[a-z][a-z0-9+.-]*:\/\//i.test(t) || BARE_DOMAIN_RE.test(t) || /^(\d{1,3}\.){3}\d{1,3}(\/|$)/.test(t))) return "url";
    return "message";
  }
  function band(p) {
    if (p >= 0.65) return { key: "danger", label: "Likely phishing", title: "Don't click. This looks like a phishing attempt." };
    if (p >= 0.35) return { key: "warn", label: "Suspicious", title: "Treat with caution. Several signals don't add up." };
    return { key: "safe", label: "Likely safe", title: "No strong phishing signals found." };
  }
  const BAND_COLOR = { danger: "#f43f5e", warn: "#f59e0b", safe: "#34d399" };

  // ---------- analysis (the "analyst agent") ----------
  function analyze(text, mode) {
    const kind = detectKind(text, mode);
    const steps = [];
    const result = { input: text.trim(), kind, steps };
    if (kind === "url") {
      const url = result.input.split(/\s/)[0];
      const pred = C.predictUrl(M.url, url);
      result.url = url;
      result.urlPred = pred;
      result.prob = pred.prob;
      steps.push({ title: "Parse the link", detail: describeParse(pred.features.parsed) });
      steps.push({ title: "Extract " + C.URL_FEATURES.length + " lexical signals", detail: summarizeSignals(pred) });
      steps.push({ title: "Score with the URL model", detail: "Logistic regression over standardized signals → " + pct(pred.prob) + " phishing probability." });
      steps.push({ title: "Explain the verdict", detail: "Each signal's contribution (weight × standardized value) is ranked so you can see what drove the score." });
    } else {
      const msgPred = C.predictMessage(M.message, result.input);
      const urls = extractUrls(result.input);
      result.msgPred = msgPred;
      result.urls = urls.map((u) => ({ url: u, pred: C.predictUrl(M.url, u) }));
      steps.push({ title: "Read the message", detail: msgPred.tokens.length + " tokens analyzed (words, word pairs and character trigrams, hashed into " + C.MSG_DIM + " features)." });
      steps.push({ title: "Score the language", detail: "Message model → " + pct(msgPred.prob) + " phishing probability based on wording, urgency and requests." });
      if (result.urls.length) {
        const worst = result.urls.reduce((a, b) => (b.pred.prob > a.pred.prob ? b : a));
        result.url = worst.url;
        result.urlPred = worst.pred;
        result.prob = C.fuse(M.fusion, worst.pred.prob, msgPred.prob);
        steps.push({ title: "Find and inspect embedded links", detail: result.urls.length + " link(s) found. Riskiest: " + worst.url + " → URL model " + pct(worst.pred.prob) + "." });
        steps.push({ title: "Fuse both opinions", detail: "A learned stacking layer combines the language score and the link score → " + pct(result.prob) + "." });
      } else {
        result.prob = msgPred.prob;
        steps.push({ title: "Look for embedded links", detail: "No links found, so the verdict relies on the language model alone." });
      }
      steps.push({ title: "Explain the verdict", detail: "Leave-one-word-out attribution highlights which words pushed the score up or down." });
    }
    result.band = band(result.prob);
    steps.push({ title: "Recommend safe next steps", detail: adviceFor(result)[0] });
    return result;
  }

  function describeParse(u) {
    const parts = ["host " + (u.host || "(none)")];
    if (u.userinfo) parts.push("text before '@': " + u.userinfo + " (ignored by browsers)");
    parts.push("registrable domain " + u.registrable);
    if (u.subdomains.length) parts.push(u.subdomains.length + " subdomain level(s)");
    parts.push(u.scheme ? u.scheme.toUpperCase() : "no scheme");
    return parts.join(" · ");
  }
  function summarizeSignals(pred) {
    const risky = pred.contribs.filter((c) => c.contribution > 0.25).sort((a, b) => b.contribution - a.contribution).slice(0, 3);
    return risky.length ? "Strongest risk signals: " + risky.map((c) => c.label.toLowerCase()).join(", ") + "." : "No individual signal stands out as risky.";
  }

  function adviceFor(r) {
    const b = r.band.key;
    if (b === "danger") return [
      "Do not click the link or reply with personal information.",
      "If it claims to be from a company or bank, open that service's official app or type the address yourself.",
      "Report it: forward scam texts to 7726 (SPAM) in many countries, or use your email client's “Report phishing”.",
      "If you already entered a password, change it now and turn on two-factor authentication.",
    ];
    if (b === "warn") return [
      "Don't enter passwords or payment details until you've verified the sender.",
      "Check the underlined registrable domain — it is the only part that decides where a link really goes.",
      "Contact the organization through a channel you already trust, not the contact details in the message.",
    ];
    return [
      "No strong phishing signals were found, but a low score is not a guarantee.",
      "Still avoid entering credentials on pages you reached from an unexpected message.",
    ];
  }

  // ---------- rendering ----------
  function gaugeSvg(p, color) {
    const R = 70, CX = 85, CY = 85;
    const circ = 2 * Math.PI * R;
    const arc = circ * 0.75;
    const offset = arc * (1 - p);
    return '<svg viewBox="0 0 170 170" width="170" height="170" aria-hidden="true">' +
      '<circle class="track" cx="' + CX + '" cy="' + CY + '" r="' + R + '" fill="none" stroke-width="14" stroke-dasharray="' + arc + " " + circ + '" stroke-linecap="round"/>' +
      '<circle class="val" cx="' + CX + '" cy="' + CY + '" r="' + R + '" fill="none" stroke="' + color + '" stroke-width="14" stroke-dasharray="' + arc + " " + circ + '" stroke-dashoffset="' + offset + '"/>' +
      "</svg>";
  }

  function anatomyHtml(pred) {
    const u = pred.features.parsed;
    const bad = pred.prob >= 0.5;
    let html = "";
    const raw = u.raw;
    if (u.scheme) html += '<span class="seg scheme">' + esc(u.scheme) + "://</span>";
    if (u.userinfo) html += '<span class="seg userinfo" title="Browsers ignore everything before @">' + esc(u.userinfo) + "@</span>";
    const labels = u.host.split(".");
    if (u.isIp) {
      html += '<span class="seg domain bad">' + esc(u.host) + "</span>";
    } else {
      const subCount = u.subdomains.length;
      const regLabels = u.registrable.split(".");
      const sub = labels.slice(0, subCount);
      const dom = regLabels[0];
      const suffix = regLabels.slice(1).join(".");
      if (sub.length) html += '<span class="seg sub" title="Subdomain — controlled by whoever owns the domain to its right">' + esc(sub.join(".")) + ".</span>";
      html += '<span class="seg domain' + (bad ? " bad" : "") + '" title="Registrable domain — where the link really goes">' + esc(dom) + "</span>";
      if (suffix) html += '.<span class="seg tld">' + esc(suffix) + "</span>";
    }
    if (u.port) html += ":" + esc(u.port);
    const tail = raw.slice(raw.toLowerCase().indexOf(u.host) + u.host.length + (u.port ? u.port.length + 1 : 0));
    if (tail) html += '<span class="seg path">' + esc(tail) + "</span>";
    const look = pred.features.lookalike;
    let note = '<div class="real-domain">This link really goes to <b>' + esc(u.registrable || u.host) + "</b>";
    if (u.userinfo) note += ' — the “' + esc(u.userinfo) + '” before <b>@</b> is just decoration.';
    else if (u.subdomains.length && pred.features.brandsOutside.length) note += ' — the brand name “' + esc(pred.features.brandsOutside[0]) + '” appears only in the subdomain.';
    else if (look && !look.exact && look.distance <= 2 && u.domain.length >= 4) note += ' — it imitates the brand “' + esc(look.brand) + '”.';
    else note += ".";
    note += "</div>";
    return '<div class="anatomy">' + html + "</div>" +
      '<div class="legend"><span><i style="background:#93c5fd"></i>scheme</span><span><i style="background:#fcd34d"></i>subdomain</span><span><i style="background:#6ee7b7"></i>real domain</span><span><i style="background:#c4b5fd"></i>suffix</span>' + (u.userinfo ? '<span><i style="background:#f43f5e"></i>ignored @ trick</span>' : "") + "</div>" + note;
  }

  const BINARY = new Set(["is_ip", "has_at", "punycode", "suspicious_tld", "shortener", "no_https", "brand_outside_domain", "lookalike_brand", "double_slash_path", "suspicious_ext", "port_nonstandard", "hex_host"]);
  function signalsHtml(pred) {
    const items = pred.contribs.filter((c) => Math.abs(c.contribution) > 0.05).sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, 8);
    const max = Math.max(0.5, ...items.map((c) => Math.abs(c.contribution)));
    if (!items.length) return '<p class="detected">No signal moved the score noticeably.</p>';
    return '<div class="signals">' + items.map((c) => {
      const w = Math.abs(c.contribution) / max * 50;
      const pos = c.contribution > 0;
      const absent = BINARY.has(c.key) && !c.value;
      return '<div class="signal"><span class="name">' + (absent ? '<span class="detected">Not present:</span> ' : "") + esc(c.label) + '</span><span class="bar"><span class="mid"></span><span class="fill ' + (pos ? "pos" : "neg") + '" style="width:' + w + '%"></span></span><span class="num">' + (pos ? "+" : "") + c.contribution.toFixed(2) + "</span></div>";
    }).join("") + "</div>";
  }

  function tokensHtml(msgPred, text) {
    const map = {};
    msgPred.attributions.forEach((a) => { map[a.token] = a.contribution; });
    const max = Math.max(0.2, ...msgPred.attributions.map((a) => Math.abs(a.contribution)));
    const parts = text.split(/(\s+)/);
    return '<div class="tokens">' + parts.map((p) => {
      if (/^\s+$/.test(p)) return "";
      const key = p.toLowerCase().replace(/https?:\/\/\S+|www\.\S+/g, "urltoken").replace(/\b[\w.+-]+@[\w-]+\.[\w.]+\b/g, "emailtoken").replace(/[$€£]\s?\d[\d,.]*/g, "moneytoken").replace(/\d+/g, "numtoken").replace(/^[^a-z0-9!?'$]+|[^a-z0-9!?'$]+$/g, "");
      const c = map[key];
      if (c == null || Math.abs(c) < 0.05) return '<span class="tok">' + esc(p) + "</span>";
      const w = Math.min(1, Math.abs(c) / max).toFixed(2);
      return '<span class="tok ' + (c > 0 ? "hot" : "cool") + '" style="--w:' + w + '" title="' + (c > 0 ? "raises" : "lowers") + " risk by " + Math.abs(c).toFixed(2) + '">' + esc(p) + "</span>";
    }).join(" ") + "</div>";
  }

  function miniModel(name, p) {
    if (p == null) return '<div class="mini"><small>' + name + '</small><b>—</b><div class="meter"><i style="width:0"></i></div></div>';
    const b = band(p);
    return '<div class="mini"><small>' + name + '</small><b style="color:' + BAND_COLOR[b.key] + '">' + pct(p) + '</b><div class="meter"><i style="width:' + pct(p) + ";background:" + BAND_COLOR[b.key] + '"></i></div></div>';
  }

  function renderResult(r) {
    const b = r.band;
    const color = BAND_COLOR[b.key];
    const urlProb = r.urlPred ? r.urlPred.prob : null;
    const msgProb = r.msgPred ? r.msgPred.prob : null;
    let html = '<div class="verdict"><div class="gauge">' + gaugeSvg(r.prob, color) + '<div class="gauge-center"><b style="color:' + color + '">' + pct(r.prob) + "</b><small>phishing risk</small></div></div>" +
      '<div><span class="verdict-label ' + b.key + '">' + b.label + "</span><h2>" + b.title + "</h2><p>" + verdictSentence(r) + '</p><div class="inspected">' + esc(r.input.length > 180 ? r.input.slice(0, 180) + "…" : r.input) + "</div></div></div>";

    html += '<div class="block"><h3>Model opinions <small>' + (r.kind === "url" ? "link input" : "message input") + '</small></h3><div class="models-row">' +
      miniModel("URL model", urlProb) + miniModel("Message model", msgProb) + miniModel(r.kind === "message" && urlProb != null ? "Fused verdict" : "Final verdict", r.prob) + "</div></div>";

    if (r.urlPred) html += '<div class="block"><h3>Link anatomy <small>where it really goes</small></h3>' + anatomyHtml(r.urlPred) + "</div>";
    if (r.urlPred) html += '<div class="block"><h3>Evidence from the link <small>red raises risk · green lowers it</small></h3>' + signalsHtml(r.urlPred) + "</div>";
    if (r.msgPred) html += '<div class="block"><h3>Evidence from the wording <small>hover a word for its effect</small></h3>' + tokensHtml(r.msgPred, r.input) + "</div>";

    html += '<div class="block"><h3>Analyst trace <small>agent steps</small></h3><ol class="agent">' + r.steps.map((s, i) => '<li style="animation-delay:' + i * 90 + 'ms"><span class="n">' + (i + 1) + "</span><div><b>" + esc(s.title) + "</b><span>" + esc(s.detail) + "</span></div></li>").join("") + "</ol></div>";
    html += '<div class="block"><h3>What to do next</h3><ul class="advice">' + adviceFor(r).map((a) => "<li>" + esc(a) + "</li>").join("") + "</ul></div>";
    html += '<div class="result-actions"><button class="btn secondary" id="copy-report">Copy report</button><button class="btn ghost" id="challenge-cta">Test your instincts →</button></div>';

    $("#result").innerHTML = html;
    $("#result").hidden = false;
    $("#result-empty").hidden = true;
    $("#copy-report").addEventListener("click", () => copyReport(r));
    $("#challenge-cta").addEventListener("click", () => showView("challenge"));
  }

  function verdictSentence(r) {
    if (r.kind === "url") {
      const u = r.urlPred.features.parsed;
      if (r.band.key === "safe") return "The URL model found the structure of " + u.registrable + " consistent with legitimate links.";
      return "The URL model rated this link " + pct(r.prob) + " likely to be phishing. Check the real domain below before trusting it.";
    }
    if (r.urlPred) return "The language model and the embedded link were combined by the fusion layer into a " + pct(r.prob) + " risk score.";
    return "Based on its wording alone, the message model rated this " + pct(r.prob) + " likely to be a scam.";
  }

  function copyReport(r) {
    const lines = ["PhishLens report", "Input: " + r.input, "Risk: " + pct(r.prob) + " (" + r.band.label + ")"];
    if (r.urlPred) {
      lines.push("Real domain: " + r.urlPred.features.parsed.registrable);
      r.urlPred.contribs.filter((c) => Math.abs(c.contribution) > 0.05).sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, 5).forEach((c) => lines.push(" - " + c.label + ": " + (c.contribution > 0 ? "+" : "") + c.contribution.toFixed(2)));
    }
    lines.push("Note: decision aid only; verify via official channels.");
    const text = lines.join("\n");
    const done = () => { $("#copy-report").textContent = "Copied ✓"; setTimeout(() => { const b = $("#copy-report"); if (b) b.textContent = "Copy report"; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, done); else done();
  }

  // ---------- history (localStorage only) ----------
  const HKEY = "phishlens.history.v1";
  function loadHistory() { try { return JSON.parse(localStorage.getItem(HKEY) || "[]"); } catch (e) { return []; } }
  function saveHistory(h) { try { localStorage.setItem(HKEY, JSON.stringify(h)); } catch (e) { /* storage unavailable */ } }
  function addHistory(r) {
    const h = loadHistory().filter((x) => x.input !== r.input);
    h.unshift({ input: r.input, prob: r.prob, band: r.band.key, label: r.band.label });
    saveHistory(h.slice(0, 8));
    renderHistory();
  }
  function renderHistory() {
    const h = loadHistory();
    $("#history-panel").hidden = h.length === 0;
    $("#history-list").innerHTML = h.map((x, i) => '<li data-i="' + i + '"><span class="tag ' + x.band + '">' + pct(x.prob) + '</span><span class="txt">' + esc(x.input) + '</span><span class="detected">' + esc(x.label) + "</span></li>").join("");
    $$("#history-list li").forEach((li) => li.addEventListener("click", () => { $("#input").value = h[+li.dataset.i].input; runAnalysis(); window.scrollTo({ top: 0, behavior: "smooth" }); }));
  }

  // ---------- main flow ----------
  let mode = "auto";
  function runAnalysis() {
    const text = $("#input").value;
    if (!text.trim()) { $("#detected-mode").textContent = "Paste something first."; return null; }
    const r = analyze(text, mode);
    $("#detected-mode").textContent = "Detected: " + (r.kind === "url" ? "link" : "message" + (r.urls && r.urls.length ? " with " + r.urls.length + " link(s)" : ""));
    renderResult(r);
    addHistory(r);
    return r;
  }

  function renderPresets() {
    $("#preset-grid").innerHTML = PRESETS.map((p) => '<button class="preset" data-id="' + p.id + '"><b>' + esc(p.title) + "</b><span>" + esc(p.hint) + "</span></button>").join("");
    $$(".preset").forEach((btn) => btn.addEventListener("click", () => {
      const p = PRESETS.find((x) => x.id === btn.dataset.id);
      $$(".preset").forEach((b) => b.classList.toggle("active", b === btn));
      $("#input").value = p.text;
      runAnalysis();
      if (window.innerWidth < 960) $("#result-panel").scrollIntoView({ behavior: "smooth", block: "start" });
    }));
  }

  function renderHeroStats() {
    const m = M.metrics;
    $("#hero-stats").innerHTML = [
      ["<b>" + (m.url.accuracy * 100).toFixed(1) + "%</b>", "URL model accuracy (synthetic held-out)"],
      ["<b>" + (m.message.accuracy * 100).toFixed(1) + "%</b>", "message model accuracy (synthetic held-out)"],
      ["<b>0</b>", "bytes sent to a server"],
      ["<b>3</b>", "inspectable models, no API key"],
    ].map((x) => '<span class="stat-chip">' + x[0] + " " + x[1] + "</span>").join("");
  }

  // batch
  function runBatch() {
    const lines = $("#batch-input").value.split(/\n+/).map((s) => s.trim()).filter(Boolean);
    if (!lines.length) { $("#batch-results").innerHTML = '<p class="detected">Add one URL per line.</p>'; return; }
    const rows = lines.slice(0, 50).map((u) => { const p = C.predictUrl(M.url, u).prob; const b = band(p); return "<tr><td class=\"url\">" + esc(u) + '</td><td><span class="tag ' + b.key + '">' + pct(p) + "</span></td><td>" + b.label + "</td></tr>"; });
    $("#batch-results").innerHTML = '<table class="batch-table">' + rows.join("") + "</table>";
  }

  // ---------- challenge ----------
  const challenge = { i: 0, score: 0, answered: false, log: [] };
  function renderChallenge() {
    const el = $("#challenge");
    if (challenge.i >= CHALLENGE.length) {
      const agree = challenge.log.filter((l) => l.modelCorrect).length;
      el.innerHTML = '<div class="challenge-top"><span>Finished</span><span>Score ' + challenge.score + " / " + CHALLENGE.length + '</span></div>' +
        "<h2>You spotted " + challenge.score + " of " + CHALLENGE.length + " correctly.</h2>" +
        "<p class=\"lede\">PhishLens' models agreed with the correct answer on " + agree + " of " + CHALLENGE.length + ".</p>" +
        '<div class="challenge-actions"><button class="btn primary" id="ch-restart">Play again</button><button class="btn ghost" id="ch-back">Back to analyzer</button></div>';
      $("#ch-restart").addEventListener("click", () => { challenge.i = 0; challenge.score = 0; challenge.log = []; renderChallenge(); });
      $("#ch-back").addEventListener("click", () => showView("analyze"));
      return;
    }
    const q = CHALLENGE[challenge.i];
    el.innerHTML = '<div class="progress"><i style="width:' + (challenge.i / CHALLENGE.length * 100) + '%"></i></div>' +
      '<div class="challenge-top"><span>Question ' + (challenge.i + 1) + " of " + CHALLENGE.length + "</span><span>Score " + challenge.score + "</span></div>" +
      '<div class="challenge-card"><div class="challenge-kind">' + q.kind + "</div>" + esc(q.text) + "</div>" +
      '<div class="challenge-actions"><button class="btn danger-outline" id="ch-phish">🚩 Phishing / scam</button><button class="btn safe-outline" id="ch-safe">✅ Looks legit</button></div>' +
      '<div id="ch-feedback"></div>';
    $("#ch-phish").addEventListener("click", () => answerChallenge(true));
    $("#ch-safe").addEventListener("click", () => answerChallenge(false));
  }
  function answerChallenge(guessPhish) {
    const q = CHALLENGE[challenge.i];
    const correct = guessPhish === q.phish;
    if (correct) challenge.score++;
    const r = analyze(q.text, "auto");
    const modelSaysPhish = r.prob >= 0.5;
    challenge.log.push({ modelCorrect: modelSaysPhish === q.phish });
    $("#ch-feedback").innerHTML = '<div class="feedback ' + (correct ? "ok" : "bad") + '"><b>' + (correct ? "Correct!" : "Not quite.") + "</b> This one is " + (q.phish ? "a phishing / scam attempt" : "legitimate") + ". " + esc(q.why) +
      "<br/>PhishLens scored it <b>" + pct(r.prob) + "</b> (" + r.band.label + ")." +
      '</div><div class="challenge-actions"><button class="btn primary" id="ch-next">' + (challenge.i + 1 < CHALLENGE.length ? "Next →" : "See results") + '</button><button class="btn ghost" id="ch-open">Open in analyzer</button></div>';
    $("#ch-phish").disabled = true; $("#ch-safe").disabled = true;
    $("#ch-next").addEventListener("click", () => { challenge.i++; renderChallenge(); });
    $("#ch-open").addEventListener("click", () => { $("#input").value = q.text; showView("analyze"); runAnalysis(); });
  }

  // ---------- model page ----------
  function renderModelPage() {
    const m = M.metrics;
    const card = (title, desc, met, n) => '<div class="panel model-card"><h2>' + title + "</h2><p>" + desc + '</p><div class="metric-row">' +
      '<div class="metric"><small>Accuracy</small><b>' + (met.accuracy * 100).toFixed(1) + '%</b></div><div class="metric"><small>ROC AUC</small><b>' + met.auc.toFixed(3) + '</b></div>' +
      '<div class="metric"><small>Precision</small><b>' + (met.precision * 100).toFixed(1) + '%</b></div><div class="metric"><small>Recall</small><b>' + (met.recall * 100).toFixed(1) + '%</b></div></div><p>Held-out test examples: ' + n + "</p>";
    let html = "";
    html += '<div class="panel wide" style="grid-column:1/-1"><h2 style="margin-top:0">Pipeline</h2><div class="pipeline">' +
      '<div class="step"><b>1 · Parse</b>Split scheme, userinfo (@), host, registrable domain, path and query — without contacting the site.</div>' +
      '<div class="step"><b>2 · Featurize</b>24 lexical URL signals and hashed word / bigram / character-trigram features for messages.</div>' +
      '<div class="step"><b>3 · Score</b>Two logistic-regression models estimate phishing probability independently.</div>' +
      '<div class="step"><b>4 · Fuse</b>A stacking layer learns how to combine link and language evidence.</div>' +
      '<div class="step"><b>5 · Explain</b>Per-signal contributions and leave-one-word-out attributions show why.</div></div></div>';
    html += card("URL model", "Logistic regression over 24 standardized lexical features such as brand-in-subdomain, look-alike spelling, abuse-prone TLDs, IP hosts and HTTPS.", m.url, m.sizes.urlTest) + "</div>";
    html += card("Message model", "Logistic regression over " + C.MSG_DIM + " hashed n-gram features from SMS and email text, with sublinear term frequency and L2 normalization.", m.message, m.sizes.msgTest) + "</div>";
    html += card("Fusion layer", "A second-level logistic regression over the two base models' log-odds, trained on messages that contain links.", m.fusion, m.fusion.n) + "</div>";

    const ws = C.URL_FEATURES.map((f, i) => ({ label: f[1], w: M.url.weights[i] })).sort((a, b) => Math.abs(b.w) - Math.abs(a.w));
    const maxW = Math.max(...ws.map((x) => Math.abs(x.w)));
    html += '<div class="panel wide" style="grid-column:1/-1"><h2 style="margin-top:0">Learned URL weights</h2><p style="color:#c3cee0;font-size:14px">Positive weights push toward “phishing”, negative weights toward “legitimate”. Features with zero weight were not informative in the training data.</p><div class="weights">' +
      ws.map((x) => '<div class="weight"><span>' + esc(x.label) + '</span><span class="bar"><span class="mid"></span><span class="fill ' + (x.w >= 0 ? "pos" : "neg") + '" style="width:' + (Math.abs(x.w) / maxW * 50) + '%"></span></span></div>').join("") + "</div></div>";

    html += '<div class="panel wide" style="grid-column:1/-1"><h2 style="margin-top:0">Responsible AI notes & limitations</h2><ul class="limits">' +
      "<li><b>Training data:</b> models were trained on synthetic examples generated from templates of common phishing and everyday-message patterns (" + m.sizes.urlTrain + " URLs and " + m.sizes.msgTrain + " messages for training). Held-out scores measure performance on similar synthetic data, not on the whole real-world internet.</li>" +
      "<li><b>No network lookups:</b> PhishLens never visits a link, so it cannot see page content, redirects, certificates or domain age. A clean-looking URL can still host a scam.</li>" +
      "<li><b>Privacy:</b> everything runs locally. Recent checks are kept only in this browser's localStorage and can be cleared anytime.</li>" +
      "<li><b>Decision aid:</b> scores are probabilities, not verdicts. When in doubt, verify through an official channel.</li>" +
      "<li><b>Reproducible:</b> training/train.js regenerates model.js deterministically from a fixed random seed.</li></ul></div>";
    $("#model-grid").innerHTML = html;
  }

  // ---------- navigation ----------
  function showView(name) {
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
    $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === name));
    if (name === "challenge") renderChallenge();
    window.scrollTo({ top: 0 });
  }

  function init() {
    renderPresets();
    renderHeroStats();
    renderHistory();
    renderModelPage();
    $$(".tab").forEach((t) => t.addEventListener("click", () => showView(t.dataset.view)));
    $$(".mode").forEach((b) => b.addEventListener("click", () => { mode = b.dataset.mode; $$(".mode").forEach((x) => x.classList.toggle("active", x === b)); if ($("#input").value.trim()) runAnalysis(); }));
    $("#analyze-btn").addEventListener("click", runAnalysis);
    $("#clear-btn").addEventListener("click", () => { $("#input").value = ""; $("#detected-mode").textContent = ""; $("#result").hidden = true; $("#result-empty").hidden = false; $$(".preset").forEach((b) => b.classList.remove("active")); $("#input").focus(); });
    $("#input").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); runAnalysis(); } });
    $("#batch-btn").addEventListener("click", runBatch);
    $("#history-clear").addEventListener("click", () => { saveHistory([]); renderHistory(); });
    // Deep link: ?demo=typo runs a preset, handy for judges and screenshots.
    const demo = new URLSearchParams(location.search).get("demo");
    if (demo) { const p = PRESETS.find((x) => x.id === demo); if (p) { $("#input").value = p.text; runAnalysis(); } }
    const view = new URLSearchParams(location.search).get("view");
    if (view && $("#view-" + view)) showView(view);
  }
  window.PhishLensApp = { analyze, PRESETS };
  document.addEventListener("DOMContentLoaded", init);
})();

