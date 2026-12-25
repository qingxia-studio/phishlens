// Shared feature extraction + model math for PhishLens.
// Runs in the browser (window.PhishLensCore) and in Node (module.exports) so the
// model is trained on exactly the same features the browser computes.
(function (root) {
  "use strict";

  // ---------- deterministic PRNG ----------
  function mulberry32(seed) {
    let a = seed >>> 0;
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function hash32(str) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }

  // ---------- URL parsing (no network, pure string analysis) ----------
  const MULTI_SUFFIX = new Set(["co.uk","org.uk","ac.uk","gov.uk","co.jp","com.au","net.au","org.au","co.in","com.br","com.cn","com.mx","co.nz","co.za","com.sg","com.tr","co.kr"]);
  const SUSPICIOUS_TLDS = new Set(["tk","ml","ga","cf","gq","xyz","top","zip","mov","click","link","work","country","kim","science","party","gdn","review","stream","xin","buzz","rest","fit","cam","icu","cyou","sbs","bond","lol","monster","quest","cfd"]);
  const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","ow.ly","buff.ly","cutt.ly","rb.gy","shorturl.at","rebrand.ly","tiny.cc"]);
  const BRANDS = ["paypal","apple","microsoft","google","amazon","netflix","facebook","instagram","chase","wellsfargo","bankofamerica","coinbase","binance","dropbox","linkedin","outlook","office365","icloud","dhl","fedex","usps","whatsapp","steam","roblox","irs","hsbc","citibank","americanexpress","walmart","ebay","docusign","metamask","blockchain"];
  const ACTION_WORDS = ["login","signin","sign-in","verify","verification","secure","security","account","update","confirm","password","wallet","unlock","suspend","suspended","billing","recover","authenticate","support","alert","validate","kyc","refund","invoice","payment"];
  const LOOKALIKE = { "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a", "$": "s" };

  function safeDecode(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

  function parseUrl(raw) {
    let s = String(raw || "").trim();
    if (!s) return null;
    let scheme = "";
    const m = s.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    if (m) { scheme = m[1].toLowerCase(); s = s.slice(m[0].length); }
    else if (/^\/\//.test(s)) s = s.slice(2);
    // strip anything that is not part of a URL if user pasted "check this: http..."
    s = s.split(/\s/)[0];
    let userinfo = "";
    const slash = s.search(/[\/?#]/);
    let authority = slash === -1 ? s : s.slice(0, slash);
    let rest = slash === -1 ? "" : s.slice(slash);
    const at = authority.lastIndexOf("@");
    if (at !== -1) { userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
    let port = "";
    let host = authority;
    const pm = authority.match(/:(\d+)$/);
    if (pm && !authority.startsWith("[")) { port = pm[1]; host = authority.slice(0, -pm[0].length); }
    host = host.toLowerCase().replace(/\.$/, "");
    let path = rest, query = "", fragment = "";
    const hi = path.indexOf("#");
    if (hi !== -1) { fragment = path.slice(hi + 1); path = path.slice(0, hi); }
    const qi = path.indexOf("?");
    if (qi !== -1) { query = path.slice(qi + 1); path = path.slice(0, qi); }
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host) || host.startsWith("[");
    const labels = host.split(".").filter(Boolean);
    let suffixLen = 1;
    if (labels.length >= 3 && MULTI_SUFFIX.has(labels.slice(-2).join("."))) suffixLen = 2;
    const tld = labels.length ? labels[labels.length - 1] : "";
    const domain = (!isIp && labels.length > suffixLen) ? labels[labels.length - 1 - suffixLen] : (labels[0] || "");
    const registrable = (!isIp && labels.length >= suffixLen + 1) ? labels.slice(-(suffixLen + 1)).join(".") : host;
    const subdomains = (!isIp && labels.length > suffixLen + 1) ? labels.slice(0, labels.length - suffixLen - 1) : [];
    return { raw: String(raw || "").trim(), scheme, userinfo, host, port, path, query, fragment, isIp, labels, tld, domain, registrable, subdomains };
  }

  function entropy(str) {
    if (!str) return 0;
    const counts = {};
    for (const c of str) counts[c] = (counts[c] || 0) + 1;
    let e = 0;
    for (const k in counts) { const p = counts[k] / str.length; e -= p * Math.log2(p); }
    return e;
  }
  function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    if (!m) return n; if (!n) return m;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      prev = cur;
    }
    return prev[n];
  }
  function deLookalike(s) {
    let out = s.replace(/rn/g, "m").replace(/vv/g, "w");
    out = out.replace(/[013457@$]/g, (c) => LOOKALIKE[c] || c);
    return out;
  }
  // Closest brand to the registrable domain label (typosquat / lookalike detection)
  function brandLookalike(domain) {
    const d = domain.replace(/-/g, "");
    const norm = deLookalike(d);
    let best = null;
    for (const b of BRANDS) {
      if (d === b) return { brand: b, distance: 0, exact: true };
      const dist = Math.min(levenshtein(d, b), levenshtein(norm, b));
      if (!best || dist < best.distance) best = { brand: b, distance: dist, exact: false };
    }
    return best;
  }
  function brandsIn(text) {
    const t = deLookalike(text.toLowerCase());
    return BRANDS.filter((b) => t.includes(b));
  }

  const URL_FEATURES = [
    ["url_length", "URL length"],
    ["host_length", "Hostname length"],
    ["dot_count", "Dots in hostname"],
    ["subdomain_count", "Subdomain depth"],
    ["hyphen_host", "Hyphens in hostname"],
    ["digit_ratio_host", "Digit ratio in hostname"],
    ["host_entropy", "Hostname randomness (entropy)"],
    ["is_ip", "IP address used as host"],
    ["has_at", "'@' in authority (userinfo trick)"],
    ["punycode", "Punycode / internationalized domain"],
    ["suspicious_tld", "Abuse-prone top-level domain"],
    ["shortener", "URL shortener"],
    ["no_https", "Not using HTTPS"],
    ["action_words", "Login/verify keywords in URL"],
    ["brand_outside_domain", "Brand name outside the real domain"],
    ["lookalike_brand", "Domain looks like a known brand"],
    ["path_length", "Path length"],
    ["encoded_chars", "Percent-encoded characters"],
    ["double_slash_path", "'//' inside path"],
    ["suspicious_ext", "Executable / archive extension"],
    ["port_nonstandard", "Non-standard port"],
    ["query_length", "Query string length"],
    ["hex_host", "Hex-looking hostname"],
    ["many_params", "Many query parameters"],
  ];

  function urlFeatures(raw) {
    const u = parseUrl(raw);
    if (!u) return null;
    const host = u.host;
    const digits = (host.match(/\d/g) || []).length;
    const full = u.raw;
    const outside = [u.subdomains.join("."), u.path, u.query, u.userinfo].join(" ").toLowerCase();
    const brandsOutside = brandsIn(outside).filter((b) => !u.registrable.includes(b));
    const look = u.isIp ? null : brandLookalike(u.domain);
    const lookalike = look && !look.exact && look.distance <= 2 && u.domain.length >= 4 ? 1 : 0;
    const lowerFull = full.toLowerCase();
    const actionCount = ACTION_WORDS.filter((w) => lowerFull.includes(w)).length;
    const values = {
      url_length: Math.min(full.length, 250) / 50,
      host_length: Math.min(host.length, 120) / 20,
      dot_count: Math.max(0, u.labels.length - 1),
      subdomain_count: u.subdomains.length,
      hyphen_host: (host.match(/-/g) || []).length,
      digit_ratio_host: host.length ? digits / host.length * 4 : 0,
      host_entropy: entropy(host.replace(/\./g, "")),
      is_ip: u.isIp ? 1 : 0,
      has_at: u.userinfo ? 1 : 0,
      punycode: host.includes("xn--") ? 1 : 0,
      suspicious_tld: SUSPICIOUS_TLDS.has(u.tld) ? 1 : 0,
      shortener: SHORTENERS.has(u.registrable) ? 1 : 0,
      no_https: u.scheme === "http" ? 1 : 0, // a missing scheme is neutral, not evidence of plain HTTP
      action_words: Math.min(actionCount, 5),
      brand_outside_domain: Math.min(brandsOutside.length, 2),
      lookalike_brand: lookalike,
      path_length: Math.min(u.path.length, 200) / 40,
      encoded_chars: Math.min((full.match(/%[0-9a-f]{2}/gi) || []).length, 10) / 2,
      double_slash_path: u.path.slice(1).includes("//") ? 1 : 0,
      suspicious_ext: /\.(exe|scr|zip|rar|iso|apk|msi|jar|bat|hta)(\?|$)/i.test(u.path) ? 1 : 0,
      port_nonstandard: u.port && u.port !== "80" && u.port !== "443" ? 1 : 0,
      query_length: Math.min(u.query.length, 300) / 60,
      hex_host: !u.isIp && /[0-9a-f]{10,}/.test(host.replace(/\./g, "")) && /\d/.test(host) ? 1 : 0,
      many_params: Math.min((u.query.match(/&/g) || []).length, 8) / 2,
    };
    return { parsed: u, values, lookalike: look, brandsOutside };
  }

  // ---------- message features: hashed word + char n-grams, signed hashing ----------
  const MSG_DIM = 4096;
  const STOP = new Set(["the","a","an","and","or","to","of","in","on","for","is","it","this","that","with","at","by","be","as","are","was"]);

  function tokenizeMessage(text) {
    const t = String(text || "").toLowerCase()
      .replace(/https?:\/\/\S+|www\.\S+/g, " urltoken ")
      .replace(/\b[\w.+-]+@[\w-]+\.[\w.]+\b/g, " emailtoken ")
      .replace(/[$€£]\s?\d[\d,.]*/g, " moneytoken ")
      .replace(/\d+/g, " numtoken ");
    return t.split(/[^a-z0-9!?'$]+/).filter((w) => w && w.length < 30);
  }
  function messageVector(text) {
    const toks = tokenizeMessage(text);
    const vec = new Float64Array(MSG_DIM);
    const add = (feat) => {
      const h = hash32(feat);
      const idx = h % MSG_DIM;
      const sign = (h >>> 31) & 1 ? -1 : 1;
      vec[idx] += sign;
    };
    for (let i = 0; i < toks.length; i++) {
      add("w:" + toks[i]);
      if (i + 1 < toks.length) add("b:" + toks[i] + "_" + toks[i + 1]);
      const w = "^" + toks[i] + "$";
      for (let k = 0; k + 3 <= w.length; k++) add("c:" + w.slice(k, k + 3));
    }
    // sublinear tf + l2 norm
    let norm = 0;
    for (let i = 0; i < MSG_DIM; i++) { if (vec[i]) { vec[i] = Math.sign(vec[i]) * (1 + Math.log(Math.abs(vec[i]))); norm += vec[i] * vec[i]; } }
    norm = Math.sqrt(norm) || 1;
    for (let i = 0; i < MSG_DIM; i++) vec[i] /= norm;
    return { vec, toks };
  }

  // ---------- linear models ----------
  function sigmoid(z) { return 1 / (1 + Math.exp(-z)); }

  function predictUrl(model, raw) {
    const f = urlFeatures(raw);
    if (!f) return null;
    const contribs = [];
    let z = model.bias;
    URL_FEATURES.forEach(([key, label], i) => {
      const x = f.values[key];
      const xs = (x - model.mean[i]) / model.std[i];
      const c = xs * model.weights[i];
      z += c;
      contribs.push({ key, label, value: x, contribution: c });
    });
    return { prob: sigmoid(z), logit: z, contribs, features: f };
  }

  function predictMessage(model, text) {
    const { vec, toks } = messageVector(text);
    let z = model.bias;
    const active = [];
    for (let i = 0; i < MSG_DIM; i++) if (vec[i]) { z += vec[i] * model.weights[i]; active.push(i); }
    // Per-token attribution by leave-one-token-out on unique words
    const words = [];
    const seen = new Set();
    for (const t of toks) { if (!seen.has(t) && !STOP.has(t)) { seen.add(t); words.push(t); } }
    const attributions = words.slice(0, 80).map((w) => {
      const reduced = toks.filter((t) => t !== w).join(" ");
      const { vec: v2 } = messageVector(reduced);
      let z2 = model.bias;
      for (let i = 0; i < MSG_DIM; i++) if (v2[i]) z2 += v2[i] * model.weights[i];
      return { token: w, contribution: z - z2 };
    }).sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
    return { prob: sigmoid(z), logit: z, attributions, tokens: toks };
  }

  function logit(p) { const q = Math.min(Math.max(p, 1e-6), 1 - 1e-6); return Math.log(q / (1 - q)); }

  // Stacking fusion: logistic regression over the two base-model logits.
  function fuse(fusion, urlProb, msgProb) {
    if (urlProb == null && msgProb == null) return null;
    if (msgProb == null) return urlProb;
    if (urlProb == null) return msgProb;
    const z = fusion.bias + fusion.weights[0] * logit(urlProb) + fusion.weights[1] * logit(msgProb);
    return sigmoid(z);
  }

  const api = { mulberry32, hash32, parseUrl, urlFeatures, URL_FEATURES, messageVector, predictUrl, predictMessage, fuse, sigmoid, logit, levenshtein, brandLookalike, MSG_DIM, BRANDS, entropy, safeDecode };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PhishLensCore = api;
})(typeof window !== "undefined" ? window : globalThis);
