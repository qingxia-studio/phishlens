
// Trains PhishLens' models on synthetic-but-realistic data generated from templates,
// evaluates on a held-out split, and writes app/model.js.
// Run: node training/train.js
const fs = require("fs");
const path = require("path");
const C = require("../app/core.js");

const rnd = C.mulberry32(20261225);
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
const chance = (p) => rnd() < p;
const randStr = (n, alphabet = "abcdefghijklmnopqrstuvwxyz0123456789") => Array.from({ length: n }, () => alphabet[Math.floor(rnd() * alphabet.length)]).join("");
const randWord = () => pick(["blue","river","stone","maple","cloud","pixel","north","silver","orbit","cedar","lunar","harbor","ember","quartz","falcon","meadow","summit","willow","cobalt","delta"]);
const ri = (a, b) => a + Math.floor(rnd() * (b - a + 1));

const LEGIT_DOMAINS = ["google.com","github.com","wikipedia.org","nytimes.com","amazon.com","paypal.com","apple.com","microsoft.com","bbc.co.uk","reddit.com","stackoverflow.com","linkedin.com","dropbox.com","spotify.com","netflix.com","chase.com","irs.gov","mit.edu","stanford.edu","shopify.com","airbnb.com","booking.com","zoom.us","slack.com","notion.so","figma.com","canva.com","khanacademy.org","coursera.org","who.int","un.org","weather.com","espn.com","medium.com","wordpress.com","cloudflare.com","mozilla.org","python.org","npmjs.com","developer.mozilla.org","docs.google.com","drive.google.com","mail.google.com","outlook.live.com","accounts.google.com","login.microsoftonline.com","signin.aws.amazon.com","wellsfargo.com","bankofamerica.com","coinbase.com","dhl.com","fedex.com","usps.com","harvard.edu","ox.ac.uk","gov.uk","canada.ca","youtube.com","twitch.tv","discord.com","adobe.com","salesforce.com","atlassian.net","gitlab.com","bitbucket.org","duckduckgo.com","archive.org","nih.gov","cdc.gov","mayoclinic.org","webmd.com","ikea.com","target.com","walmart.com","ebay.com","etsy.com","alibaba.com"];
const LEGIT_PATHS = ["/","/about","/help/account","/login","/signin","/account/security","/products/12345","/wiki/Photosynthesis","/search?q=machine+learning","/blog/2026/12/how-to-study","/settings/privacy","/docs/api/reference","/watch?v=dQw4w9WgXcQ","/user/repo/issues/42","/cart","/checkout","/support/contact","/news/world/article-2026","/verify-email?token=8f3a9c2b1d","/password/reset?token=aa91bd","/secure/dashboard","/billing/invoices/2026-11","/jobs/engineering","/events/hackathon","/download/app","/en-us/store","/questions/1234/how-does-https-work"];
const PHISH_BRANDS = ["paypal","apple","microsoft","google","amazon","netflix","facebook","instagram","chase","wellsfargo","coinbase","binance","dropbox","linkedin","outlook","icloud","dhl","fedex","usps","whatsapp","steam","roblox","hsbc","metamask","irs"];
const BAD_TLDS = ["tk","ml","ga","cf","gq","xyz","top","click","link","work","buzz","icu","cyou","sbs","bond","rest","cfd"];
const NEUTRAL_TLDS = ["com","net","org","info","online","site","live","cc","su","ru","cn","pw"];
const ACTIONS = ["login","signin","verify","secure","account","update","confirm","password","wallet","unlock","suspended","billing","recover","support","validate","kyc","refund"];
const FREE_HOSTS = ["weebly.com","000webhostapp.com","wixsite.com","blogspot.com","web.app","firebaseapp.com","pages.dev","netlify.app","glitch.me","repl.co","herokuapp.com","github.io","godaddysites.com","square.site"];

function legitUrl() {
  const d = pick(LEGIT_DOMAINS);
  const scheme = chance(0.93) ? "https" : "http";
  let p = pick(LEGIT_PATHS);
  if (chance(0.25)) p += (p.includes("?") ? "&" : "?") + pick(["utm_source=newsletter&utm_medium=email", "ref=home", "lang=en", "page=2", "id=" + ri(1, 99999)]);
  if (chance(0.08)) p = "/" + randWord() + "-" + randWord() + "/" + randWord();
  let host = (chance(0.35) ? "www." : "") + d;
  if (chance(0.12)) host = pick(["support.","help.","shop.","blog.","developer.","m.","secure.","account."]) + d;
  if (chance(0.04)) host = randStr(ri(6, 10)) + "." + d; // legit but random-looking host (hard negative)
  return scheme + "://" + host + (p === "/" && chance(0.5) ? "" : p);
}

function typo(brand) {
  const op = pick(["drop", "swap", "dup", "lookalike", "insert"]);
  const i = ri(1, brand.length - 2);
  if (op === "drop") return brand.slice(0, i) + brand.slice(i + 1);
  if (op === "dup") return brand.slice(0, i) + brand[i] + brand.slice(i);
  if (op === "swap" && i + 1 < brand.length) return brand.slice(0, i) + brand[i + 1] + brand[i] + brand.slice(i + 2);
  if (op === "lookalike") {
    const map = { o: "0", l: "1", i: "1", e: "3", a: "4", s: "5", m: "rn" };
    for (let k = 0; k < brand.length; k++) if (map[brand[k]] && chance(0.7)) return brand.slice(0, k) + map[brand[k]] + brand.slice(k + 1);
    return brand + "s";
  }
  return brand.slice(0, i) + pick("abcdefghijklmnopqrstuvwxyz".split("")) + brand.slice(i);
}

function phishUrl() {
  const b = pick(PHISH_BRANDS);
  const act = pick(ACTIONS);
  const act2 = pick(ACTIONS);
  const tldBad = chance(0.55) ? pick(BAD_TLDS) : pick(NEUTRAL_TLDS);
  const scheme = chance(0.55) ? "http" : "https";
  const kind = ri(0, 11);
  switch (kind) {
    case 0: return scheme + "://" + b + "-" + act + "-" + pick(["center","team","service","online","portal"]) + "." + tldBad + "/" + act2;
    case 1: return scheme + "://" + b + "." + act + "." + randWord() + "-" + randWord() + "." + tldBad + "/" + pick(["index.php","login","home"]);
    case 2: return scheme + "://" + typo(b) + "." + tldBad + "/" + act + (chance(0.5) ? ".php" : "");
    case 3: return scheme + "://" + ri(1, 223) + "." + ri(0, 255) + "." + ri(0, 255) + "." + ri(1, 254) + "/" + b + "/" + act + ".php";
    case 4: return scheme + "://" + pick([b + "-", b + "-" + act + "-", randWord() + "-"]) + pick(FREE_HOSTS) + "/" + act;
    case 5: return scheme + "://" + randStr(ri(4, 9)) + "." + pick(FREE_HOSTS) + "/" + (chance(0.5) ? b + "/" : "") + act;
    case 6: return scheme + "://" + pick(["www.","login.",""]) + pick(LEGIT_DOMAINS) + "@" + randWord() + "-" + act + "." + tldBad + "/" + b;
    case 7: return scheme + "://" + randStr(ri(12, 24), "abcdef0123456789") + "." + tldBad + "/" + act;
    case 8: return scheme + "://" + b + act + pick(["secure","online","id","hq"]) + "." + tldBad + "/" + randStr(6) + "?" + pick(["email=","user=","id="]) + randStr(8);
    case 9: return scheme + "://" + pick(["xn--pypal-4ve","xn--80ak6aa92e","xn--appl-43d","xn--micrsoft-q4a"]) + "." + tldBad + "/" + act;
    case 10: return "https://" + b + "-" + act + ".com/" + pick(["home","signin",""]) ; // https + plausible TLD (hard positive)
    default: return scheme + "://" + randWord() + "." + tldBad + "/" + (chance(0.5) ? "wp-content/" : "") + b + "/" + act + "/" + (chance(0.4) ? "setup.exe" : "index.html") + (chance(0.3) ? "?redirect=" + encodeURIComponent("https://" + b + ".com") : "");
  }
}

const NAMES = ["Alex","Sam","Jordan","Taylor","Priya","Wei","Maria","Omar","Chen","Liam","Sofia","Noah"];
const LEGIT_MSG = [
  () => "Hey " + pick(NAMES) + ", are we still on for lunch tomorrow? I can book the table near campus.",
  () => "Hi " + pick(NAMES) + ", attached are the notes from today's lecture. Let me know if the diagrams are readable.",
  () => "Your order #" + ri(10000, 99999) + " has shipped and should arrive by " + pick(["Monday","Thursday","Friday"]) + ". Track it from your account on our website.",
  () => "Reminder: the study group meets in the library at " + pick(["3","4","5"]) + "pm. Bring your laptop if you can.",
  () => "Thanks for signing up for the " + pick(["photography","robotics","chess"]) + " club newsletter. This month we cover " + pick(["night shots","line sensors","openings"]) + ".",
  () => "Hi team, the project deadline moved to next " + pick(["Tuesday","Wednesday"]) + ". Please update your slides before the review.",
  () => "Mom said dinner is at 7. Can you pick up milk on the way home?",
  () => "Your appointment with Dr. " + pick(NAMES) + " is confirmed for " + pick(["Jan 3","Feb 12","Mar 8"]) + " at 10:30. Reply C to confirm or call the office to reschedule.",
  () => "Your verification code is " + ri(100000, 999999) + ". It expires in 10 minutes. If you didn't request this, you can ignore this message.",
  () => "Hi " + pick(NAMES) + ", I reviewed your pull request and left a few comments about the tests. Looks good overall!",
  () => "The library book you reserved is now available for pickup at the front desk until Friday.",
  () => "Happy birthday " + pick(NAMES) + "! Hope you have a wonderful day. Let's celebrate this weekend.",
  () => "Your monthly statement is ready. Log in to your account at https://www." + pick(["chase.com","paypal.com","bankofamerica.com"]) + "/statements to view it.",
  () => "Security alert: a new sign-in to your " + pick(["Google","Apple","Microsoft"]) + " account on " + pick(["Windows","Mac","Android"]) + ". If this was you, no action is needed.",
  () => "Can you send me the link to the shared doc? I want to add my section tonight.",
  () => "Class is cancelled today because the professor is sick. Check the portal for the makeup date.",
  () => "Thanks for your payment of $" + ri(10, 200) + ". Your receipt is attached for your records.",
  () => "We received your support ticket #" + ri(1000, 9999) + ". A team member will reply within 2 business days.",
  () => "Are you coming to the hackathon kickoff? I'll save you a seat near the front.",
  () => "Your package is out for delivery today. Please make sure someone is available to receive it.",
  () => "Hi, this is " + pick(NAMES) + " from the career office. Your resume review is scheduled for Thursday at 2pm.",
  () => "Great job on the presentation today! The judges really liked the demo.",
  () => "Don't forget to submit the assignment before midnight. The upload link is on the course page.",
  () => "Your subscription renews on January 5. You can manage your plan anytime in account settings.",
  () => "Here is the article I mentioned about " + pick(["solar panels","sleep","urban gardens"]) + ": https://www." + pick(["nytimes.com","bbc.co.uk","medium.com"]) + "/" + randWord() + "/" + randWord(),
  () => "Shared the repo with you: https://github.com/" + randWord() + "/" + randWord() + "-project. Review when you get a chance.",
  () => "Lecture recording is up: https://" + pick(["zoom.us","youtube.com"]) + "/watch?v=" + randStr(11) + ". Slides are on the course page.",
  () => "Check the docs at https://developer.mozilla.org/en-US/docs/Web/" + pick(["API","CSS","JavaScript"]) + " before the lab.",
  () => pick(["hello","hi","hey","thanks!","ok","see you tomorrow","sounds good","lol","on my way","call me later?","good morning","yes", "no worries", "see you at " + pick(["5","6","noon"])]),
  () => "Photos from the trip: https://drive.google.com/drive/folders/" + randStr(12) + " Enjoy!",
  () => "Your receipt from " + pick(["Etsy","IKEA","Target"]) + ": https://www." + pick(["etsy.com","ikea.com","target.com"]) + "/orders/" + ri(100000, 999999),
];
const PHISH_MSG = [
  () => "URGENT: Your " + pick(["bank","PayPal","Apple ID"]) + " account has been suspended due to unusual activity. Verify your identity immediately: " + phishUrl(),
  () => "Congratulations! You have won a $" + pick(["500","1,000","2,500"]) + " " + pick(["gift card","Walmart voucher","Amazon prize"]) + ". Claim now before it expires: " + phishUrl(),
  () => "Dear customer, your package could not be delivered due to an incomplete address. Update your details and pay the $" + pick(["1.99","2.50","0.30"]) + " fee: " + phishUrl(),
  () => pick(["IRS","Tax office"]) + " notice: you are eligible for a refund of $" + ri(100, 999) + ". Submit your information within 24 hours to avoid penalties " + phishUrl(),
  () => "Your " + pick(["Netflix","Spotify"]) + " payment failed. Update your billing information now or your account will be closed: " + phishUrl(),
  () => "Hi, this is " + pick(["your CEO","the director"]) + ". I need you to buy " + pick(["gift cards","iTunes cards"]) + " for a client urgently. Reply ASAP and keep this confidential.",
  () => "Final warning: your mailbox is full and will be deactivated today. Click here to verify your password and keep your account " + phishUrl(),
  () => pick(["Mum","Dad"]) + ", I lost my phone. This is my new number. Can you transfer $" + pick(["300","800","1,500"]) + " for an emergency? I'll explain later.",
  () => "Your crypto wallet has been locked for security reasons. Restore access by confirming your recovery phrase at " + phishUrl(),
  () => "You have an unpaid toll of $" + pick(["6.99","4.50"]) + ". Pay now to avoid a late fee of $50: " + phishUrl(),
  () => "Unusual sign-in detected on your " + pick(["Microsoft","Google"]) + " account from Russia. If this wasn't you, secure your account immediately: " + phishUrl(),
  () => "Work from home opportunity! Earn $" + pick(["300","500"]) + " per day with just 2 hours. No experience needed. Message us on WhatsApp to start today.",
  () => "Your account will be suspended within 24 hours. Confirm your login details to avoid deactivation " + phishUrl(),
  () => "Dear user, we noticed suspicious activity. Verify your identity now to unlock your account: " + phishUrl(),
  () => "You have been selected for a free " + pick(["iPhone 17","PS6","MacBook"]) + "! Just pay shipping. Claim your reward here " + phishUrl(),
  () => "Your parcel is on hold at customs. Pay the clearance fee to release it: " + phishUrl(),
  () => "Action required: your " + pick(["DHL","FedEx","USPS"]) + " delivery failed. Reschedule and confirm your address within 12 hours " + phishUrl(),
  () => "Exclusive airdrop! Connect your wallet and claim " + pick(["500","1000"]) + " free tokens before the timer ends " + phishUrl(),
  () => "This is the " + pick(["police","tax authority"]) + ". A warrant has been issued. Pay the fine immediately to avoid arrest. Call this number now.",
  () => "Your password expires today. Keep your current password by signing in here: " + phishUrl(),
  () => "Invoice attached. Your subscription of $" + pick(["399","499"]) + " will be charged. If you did not authorize this, call support immediately to cancel.",
  () => "Hello dear, I saw your profile and would love to chat. Click to see my private photos " + phishUrl(),
];
const HARD_LEGIT = [
  () => "Your " + pick(["PayPal","bank"]) + " account password was changed successfully. If you did not make this change, contact support through the app.",
  () => "Urgent: the lab report is due tonight! Please verify your section in the shared sheet before 11pm.",
  () => "Security notice: please update your password before the end of the semester as part of the university policy.",
  () => "Congrats on winning the hackathon prize! The organizers will email you about payout details next week.",
  () => "Your verification link: https://accounts.google.com/signin/verify?continue=mail",
  () => "Reminder from the bank: your card ending 4412 expires next month. A new card will be mailed to you.",
];
const HARD_PHISH = [
  () => "Hi " + pick(NAMES) + ", could you take a quick look at this document I shared with you? " + phishUrl(),
  () => "Here is the photo from the party last night " + phishUrl(),
  () => "Following up on our conversation, please review the attached file and sign in to view it " + phishUrl(),
  () => "Your receipt is ready. View details: " + phishUrl(),
  () => "Shared a file with you via OneDrive. Open: " + phishUrl(),
];

const URL_RE = /(https?:\/\/[^\s]+|www\.[^\s]+)/gi;
function extractUrls(msg) { return (msg.match(URL_RE) || []).map((u) => u.replace(/[.,!)]+$/, "")); }

function trainLogReg(X, y, opts) {
  const { epochs, lr, l2, dim } = opts;
  const w = new Float64Array(dim); let b = 0;
  const n = X.length;
  for (let ep = 0; ep < epochs; ep++) {
    const gw = new Float64Array(dim); let gb = 0;
    for (let i = 0; i < n; i++) {
      const xi = X[i];
      let z = b;
      for (let j = 0; j < dim; j++) z += w[j] * (xi[j] || 0);
      const err = C.sigmoid(z) - y[i];
      gb += err;
      for (let j = 0; j < dim; j++) if (xi[j]) gw[j] += err * xi[j];
    }
    for (let j = 0; j < dim; j++) w[j] -= lr * (gw[j] / n + l2 * w[j]);
    b -= lr * gb / n;
  }
  return { w: Array.from(w), b };
}
function metrics(probs, ys, thr = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  probs.forEach((p, i) => { const pred = p >= thr ? 1 : 0; if (pred && ys[i]) tp++; else if (pred && !ys[i]) fp++; else if (!pred && !ys[i]) tn++; else fn++; });
  const pairs = probs.map((p, i) => [p, ys[i]]).sort((a, b) => a[0] - b[0]);
  let rankSum = 0; pairs.forEach((pr, idx) => { if (pr[1]) rankSum += idx + 1; });
  const pos = ys.filter(Boolean).length, neg = ys.length - pos;
  const auc = (rankSum - pos * (pos + 1) / 2) / (pos * neg);
  return { accuracy: (tp + tn) / ys.length, precision: tp / (tp + fp || 1), recall: tp / (tp + fn || 1), f1: 2 * tp / (2 * tp + fp + fn || 1), auc, tp, fp, tn, fn, n: ys.length };
}
function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }
function uniq(a) { const s = new Set(); return a.filter((d) => { if (s.has(d.x)) return false; s.add(d.x); return true; }); }

// URL dataset
const urlData = [];
for (let i = 0; i < 3000; i++) urlData.push({ x: legitUrl(), y: 0 });
for (let i = 0; i < 3000; i++) urlData.push({ x: phishUrl(), y: 1 });
const urlUniq = shuffle(uniq(urlData));
const urlSplit = Math.floor(urlUniq.length * 0.8);
const urlTrain = urlUniq.slice(0, urlSplit), urlTest = urlUniq.slice(urlSplit);

const featKeys = C.URL_FEATURES.map((f) => f[0]);
const rawVec = (u) => { const f = C.urlFeatures(u); return featKeys.map((k) => f.values[k]); };
const trainRaw = urlTrain.map((d) => rawVec(d.x));
const mean = featKeys.map((_, j) => trainRaw.reduce((s, r) => s + r[j], 0) / trainRaw.length);
const std = featKeys.map((_, j) => Math.sqrt(trainRaw.reduce((s, r) => s + (r[j] - mean[j]) ** 2, 0) / trainRaw.length) || 1);
const standardize = (r) => r.map((v, j) => (v - mean[j]) / std[j]);
const urlModel = trainLogReg(trainRaw.map(standardize), urlTrain.map((d) => d.y), { dim: featKeys.length, epochs: 800, lr: 0.3, l2: 1e-3 });
const urlModelObj = { weights: urlModel.w, bias: urlModel.b, mean, std };
const urlMetrics = metrics(urlTest.map((d) => C.predictUrl(urlModelObj, d.x).prob), urlTest.map((d) => d.y));

// Message dataset
const msgData = [];
for (let i = 0; i < 2500; i++) msgData.push({ x: chance(0.15) ? pick(HARD_LEGIT)() : pick(LEGIT_MSG)(), y: 0 });
for (let i = 0; i < 2500; i++) msgData.push({ x: chance(0.18) ? pick(HARD_PHISH)() : pick(PHISH_MSG)(), y: 1 });
const msgUniq = shuffle(uniq(msgData));
const msgSplit = Math.floor(msgUniq.length * 0.8);
const msgTrain = msgUniq.slice(0, msgSplit), msgTest = msgUniq.slice(msgSplit);
const msgModel = trainLogReg(msgTrain.map((d) => C.messageVector(d.x).vec), msgTrain.map((d) => d.y), { dim: C.MSG_DIM, epochs: 1500, lr: 3.0, l2: 1e-5 });
const msgModelObj = { weights: msgModel.w.map((v) => Math.round(v * 1e5) / 1e5), bias: msgModel.b };
const msgMetrics = metrics(msgTest.map((d) => C.predictMessage(msgModelObj, d.x).prob), msgTest.map((d) => d.y));

function urlScoreForMessage(msg) {
  const urls = extractUrls(msg);
  if (!urls.length) return null;
  return Math.max(...urls.map((u) => C.predictUrl(urlModelObj, u).prob));
}
const fusionRows = [], fusionY = [];
for (const d of msgTrain) {
  const up = urlScoreForMessage(d.x);
  if (up == null) continue;
  fusionRows.push([C.logit(up), C.logit(C.predictMessage(msgModelObj, d.x).prob)]);
  fusionY.push(d.y);
}
const fusionModel = trainLogReg(fusionRows, fusionY, { dim: 2, epochs: 500, lr: 0.2, l2: 1e-3 });
const fusionObj = { weights: fusionModel.w, bias: fusionModel.b };
const fusedTest = msgTest.filter((d) => urlScoreForMessage(d.x) != null);
const fusionMetrics = metrics(fusedTest.map((d) => C.fuse(fusionObj, urlScoreForMessage(d.x), C.predictMessage(msgModelObj, d.x).prob)), fusedTest.map((d) => d.y));

const round = (o) => JSON.parse(JSON.stringify(o, (k, v) => typeof v === "number" ? Math.round(v * 1e4) / 1e4 : v));
const out = {
  version: "1.0.0",
  trainedAt: "2026-12-25",
  url: round(urlModelObj),
  message: round(msgModelObj),
  fusion: round(fusionObj),
  metrics: round({ url: urlMetrics, message: msgMetrics, fusion: fusionMetrics, sizes: { urlTrain: urlTrain.length, urlTest: urlTest.length, msgTrain: msgTrain.length, msgTest: msgTest.length, fusionTrain: fusionRows.length } }),
  featureNames: C.URL_FEATURES,
};
fs.writeFileSync(path.join(__dirname, "../app/model.js"), "// Generated by training/train.js. Do not edit by hand.\nwindow.PHISHLENS_MODEL = " + JSON.stringify(out) + ";\n");
console.log(JSON.stringify(out.metrics, null, 2));
console.log("fusion", fusionObj);
featKeys.forEach((k, i) => console.log(k.padEnd(22), urlModel.w[i].toFixed(3)));
const samples = ["https://www.paypal.com/signin", "http://paypal-secure-login.tk/verify", "https://github.com/torvalds/linux", "http://192.168.1.10/apple/login.php", "https://paypa1.com/account", "https://www.google.com.secure-update.xyz/login", "https://en.wikipedia.org/wiki/Phishing", "https://accounts.google.com/signin"];
for (const s of samples) console.log(s, C.predictUrl(urlModelObj, s).prob.toFixed(3));
const ms = ["Hey, are we still on for lunch tomorrow?", "URGENT: Your account has been suspended. Verify immediately: http://paypal-login.tk/verify", "Your verification code is 482913. It expires in 10 minutes.", "Hi Sam, could you take a quick look at this document I shared with you? http://docs-share.xyz/login"];
for (const s of ms) console.log(s.slice(0, 60), C.predictMessage(msgModelObj, s).prob.toFixed(3));

