# PhishLens — See the hook before you click

**Tagline:** A private, on-device AI analyst that explains why a link, SMS, or email looks like phishing, without sending what you paste anywhere.

## Inspiration

Phishing links and scam texts are the attacks students, parents, and grandparents actually meet every week: "your parcel is on hold", "your account has been suspended", "Hi, this is your CEO, buy gift cards". The tricks are visual and linguistic: `paypa1.com`, `paypal.com.secure-login-update.tk`, `www.apple.com@account-unlock.xyz`. Most people were never taught how to read a URL, and most online checkers ask you to upload the suspicious message to someone else's server.

We wanted a tool that is instant, private, and teaches while it protects.

## What it does

Paste a link, SMS, or email, or click one of eight real-world presets. Within a second PhishLens shows:

- A **risk score** and verdict (Likely safe / Suspicious / Likely phishing).
- A **link anatomy map** that highlights the registrable domain, the only part that decides where a link really goes, and calls out tricks such as a brand name hidden in a subdomain or text before an `@`.
- **Evidence bars** showing which signals raised or lowered the risk, and **word highlights** showing which words made a message look like a scam.
- An **analyst trace**: the steps the analyzer took, from parsing to scoring, fusion, explanation, and advice.
- **Safe next steps**, such as verifying through an official app and reporting scam texts.

It also includes a **batch scanner**, a local-only history, a **Spot the Phish** training game, and a **How the AI works** page with metrics, learned weights, and limitations.

## How we built it

PhishLens is a fully static web app (HTML, CSS, vanilla JavaScript) with three machine-learning models trained from scratch:

1. **URL model**: logistic regression over 24 standardized lexical features extracted by our own URL parser (no network requests).
2. **Message model**: logistic regression over 4,096 hashed word, bigram, and character-trigram features with sublinear term frequency and L2 normalization.
3. **Fusion layer**: a stacking logistic regression that learns how to combine the link and language scores when a message contains links.

The models were trained in Node.js on synthetic data generated from templates of common phishing and everyday-message patterns, evaluated on a held-out split, and exported as a small `model.js` file. The browser uses exactly the same feature code as the trainer (`core.js`).

Held-out results on synthetic data: URL model 97.6% accuracy (ROC AUC 0.997), message model 100% accuracy, fusion 100% accuracy. Because the data is synthetic, these numbers are a sanity check rather than a claim about real-world performance, and the app says so.

## Explainability and responsible AI

- Every verdict can be traced to feature contributions or word attributions.
- All inference happens locally; nothing pasted is uploaded, and history stays in the browser.
- Limitations are disclosed in the app: no page content, redirects, certificate, or domain-age checks, and scores are probabilities, not guarantees.

## Challenges we ran into

- Parsing URLs the way browsers do, including the `@` userinfo trick and multi-part suffixes like `co.uk`.
- Detecting look-alike domains such as `paypa1` and `arnazon` (where "rn" imitates "m").
- Making explanations honest: a binary signal that is *absent* can still lower the risk, so the UI labels those as "Not present".
- Keeping short, harmless messages like "see you tomorrow" from looking suspicious, which we improved with more training examples and longer training.

## What we learned

Small, transparent models can be genuinely useful when the features and explanations are designed around how people are actually deceived, and privacy can be a feature rather than a trade-off.

## What's next

- Optional, privacy-preserving checks such as domain age via public RDAP, only if the user opts in.
- More languages for scam messages.
- A browser extension that analyzes links on hover, still fully on-device.

## Judging alignment

**SLAY HACKS** (theme: build bold, think beyond, create with AI; real-world challenges)
- Innovation and Originality: explainable, privacy-first phishing analysis that combines link anatomy, language evidence, and a learned fusion layer in the browser.
- Technical Implementation: three trained models, shared feature code, deterministic training, and a polished responsive UI with zero dependencies.
- Real World Impact: phishing and smishing affect everyone; the Spot the Phish game builds lasting awareness.
- AI Integration and Responsible Use: real trained ML models, transparent explanations, local inference, disclosed limitations.
- User Experience and Presentation: one-click presets give a result in seconds, on desktop and mobile.

**GenHacks**: track **AI, Agentic Systems, Cybersecurity, and Dev Tools**
- Impact: helps people avoid credential theft and financial scams.
- Technical execution: custom models, fusion, explainability, and UI built during the hackathon.
- Creativity: an on-device "analyst" that shows its reasoning step by step.
- Presentation: clear project page, screenshots, and demo.

## Built with

HTML5, CSS3, JavaScript, logistic regression, n-gram feature hashing, model stacking

## AI tools disclosure

An AI coding assistant (Grok Bot) was used to help write code, generate synthetic training templates, draft copy, and prepare documentation. The detection models are classical machine-learning models trained from scratch in this project. No third-party AI API or API key is used at runtime.

