# PhishLens — See the hook before you click

PhishLens is a private, on-device phishing and scam analyst that runs entirely in the browser. Paste a suspicious link, SMS, or email and it returns a risk score, a map of where the link really goes, the evidence behind the score, a step-by-step analyst trace, and safe next steps.

**No login. No API key. No server calls. No build step.** Everything, including the machine-learning models, is static HTML/CSS/JavaScript.

## Why

Phishing and SMS scams ("smishing") are among the most common attacks on students and families. Most checkers send the suspicious link to a cloud service, which is slow, needs connectivity, and means sharing private messages. PhishLens keeps the analysis on the user's own device and explains its reasoning so people learn to spot the tricks themselves.

## Features

- **Link analysis** with a logistic-regression model over 24 lexical URL signals: brand names placed in a subdomain, look-alike spellings (`paypa1`, `arnazon`), abuse-prone TLDs, IP-address hosts, the `@` userinfo trick, punycode, HTTPS, suspicious keywords, and more.
- **Message analysis** with a logistic-regression model over 4,096 hashed word, bigram, and character-trigram features, for SMS and email text.
- **Learned fusion**: when a message contains links, a stacking layer (a second logistic regression over the two models' log-odds) combines the language score and the riskiest link score.
- **Explainability**: per-signal contribution bars (weight × standardized value) for links, and leave-one-word-out attributions that highlight the words that pushed a message's score up or down.
- **Link anatomy map** that visually separates scheme, subdomain, the real registrable domain, and suffix, and calls out `@` tricks and brand impersonation.
- **Analyst trace**: a transparent, step-by-step record of what the analyzer did.
- **8 one-click presets** covering real-world tricks (typosquatting, brand-in-subdomain, `@` trick, fake delivery SMS, CEO gift-card scam, legit one-time codes, shared-document lures).
- **Batch scan** for a list of links, **local history** (localStorage only), and **Copy report**.
- **Spot the Phish**: a 10-question game that compares your instinct with the model's verdict.
- **How the AI works**: pipeline, held-out metrics, learned feature weights, and responsible-AI limitations.
- Responsive layout for desktop and mobile. Deep links: `?demo=typo`, `?view=model`, `?view=challenge`.

## Run locally

```bash
# any static file server works
python3 -m http.server 8080 --directory .
# then open http://localhost:8080
```

Or just open `index.html` directly in a browser.

## Project structure

```
index.html        UI shell
styles.css        Responsive styling
core.js           URL parser, feature extraction, model math (shared by browser and trainer)
model.js          Trained weights + held-out metrics (generated)
app.js            UI, analyst trace, explanations, challenge game
```

The training script `training/train.js` (in the source bundle, outside the deployed `app/` folder) regenerates `model.js` deterministically from a fixed seed:

```bash
node training/train.js
```

## Models and evaluation

| Model | Held-out accuracy | ROC AUC | Held-out examples |
| --- | --- | --- | --- |
| URL model (24 lexical features) | 97.6% | 0.997 | 1,132 |
| Message model (4,096 hashed n-grams) | 100.0% | 1.000 | 567 |
| Fusion layer (stacking) | 100.0% | 1.000 | 480 |

Training data is **synthetic**: URLs and messages generated from templates of common phishing patterns and everyday messages, with deliberately harder cases mixed in (for example legitimate links containing "login" or "verify", and polite phishing lures). Held-out scores therefore measure performance on similar synthetic data, not on the whole real-world internet. Treat them as a sanity check, not a real-world guarantee.

## Responsible use and limitations

- PhishLens never visits a link, so it cannot inspect page content, redirects, certificates, or domain age. A clean-looking URL can still host a scam.
- Scores are probabilities, not verdicts. Verify through an official app or a website you open yourself.
- Nothing you paste leaves your browser. Recent checks are stored only in localStorage and can be cleared.
- PhishLens is a decision aid and an educational tool, not a replacement for browser or email-provider protections.

## AI tools disclosure

The code, copy, synthetic training templates, and documentation were developed with the assistance of an AI coding assistant (Grok Bot). The phishing-detection models themselves are classical machine-learning models trained from scratch in this repository; no third-party AI API is called at runtime.

## License

MIT

