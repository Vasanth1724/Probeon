# Probeon: phishing and website trust checker

Probeon is a Chrome extension plus a Python API that tells you, while you browse, whether a website looks **safe**, **suspicious**, or like **phishing**, and explains why.

> It reduces risk, it does not guarantee safety. See [Limits](#limits).

## What it does

- A toolbar badge: **OK** (likely safe), **!** (be careful), **X** (likely phishing), **?** (not enough information).
- **Local-first**: popular sites (Tranco top 20,000) and addresses already reported as phishing are decided inside the browser. Nothing is sent.
- **Unknown sites**: only the site name (never the page path) goes to the API, which looks at domain age, certificate, brand imitation and hosting.
- **Page checks in the browser**: a page that asks for a password but presents itself as a brand it is not (for example a fake PayPal login) triggers a red warning bar.
- User controls: pause, "trust this site", "report a mistake".

## How it works

```mermaid
flowchart TD
    A[Page opens] --> B{Reported phishing?<br/>hashed feed, on device}
    B -- yes --> R[Likely phishing]
    B -- no --> C{Popular site?<br/>top 20k, on device}
    C -- yes --> S[Likely safe]
    C -- no --> D[Send site name to API]
    D --> E[Validate URL and block private addresses]
    E --> F[Offline checks: popularity, brand imitation,<br/>free-hosting, feed, ML on hostname]
    F --> G[WHOIS/RDAP + SSL, cached]
    G --> H[Decision engine]
    H --> I[Likely safe / Be careful / Likely phishing / Not enough info]
    A --> J[Page checks in the browser:<br/>password box + brand mismatch]
    J --> K[Can only raise the warning]
```

The **decision engine** is rule-based and explainable. The machine-learning model (XGBoost on 27 hostname features) is a deliberately **weak signal**: it can never decide a verdict alone. Strong evidence (popularity, domain age, certificate, reported phishing, brand imitation) outranks it. A site on a free hosting platform never inherits the platform's reputation.

## What I learned: the model looked great and was wrong

The first model, trained on the PhiUSIIL dataset with a random split, flagged `chatgpt.com` as phishing at 99.89% confidence. Debugging showed it was not detecting phishing. It was detecting **dataset artifacts**:

| Shortcut the model learned | How I found it | Fix |
|---|---|---|
| "has `www.` = legitimate" | `www.chatgpt.com` scored 0.997, `chatgpt.com` scored 0.001 | Normalize URLs |
| "has a path = phishing" | Deep legitimate URLs (GitHub, Wikipedia) all scored 0.000 | Train on the hostname only |
| "has a subdomain = phishing" | `account.amazon.jobs` scored 99.68% phishing | Treat ML as a weak signal; rules and reputation decide |

After removing the shortcuts and splitting by domain (so the same domain is never in both train and test), the honest numbers on the host-only model were about **83 to 84% accuracy, 4% of legitimate hosts wrongly flagged, and about 35% of phishing hosts missed**. That is why the final system relies on reputation signals, feeds and rules instead of the classifier.

## Results (small test, see caveats)

Measured with the phishing-feed lookup switched off, using real URLs from the OpenPhish community feed and popular sites from Tranco ranks 1,000 to 5,000:

| Set | Result |
|---|---|
| 50 reported phishing URLs | 50 of 50 flagged (about 16% clear "likely phishing", the rest "be careful"), **0 called safe** |
| 50 popular sites | 84% likely safe, 14% "be careful" (platform and infrastructure domains), 2% blocked by the safety checks, **0 called phishing** |

Caveats: the sample is small (50 + 50) and the popular-site set is easy for a reputation-based system. This is a smoke test, not a benchmark. A larger evaluation is planned.

## Security design of the API

- URL validation and **SSRF protection**: only http(s), no private, loopback, link-local or multicast addresses, every DNS answer checked, and the validated IP is the one that is connected to.
- Rate limiting, request size limits, timeouts, no redirects followed.
- Reported phishing URLs are never contacted by the server. Feed data is stored only as **SHA-256 hashes**.
- WHOIS and SSL results are cached by domain name for a limited time.

## Limits

- A brand-new phishing site with no brand tricks and no feed entry usually shows "be careful", not "phishing".
- A trusted site that is hacked, or a phishing page hosted on a big platform, can look safe.
- Small legitimate sites can be flagged "be careful".
- The free server tier sleeps when idle, so unknown sites can take about a minute the first time.

## Project layout

```
backend/    FastAPI service (app/), tests, tools (list builder, trimmer)
extension/  Chrome extension (Manifest V3), its tests, store packager
store/      Privacy policy and store listing text
render.yaml Render blueprint, backend/Dockerfile
```

## Run it locally

Backend (Python 3.14):
```
cd backend
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python -m pytest -q tests
python -m uvicorn app.main:app --reload
```
The trained model files are in `backend/app/ml/`. The training dataset is not in the repo: download the **PhiUSIIL Phishing URL dataset** from the UCI Machine Learning Repository to retrain.

Extension:
1. `python tools/build_local_lists.py ../extension/data/lists.json` (from `backend`; needs `app/ml/dataset/tranco.csv`).
2. In Chrome open `chrome://extensions`, turn on Developer mode, **Load unpacked**, choose the `extension` folder.
3. For a local server, set `API_BASE` in `extension/background.js` to `http://127.0.0.1:8000`.

Extension tests: `node --test tests/*.test.js` (the content and popup tests need `npm install jsdom`).

## Deployment

The API runs in Docker on Render (`render.yaml`, `backend/Dockerfile`). `extension/build_store_zip.py` builds the clean Chrome Web Store package.

## Privacy

See [store/PRIVACY_POLICY.md](store/PRIVACY_POLICY.md). Summary: popular and reported sites are checked on the device, only the site name is sent otherwise, and the app does not store the sites you visit.

## Credits and data sources

- PhiUSIIL Phishing URL dataset (UCI Machine Learning Repository)
- [Tranco](https://tranco-list.eu) top sites ranking
- [OpenPhish](https://openphish.com) community feed (non-commercial use)
- Public Suffix List
