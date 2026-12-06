# Deploying Probeon (Render, free plan to start)

I could not run Docker in my environment, so the Docker build itself is untested.
The first build on Render is the real test; send me the build log if it fails.

## 1. Prepare locally (in `backend`, with the venv active)

1. Pin the exact library versions the model was trained with:
   `pip freeze > requirements.txt`
   (Unpinned versions can load the model differently or fail.)
2. Shrink the Tranco file: `python tools/trim_tranco.py`
3. Check these exist (they are needed to serve predictions and must be committed):
   `app/ml/xgboost_phishing_model.pkl`, `app/ml/feature_columns.pkl`, `app/ml/dataset/tranco.csv`
4. Run the tests: `python -m pytest -q tests`

## 2. Put the project on GitHub

From the repo root (the folder that contains `backend` and `extension`):
1. Copy `render.yaml` and `.gitignore` from this kit into that folder; copy
   `backend/Dockerfile` and `backend/.dockerignore` into `backend`.
2. `git status` and check that `.env`, `venv/`, `*.zip` and the big CSV files are NOT listed.
3. `git add . && git commit -m "Deploy kit" && git push`

## 3. Create the service on Render

1. render.com, sign up (GitHub login is fine), then New, then Blueprint.
2. Select your Probeon repository. Render reads `render.yaml`. Click Apply.
3. Wait for the build (several minutes the first time). When it says Live, open
   `https://probeon-api.onrender.com/` (your URL may differ). You should see the welcome message.
4. Test `POST https://<your-url>/analyze` from `/docs` with `https://github.com`.

## 4. Point the extension at it

In `extension/background.js` change:  `const API_BASE = "https://<your-url>";`
In `extension/manifest.json` replace `"http://127.0.0.1:8000/*"` with `"https://<your-url>/*"`.
Reload the extension and test.

## Known limits of the free plan

- The service sleeps after about 15 minutes without requests, and waking takes about a minute.
  During that time the extension shows no result for unknown sites. Popular sites are decided
  on the device, so they are not affected.
- Memory is small. If the build or the service runs out of memory, upgrade the plan.
- Check Render's current pricing page for the free-hours limit and the cheapest always-on plan
  before you publish the extension. Upgrade before real users arrive.

## What the server stores

Nothing about visitors is saved by the app: it does not log the analyzed addresses.
The host's own request logs may record IP addresses; state that in your privacy policy.
