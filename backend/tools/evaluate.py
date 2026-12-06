"""
Probeon evaluation: real phishing URLs (OpenPhish feed) vs popular sites (Tranco).

Start the server with the feed lookup OFF, otherwise the test just measures the
lookup (the phishing URLs come from the same feed):
    PROBEON_DISABLE_FEED=1 python -m uvicorn app.main:app --reload
Then, in a second terminal, from the backend folder:
    python evaluate.py 50

It only sends URL TEXT to your own API. It never opens the sites in a browser.
Do NOT click or visit the URLs it prints.
"""
import csv
import os
import json
import random
import sys
import time
import urllib.error
import urllib.request
from collections import Counter

API = os.environ.get("PROBEON_API", "http://127.0.0.1:8000").rstrip("/") + "/analyze"
FEED = "https://openphish.com/feed.txt"
TRANCO = "app/ml/dataset/tranco.csv"


def find_tranco():
    """Find tranco.csv whether the script is run from backend/ or backend/tools/."""
    from pathlib import Path
    here = Path(__file__).resolve().parent
    for base in [Path.cwd(), here, *here.parents]:
        if (base / TRANCO).exists():
            return str(base / TRANCO)
    sys.exit(f"Cannot find {TRANCO}. Run this from the backend folder:  python tools/evaluate.py")

N = int(sys.argv[1]) if len(sys.argv) > 1 else 50


def analyze(url, retries=3):
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            API, data=json.dumps({"url": url}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)["final_decision"]
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                time.sleep(20)          # rate limited: wait, then retry
                continue
            return f"HTTP {e.code}"
        except Exception as e:
            return f"error ({type(e).__name__})"


def defang(u):
    return u.replace("http", "hxxp", 1).replace(".", "[.]")


def run(name, urls):
    results = []
    for i, u in enumerate(urls, 1):
        results.append((u, analyze(u)))
        print(f"\r{name}: {i}/{len(urls)}", end="", flush=True)
        time.sleep(1.1)          # stay under the 60/minute rate limit
    print()
    return results


# ---- make sure the API is up before doing anything ----
try:
    urllib.request.urlopen(API.replace("/analyze", "/"), timeout=5).read()
except Exception as e:
    sys.exit(f"Cannot reach the API at {API} ({type(e).__name__}: {e}).\n"
             "Start the server in another terminal first:\n"
             "  cd ~/Projects/Probeon/backend && python -m uvicorn app.main:app --reload")
first = analyze("https://github.com")
if first != "Likely Legitimate":
    sys.exit(f"Test request for https://github.com returned: {first}. "
             "Check the server terminal for an error, then run again.")

# ---- phishing set ----
with urllib.request.urlopen(FEED, timeout=30) as r:
    feed = [l.strip() for l in r.read().decode().splitlines() if l.startswith("http")]
random.seed(1)
phish = run("phishing", random.sample(feed, min(N, len(feed))))

# ---- legitimate set: Tranco ranks 1000-5000 ----
with open(find_tranco(), newline="") as f:
    rows = [(int(r[0]), r[1]) for r in csv.reader(f) if r and r[0].isdigit()]
pool = ["https://" + d for rank, d in rows if 1000 <= rank <= 5000]
legit = run("legitimate", random.sample(pool, min(N, len(pool))))


def summary(title, results):
    print(f"\n{title}")
    for decision, count in Counter(d for _, d in results).most_common():
        print(f"  {decision:20s} {count:3d}  ({100 * count / len(results):.0f}%)")


summary("Phishing URLs (want Likely Phishing / Needs Review)", phish)
summary("Popular sites (want Likely Legitimate)", legit)

print("\nDANGEROUS MISSES (phishing marked Likely Legitimate):")
for u, d in phish:
    if d == "Likely Legitimate":
        print("  ", defang(u))
print("\nFALSE ALARMS (popular sites marked Likely Phishing):")
for u, d in legit:
    if d == "Likely Phishing":
        print("  ", u)

print("\nPOPULAR SITES NOT MARKED LEGITIMATE (check why):")
for u, d in legit:
    if d != "Likely Legitimate":
        print("  ", d, u)