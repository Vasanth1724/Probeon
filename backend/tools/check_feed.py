"""
Checks that the OpenPhish lookup works. Run from the backend folder, with the server
running (feed lookup ON):
    python check_feed.py

It downloads the feed IN MEMORY (nothing is saved), takes 3 URLs and sends them to
your own API as TEXT. It never opens the sites. Do not open the URLs.
"""
import json
import os
import urllib.request

HASHES = "app/ml/dataset/openphish.hashes"
API = "http://127.0.0.1:8000/analyze"

if not os.path.exists(HASHES):
    raise SystemExit(f"{HASHES} does not exist yet. With the server running, send any request "
                     "from /docs (for example https://github.com), wait 20 seconds, and run "
                     "this again.")

req = urllib.request.Request("https://openphish.com/feed.txt", headers={"User-Agent": "Probeon/1.0"})
with urllib.request.urlopen(req, timeout=30) as r:
    urls = [l.strip() for l in r.read().decode("utf-8", "ignore").splitlines() if l.startswith("http")][:3]

for u in urls:
    body = json.dumps({"url": u}).encode()
    rq = urllib.request.Request(API, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(rq, timeout=90) as r:
        d = json.load(r)
    shown = u.replace("http", "hxxp", 1).replace(".", "[.]")
    print(f"{d['final_decision']:18s} feed_match={d.get('feed_match')}  {shown}")