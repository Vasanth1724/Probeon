"""
Runs the analysis one step at a time (no server) and writes each step name to
debug_progress.txt BEFORE it runs (flushed to disk). If the process or the terminal is
killed, open debug_progress.txt: its last line shows which step was running.

From the backend folder:
    python debug_analyze.py https://github.com                    # control run
    python debug_analyze.py https://github.com --skip=ssl,whois   # skip network lookups
    python debug_analyze.py                                       # first URL of the live feed
Nothing is ever opened in a browser.
"""
import faulthandler
import os
import sys

faulthandler.enable()
LOG = "debug_progress.txt"
open(LOG, "w").close()

args = [a for a in sys.argv[1:] if not a.startswith("--")]
skip = set()
for a in sys.argv[1:]:
    if a.startswith("--skip="):
        skip = set(a.split("=", 1)[1].split(","))


def log(text):
    print(text, flush=True)
    with open(LOG, "a") as f:
        f.write(text + "\n")
        f.flush()
        os.fsync(f.fileno())


def step(name):
    log(f"[running] {name}")


def done(result=""):
    log(f"[ok]      {result}")


if args:
    url = args[0]
else:
    import urllib.request
    req = urllib.request.Request("https://openphish.com/feed.txt", headers={"User-Agent": "Probeon/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:        # in memory, nothing saved
        url = next(l.strip() for l in r.read().decode("utf-8", "ignore").splitlines() if l.startswith("http"))
log("URL: " + url.replace("http", "hxxp", 1).replace(".", "[.]"))

step("import modules")
from app.core.url_security import validate_url
from app.ml.feature_extractor import extract_features
from app.ml.model_loader import model, feature_columns
from app.services import feed_check
from app.services.brand_check import find_impersonation
from app.services.shared_hosting import check_shared_hosting
from app.services.ssl_checker import get_ssl_info
from app.services.tranco_service import get_rank
from app.services.whois_service import get_whois_info
done()

step("validate_url (DNS lookup)")
target = validate_url(url)
done(f"resolves={target.resolves} ips={len(target.ips)}")

step("extract_features")
extract_features(target.url)
done()

step("tranco rank")
done(get_rank(target.url))

step("brand check")
done(find_impersonation(target.url))

step("shared hosting")
done(check_shared_hosting(target.url))

step("feed lookup")
done(feed_check.lookup(target.url))

if "whois" in skip:
    log("[skipped] WHOIS / RDAP")
else:
    step("WHOIS / RDAP (contacts the site's registry)")
    try:
        done(get_whois_info(target.url).get("status"))
    except Exception as e:
        done(f"failed: {type(e).__name__}")

if "ssl" in skip or not target.resolves:
    log("[skipped] SSL check")
else:
    step("SSL check (contacts the site itself on port 443)")
    try:
        done(get_ssl_info(f"https://{target.hostname}", target.ips[0]).get("status"))
    except Exception as e:
        done(f"failed: {type(e).__name__}")

if "full" in skip:
    log("[skipped] full analyze_website")
else:
    step("full analyze_website")
    from app.services.analyzer import analyze_website
    done(analyze_website(url)["final_decision"])

log("\nAll steps finished without a crash.")