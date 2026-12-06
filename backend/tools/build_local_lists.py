"""
Builds extension/data/lists.json for the extension's local-first checks.

Run from the backend folder:
    python tools/build_local_lists.py ../extension/data/lists.json

Contents: the Tranco top 20,000 domains (rank = position), plus every site where
anyone can host pages (Public Suffix List "private" section + our own list), so the
extension never treats someone's free-hosted page as "the popular site itself".
"""
import csv
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.getcwd())
from app.services.shared_hosting import EXTRA_PLATFORMS, PATH_PLATFORMS  # noqa: E402

TRANCO = "app/ml/dataset/tranco.csv"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
TOP_N = 20000


def parse_private_suffixes(text: str):
    out, inside = set(), False
    for line in text.splitlines():
        line = line.strip()
        if "===BEGIN PRIVATE DOMAINS===" in line:
            inside = True
        elif "===END PRIVATE DOMAINS===" in line:
            inside = False
        elif inside and line and not line.startswith("//") and not line.startswith("!"):
            out.add(line.lstrip("*.").lower())
    return sorted(out)


def main(out_path):
    top = []
    with open(TRANCO, newline="") as f:
        for row in csv.reader(f):
            try:
                int(row[0])
            except (ValueError, IndexError):
                continue
            top.append(row[1].strip().lower())
            if len(top) >= TOP_N:
                break

    platforms = set(EXTRA_PLATFORMS) | set(PATH_PLATFORMS)
    try:
        with urllib.request.urlopen(PSL_URL, timeout=30) as r:
            platforms |= set(parse_private_suffixes(r.read().decode("utf-8", "ignore")))
    except Exception as e:
        print(f"WARNING: could not download the Public Suffix List ({e}). "
              "Only the built-in platform list is used.")

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        json.dump({"generated": int(time.time()), "top": top, "platforms": sorted(platforms)}, f)
    print(f"Wrote {out_path}: {len(top)} top domains, {len(platforms)} platform suffixes")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../extension/data/lists.json")
