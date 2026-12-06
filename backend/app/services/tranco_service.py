import csv
import os

import tldextract

_TRANCO_FILE = "app/ml/dataset/tranco.csv"
_TOP = {}

# include_psl_private_domains=True treats github.io, blogspot.com, herokuapp.com,
# vercel.app ... as public suffixes. So "evil.github.io" becomes its own
# registered domain and does NOT inherit the rank of "github.io".
_extract = tldextract.TLDExtract(include_psl_private_domains=True)

if os.path.exists(_TRANCO_FILE):
    with open(_TRANCO_FILE, newline="") as f:
        for row in csv.reader(f):
            try:
                rank, domain = int(row[0]), row[1].strip().lower()
            except (ValueError, IndexError):
                continue  # header or bad row
            if rank > 100000:
                break
            _TOP[domain] = rank
else:
    print(f"WARNING: {_TRANCO_FILE} not found, Tranco check disabled.")


def get_rank(url: str):
    """Rank if the registered domain is in the top 100k, else None (never a penalty)."""
    ext = _extract(url)
    if not ext.suffix or not ext.domain:
        return None
    return _TOP.get(f"{ext.domain}.{ext.suffix}".lower())
