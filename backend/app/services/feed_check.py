"""
Lookup against the OpenPhish community feed (currently reported phishing URLs).

The feed is downloaded IN MEMORY and only SHA-256 HASHES of the addresses are saved
(app/ml/dataset/openphish.hashes). No phishing URL is ever written to disk as text,
so antivirus / OS malware scanners have nothing to flag, and the file is useless to
anyone who finds it.

- Refreshed in the background when older than 6 hours. A failed download never
  breaks an analysis.
- Matching ignores scheme, "www.", query string and fragment.
- PROBEON_DISABLE_FEED=1 switches the lookup off (use it when evaluating with the
  same feed, otherwise the test just measures the lookup).

The OpenPhish community feed is free for non-commercial use; check their terms
before deploying a public service.
"""
import hashlib
import os
import threading
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

FEED_URL = "https://openphish.com/feed.txt"
HASH_FILE = "app/ml/dataset/openphish.hashes"
MAX_AGE = 6 * 3600

_state = {"hashes": frozenset(), "init": False, "refreshing": False}
_lock = threading.Lock()


# These rules copy what Chrome's URL parser does, so the extension (JavaScript) and the
# server (Python) compute the SAME key for the same address. The shared test vectors in
# tests/url_parity_vectors.json check this in both languages.
_PATH_ENCODE = {" ": "%20", '"': "%22", "<": "%3C", ">": "%3E", "`": "%60", "{": "%7B", "}": "%7D"}
_DOT = {".", "%2e"}
_DOTDOT = {"..", ".%2e", "%2e.", "%2e%2e"}


def _canon_host(host: str) -> str:
    host = host.lower().rstrip(".")
    if host.isascii():
        return host
    try:
        import idna
        return idna.encode(host, uts46=True).decode("ascii")
    except Exception:
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            return host


def _canon_path(path: str) -> str:
    segments = []
    for seg in path.replace("\\", "/").split("/"):
        low = seg.lower()
        if low in _DOT:
            continue
        if low in _DOTDOT:
            if len(segments) > 1:
                segments.pop()
            continue
        segments.append(seg)
    out = []
    for ch in "/".join(segments):
        if ch in _PATH_ENCODE:
            out.append(_PATH_ENCODE[ch])
        elif ord(ch) < 0x80:
            out.append(ch)
        else:
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8", "replace")))
    return "".join(out)


def _norm(url: str):
    """(host, host+path) with scheme, www, query and fragment removed."""
    try:
        p = urlsplit(url.strip() if "://" in url else "https://" + url.strip())
        host = _canon_host(p.hostname or "")
        path = p.path
    except ValueError:
        return None, None
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return None, None
    return host, host + _canon_path(path).rstrip("/")


def _h(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}:{value}".encode("utf-8")).hexdigest()


def _fetch() -> str:
    req = Request(FEED_URL, headers={"User-Agent": "Probeon/1.0"})
    with urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", errors="ignore")


def _load():
    with open(HASH_FILE, encoding="ascii") as f:
        _state["hashes"] = frozenset(line.strip() for line in f if line.strip())


def _download():
    try:
        hashes = set()
        for line in _fetch().splitlines():
            if not line.startswith("http"):
                continue
            host, key = _norm(line)
            if host:
                hashes.add(_h("u", key))
                hashes.add(_h("h", host))
        if hashes:
            tmp = HASH_FILE + ".tmp"
            with open(tmp, "w", encoding="ascii") as f:
                f.write("\n".join(sorted(hashes)) + "\n")
            os.replace(tmp, HASH_FILE)
            _load()
    except Exception:
        pass                       # keep using the old file, if any
    finally:
        _state["refreshing"] = False


def _ensure():
    if os.environ.get("PROBEON_DISABLE_FEED"):
        return False
    with _lock:
        if not _state["init"]:
            _state["init"] = True
            if os.path.exists(HASH_FILE):
                try:
                    _load()
                except Exception:
                    pass
        stale = (not os.path.exists(HASH_FILE)
                 or time.time() - os.path.getmtime(HASH_FILE) > MAX_AGE)
        if stale and not _state["refreshing"]:
            _state["refreshing"] = True
            threading.Thread(target=_download, daemon=True).start()
    return True


def lookup(url: str, allow_host_match: bool = True):
    """
    Exact URL match always counts. A host-only match (another page on the same host
    was reported) counts only if allow_host_match is True; the caller turns it off for
    popular domains, where one reported page does not condemn the whole site.
    """
    if not _ensure():
        return None
    host, key = _norm(url)
    if not host:
        return None
    if _h("u", key) in _state["hashes"]:
        return {"type": "exact_url", "source": "OpenPhish"}
    if allow_host_match and _h("h", host) in _state["hashes"]:
        return {"type": "host", "source": "OpenPhish"}
    return None
