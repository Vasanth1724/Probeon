"""
Brand-impersonation checks for domains that are NOT popular themselves.

Catches:  paypal.com.evil.xyz   (brand used as a subdomain)
          secure-paypal-login.xyz (brand inside the domain name)
          paypa1.com / arnazon.com (one-character typosquats)
          evil.xyz/paypal/login   (brand only in the path, weaker signal)

Only used when the registered domain is not in the Tranco top 100k, so the real
paypal.com, amazon.jobs, etc. can never trigger it.
"""
import re

import tldextract

from app.services import tranco_service

_extract = tranco_service._extract
BRAND_MAX_RANK = 3000     # brands = very well-known domains
TYPO_MAX_RANK = 3000
MIN_BRAND_LEN = 5
MIN_TYPO_LEN = 6

# Plain dictionary words that happen to be the name of a ranked site. A URL containing
# "admin" or "support" is not impersonating anyone, so these never count as brands.
GENERIC_WORDS = {
    "admin", "login", "signin", "secure", "security", "account", "accounts", "support",
    "service", "services", "online", "portal", "webmail", "email", "cloud", "store",
    "shop", "news", "media", "video", "games", "music", "download", "update", "system",
    "network", "access", "mobile", "docs", "help", "search", "money", "health", "travel",
    "global", "center", "public", "people", "review", "reviews", "forum", "world",
    "group", "today", "press", "learn", "domain", "hosting", "server", "website",
    "business", "company", "customer", "member", "members", "password", "verify",
}

_brands = {}   # label -> registered domain, built lazily from the Tranco list
_ready = False


def _build():
    global _ready
    _brands.clear()
    for domain, rank in tranco_service._TOP.items():
        if rank > BRAND_MAX_RANK:
            continue
        label = domain.split(".")[0]
        if len(label) >= MIN_BRAND_LEN and label.isalpha() and label not in GENERIC_WORDS:
            _brands.setdefault(label, domain)
    _ready = True


def _distance_is_one(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert, delete or substitution."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def find_impersonation(url: str):
    """Returns {"type", "brand", "detail"} or None."""
    if not _ready:
        _build()
    if not _brands:
        return None

    host_part = url.split("://", 1)[-1]
    host = host_part.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()
    path = host_part[len(host_part.split("/", 1)[0]):].lower()

    ext = _extract(host)
    own = f"{ext.domain}.{ext.suffix}".lower()
    own_label = ext.domain.lower()

    # 1) brand used as a subdomain of someone else's domain
    for token in re.split(r"[.\-_]", ext.subdomain.lower()):
        if token in _brands and _brands[token] != own:
            return {"type": "brand_in_subdomain", "brand": _brands[token],
                    "detail": f"'{token}' appears in the subdomain of {own}"}

    # 2) brand inside the registered domain name
    for token in re.split(r"[\-_]", own_label) + [own_label]:
        if token in _brands and _brands[token] != own:
            return {"type": "brand_in_domain", "brand": _brands[token],
                    "detail": f"'{token}' appears in the domain name {own}"}
    for label, dom in _brands.items():
        if len(label) >= 6 and label in own_label and dom != own:
            return {"type": "brand_in_domain", "brand": dom,
                    "detail": f"'{label}' is embedded in the domain name {own}"}

    # 3a) look-alike characters: rn->m, vv->w, 1->l, 0->o, 5->s
    folded = own_label.replace("rn", "m").replace("vv", "w")
    folded = folded.translate(str.maketrans("10 5", "lo s")).replace(" ", "")
    if folded != own_label and folded in _brands and _brands[folded] != own:
        return {"type": "typosquat", "brand": _brands[folded],
                "detail": f"{own} uses look-alike characters to imitate {_brands[folded]}"}

    # 3b) one-character typosquat
    if len(own_label) >= MIN_TYPO_LEN:
        for label, dom in _brands.items():
            if len(label) >= MIN_TYPO_LEN and _distance_is_one(own_label, label):
                return {"type": "typosquat", "brand": dom,
                        "detail": f"{own} is one character away from {dom}"}

    # 4) brand only in the path (weaker)
    for token in re.split(r"[/\-_.?=&]", path):
        if token in _brands and len(token) >= 6:
            return {"type": "brand_in_path", "brand": _brands[token],
                    "detail": f"'{token}' appears in the URL path of {own}"}
    return None
