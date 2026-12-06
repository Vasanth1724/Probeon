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
import unicodedata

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


# Look-alike letters from other alphabets (Cyrillic, Greek, ...) -> the Latin letter they imitate.
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j", "\u0501": "d", "\u04bb": "h",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0397": "h", "\u0399": "i", "\u039a": "k",
    "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a5": "y",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03b9": "i", "\u03ba": "k",
    "\u0131": "i", "\u0261": "g", "\u217c": "l", "\u01c0": "l",
})


def _skeleton(label: str) -> str:
    """Decode punycode (xn--...) and fold look-alike letters to Latin."""
    label = label.lower()
    if label.startswith("xn--"):
        try:
            label = label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return unicodedata.normalize("NFKC", label).translate(_CONFUSABLES)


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
    # On a hosting platform (onrender.com, github.io ...) the platform's own name inside a
    # site's name is not an imitation; abuse of the platform is handled by shared_hosting.
    platform = ext.suffix.lower()

    # 0) the brand's real domain spelled out in a subdomain: paypal.com.evil.xyz
    sub_text = ext.subdomain.lower()
    if sub_text:
        for dom in set(_brands.values()):
            if dom not in (own, platform) and (dom in sub_text or dom.replace(".", "-") in sub_text):
                return {"type": "brand_in_subdomain", "brand": dom, "strong": True,
                        "detail": f"'{dom}' is written inside the subdomain of {own}"}

    # 1) brand used as a subdomain of someone else's domain
    for token in re.split(r"[.\-_]", ext.subdomain.lower()):
        if token in _brands and _brands[token] not in (own, platform):
            return {"type": "brand_in_subdomain", "brand": _brands[token],
                    "detail": f"'{token}' appears in the subdomain of {own}"}

    # 2) brand inside the registered domain name
    for token in re.split(r"[\-_]", own_label) + [own_label]:
        if token in _brands and _brands[token] not in (own, platform):
            return {"type": "brand_in_domain", "brand": _brands[token],
                    "detail": f"'{token}' appears in the domain name {own}"}
    for label, dom in _brands.items():
        if len(label) >= 6 and label in own_label and dom not in (own, platform):
            return {"type": "brand_in_domain", "brand": dom,
                    "detail": f"'{label}' is embedded in the domain name {own}"}

    # 2b) look-alike letters from another alphabet: pаypal.com (Cyrillic а)
    skel = _skeleton(own_label)
    if skel != own_label and skel in _brands and _brands[skel] not in (own, platform):
        return {"type": "homograph", "brand": _brands[skel], "strong": True,
                "detail": f"{own} uses look-alike letters from another alphabet to imitate {_brands[skel]}"}

    # 3a) look-alike characters: rn->m, vv->w, 1->l, 0->o, 5->s
    folded = own_label.replace("rn", "m").replace("vv", "w")
    folded = folded.translate(str.maketrans("10 5", "lo s")).replace(" ", "")
    if folded != own_label and folded in _brands and _brands[folded] not in (own, platform):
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
