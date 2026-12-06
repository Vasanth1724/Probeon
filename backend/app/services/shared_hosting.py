"""
Detects sites hosted on free/shared platforms (weebly.com, github.io, blogspot.com,
herokuapp.com, vercel.app ...). For these, the platform's popularity, domain age,
registrar and certificate say nothing about the individual site, and attackers abuse
these platforms a lot.

Two sources: the Public Suffix List "private" section (github.io, blogspot.com, ...)
plus EXTRA_PLATFORMS for common ones the list does not contain (weebly.com, ...).
"""
import re
from urllib.parse import urlsplit

import tldextract

from app.ml.feature_extractor import SUSPICIOUS_WORDS

_private = tldextract.TLDExtract(include_psl_private_domains=True)
_icann = tldextract.TLDExtract(include_psl_private_domains=False)

EXTRA_WORDS = ["support", "access", "wallet", "billing", "helpdesk", "recovery", "unlock", "suspend"]

# Host suffixes where anyone can create a site. Extend this list as you find more.
EXTRA_PLATFORMS = {
    "weebly.com", "weeblysite.com", "wordpress.com", "000webhostapp.com",
    "wixsite.com", "godaddysites.com", "jimdofree.com", "jimdosite.com", "webnode.page",
    "site123.me", "strikingly.com", "mystrikingly.com", "carrd.co", "yolasite.com",
    "tumblr.com", "medium.com", "notion.site", "square.site", "business.site",
    "atwebpages.com", "rf.gd", "infinityfreeapp.com", "epizy.com", "ucoz.com",
    "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "r2.dev",
    "ipfs.io", "weebly.co", "wixstudio.io", "framer.website", "bubbleapps.io",
    "craftum.io", "tilda.ws", "tilda.cc", "ucraft.site", "webwave.me", "fleek.co",
    "framer.app", "godaddysites.com", "hubspotpagebuilder.com", "mailchimpsites.com",
    "typedream.site", "webcindario.com", "my.canva.site", "canva.site", "linktr.ee",
}

# Platforms where each site is a PATH on one host (sites.google.com/view/<name>).
PATH_PLATFORMS = {"sites.google.com"}


def check_shared_hosting(url: str):
    p, i = _private(url), _icann(url)
    if not p.domain or not p.suffix:
        return None

    # 1) Public Suffix List private suffixes (github.io, blogspot.com, ...)
    if p.suffix != i.suffix:
        site = ".".join(x for x in (p.subdomain, p.domain) if x).lower()
        platform = p.suffix
    else:
        # 2) Our own list
        full = ".".join(x for x in (p.subdomain, p.domain, p.suffix) if x).lower()
        if full in PATH_PLATFORMS:
            platform, site = full, (urlsplit(url if "://" in url else "https://" + url).path or "").lower()
        else:
            platform = next((pl for pl in EXTRA_PLATFORMS if full.endswith("." + pl)), None)
            if platform is None:
                # 3) Generic rule: a machine-made subdomain (3+ digits in a row, like
                #    go6739.example.io) usually means a user-generated site.
                sub = p.subdomain.lower()
                if sub and sub != "www" and re.search(r"\d{3,}", sub):
                    words = [w for w in SUSPICIOUS_WORDS + EXTRA_WORDS if w in sub]
                    return {"platform": f"{p.domain}.{p.suffix}".lower(), "site": sub,
                            "suspicious_words": words, "heuristic": True}
                return None
            site = full[: -len(platform) - 1]

    words = [w for w in SUSPICIOUS_WORDS + EXTRA_WORDS if w in site]
    return {"platform": platform, "site": site, "suspicious_words": words}
