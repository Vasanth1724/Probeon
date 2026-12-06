import json
import urllib.request
from datetime import datetime, timezone, date
from urllib.parse import urlparse

import whois
import tldextract


def format_date(value):
    if isinstance(value, (list, tuple)):
        value = next((item for item in value if item is not None), None)

    if value is None:
        return None

    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None

    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime.combine(value, datetime.min.time())

    if not isinstance(value, datetime):
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _rdap_lookup(domain: str):
    """Fallback for TLDs where python-whois returns nothing (e.g. .jobs)."""
    req = urllib.request.Request(
        f"https://rdap.org/domain/{domain}",
        headers={"Accept": "application/rdap+json", "User-Agent": "Probeon/1.0"},
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read().decode())

    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}

    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]

    nameservers = [n.get("ldhName") for n in data.get("nameservers", [])] or None

    return {
        "creation": events.get("registration"),
        "expiration": events.get("expiration"),
        "updated": events.get("last changed"),
        "registrar": registrar,
        "name_servers": nameservers,
    }


def get_whois_info(url: str):
    hostname = urlparse(url).hostname
    if not hostname:
        raise ValueError("Invalid URL: hostname not found.")

    extracted = tldextract.extract(hostname)
    domain = extracted.top_domain_under_public_suffix or hostname

    creation = expiration = updated = registrar = name_servers = None
    source = None

    # 1) python-whois
    try:
        info = whois.whois(domain)
        creation = info.creation_date
        expiration = info.expiration_date
        updated = info.updated_date
        registrar = info.registrar
        name_servers = info.name_servers
        source = "whois"
    except Exception:
        pass

    # 2) RDAP fallback when WHOIS gave no creation date
    if format_date(creation) is None:
        try:
            r = _rdap_lookup(domain)
            creation = r["creation"]
            expiration = r["expiration"]
            updated = r["updated"]
            registrar = registrar or r["registrar"]
            name_servers = name_servers or r["name_servers"]
            source = "rdap"
        except Exception:
            pass

    creation_date = format_date(creation)
    expiration_date = format_date(expiration)
    updated_date = format_date(updated)

    now = datetime.now(timezone.utc)
    domain_age_days = (now - creation_date).days if creation_date else None
    days_until_expiry = (expiration_date - now).days if expiration_date else None

    available = creation_date is not None or registrar is not None

    return {
        "domain": domain,
        "registrar": registrar,
        "creation_date": creation_date.isoformat() if creation_date else None,
        "expiration_date": expiration_date.isoformat() if expiration_date else None,
        "updated_date": updated_date.isoformat() if updated_date else None,
        "name_servers": name_servers,
        "domain_age_days": domain_age_days,
        "days_until_expiry": days_until_expiry,
        "registrar_exists": registrar is not None,
        "status": "ok" if available else "unavailable",
        "source": source,
    }