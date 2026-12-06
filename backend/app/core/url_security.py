"""
URL validation and SSRF protection.

Probeon connects to hosts that strangers type into /analyze (SSL check, WHOIS/RDAP),
so every URL goes through validate_url() BEFORE any network call is made.
"""
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
}
BLOCKED_SUFFIXES = (
    ".localhost", ".local", ".internal", ".lan",
    ".intranet", ".corp", ".home", ".home.arpa",
)
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class UrlRejected(ValueError):
    """The URL must not be analyzed. `code` is stable, `message` is safe to show."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ValidatedTarget:
    url: str                      # cleaned URL, scheme added if it was missing
    hostname: str                 # lowercase ASCII (IDNA), no trailing dot
    scheme: str
    ips: list = field(default_factory=list)   # validated public IPs, as strings
    resolves: bool = True         # False if DNS has no answer for the hostname


def _is_public(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped                     # ::ffff:127.0.0.1 -> 127.0.0.1
    return ip.is_global and not ip.is_multicast


def validate_url(raw: str) -> ValidatedTarget:
    if not isinstance(raw, str) or not raw.strip():
        raise UrlRejected("empty_url", "Please enter a URL.")

    raw = raw.strip()
    if len(raw) > MAX_URL_LENGTH:
        raise UrlRejected("url_too_long", f"URL is longer than {MAX_URL_LENGTH} characters.")
    if any(ord(c) < 33 or ord(c) == 127 for c in raw):
        raise UrlRejected("invalid_url", "URL contains spaces or control characters.")

    if "://" not in raw:
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
        _ = parts.port                           # raises ValueError on a bad port
        host = parts.hostname
    except ValueError:
        raise UrlRejected("invalid_url", "URL could not be parsed.")

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlRejected("unsupported_scheme", "Only http and https URLs can be analyzed.")
    if not host:
        raise UrlRejected("invalid_url", "URL has no hostname.")

    host = host.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise UrlRejected("invalid_url", "Hostname is not valid.")
    if len(host) > 253:
        raise UrlRejected("invalid_url", "Hostname is too long.")

    # ---- IP literal in the URL ----
    literal = None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass

    if literal is not None:
        if not _is_public(literal):
            raise UrlRejected("blocked_address", "This address is not allowed.")
        return ValidatedTarget(raw, host, scheme, [str(literal)], True)

    # ---- Hostname checks ----
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise UrlRejected("blocked_address", "This address is not allowed.")
    if "." not in host:
        raise UrlRejected("invalid_url", "Hostname must be a full domain name.")
    if not all(_LABEL.match(label) for label in host.split(".")):
        raise UrlRejected("invalid_url", "Hostname is not valid.")

    # ---- Resolve and check EVERY address ----
    # This also catches tricks like 2130706433, 0x7f.1 or a domain whose
    # DNS record points at 127.0.0.1 / 169.254.169.254 / 10.x.x.x.
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return ValidatedTarget(raw, host, scheme, [], False)

    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not _is_public(ip):
            raise UrlRejected("blocked_address", "This address is not allowed.")
        if str(ip) not in ips:
            ips.append(str(ip))

    return ValidatedTarget(raw, host, scheme, ips, bool(ips))
