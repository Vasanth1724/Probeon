import socket
import pytest

from app.core import url_security
from app.core.url_security import UrlRejected, validate_url


def fake_dns(mapping):
    def _fake(host, *a, **k):
        if host not in mapping:
            raise socket.gaierror(8, "not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in mapping[host]]
    return _fake


@pytest.fixture(autouse=True)
def dns(monkeypatch):
    monkeypatch.setattr(url_security.socket, "getaddrinfo", fake_dns({
        "example.com": ["93.184.216.34"],
        "evil.example": ["127.0.0.1"],
        "meta.example": ["169.254.169.254"],
        "mixed.example": ["93.184.216.34", "10.0.0.5"],
        "0x7f.1": ["127.0.0.1"],
    }))


@pytest.mark.parametrize("url", [
    "http://localhost/admin",
    "http://127.0.0.1:8000",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1",
    "http://192.168.1.5/login.php",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://printer.local",
    "http://metadata.google.internal",
    "http://evil.example",        # public name, private DNS answer
    "http://meta.example",
    "http://mixed.example",       # one bad address is enough
    "http://0x7f.1",              # alternative IP spelling resolved by DNS
])
def test_blocked(url):
    with pytest.raises(UrlRejected) as e:
        validate_url(url)
    assert e.value.code == "blocked_address"


@pytest.mark.parametrize("url,code", [
    ("", "empty_url"),
    ("   ", "empty_url"),
    ("ftp://example.com", "unsupported_scheme"),
    ("file:///etc/passwd", "unsupported_scheme"),
    ("javascript:alert(1)", "invalid_url"),
    ("https://exa mple.com", "invalid_url"),
    ("https://example.com\nHost: x", "invalid_url"),
    ("http://intranet", "invalid_url"),
    ("https://" + "a" * 3000 + ".com", "url_too_long"),
    ("https://-bad-.com", "invalid_url"),
])
def test_rejected(url, code):
    with pytest.raises(UrlRejected) as e:
        validate_url(url)
    assert e.value.code == code


def test_valid_adds_scheme_and_returns_ip():
    t = validate_url("example.com/path?q=1")
    assert t.url == "https://example.com/path?q=1"
    assert t.hostname == "example.com"
    assert t.ips == ["93.184.216.34"] and t.resolves


def test_userinfo_trick_uses_real_host():
    # http://example.com@evil.example really goes to evil.example (private here)
    with pytest.raises(UrlRejected):
        validate_url("http://example.com@evil.example/")


def test_unresolvable_is_not_an_error():
    t = validate_url("https://example-new-domain.xyz")
    assert t.resolves is False and t.ips == []
