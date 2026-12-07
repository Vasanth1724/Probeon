import pytest


@pytest.fixture(autouse=True)
def _clear_lookup_caches():
    """Each test starts with empty WHOIS/SSL caches, so mocked answers never leak between tests."""
    try:
        from app.services import analyzer
    except Exception:
        yield
        return
    analyzer._whois_cache.clear()
    analyzer._ssl_cache.clear()
    yield
