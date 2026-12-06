import json
import os

import pytest

from app.services import feed_check

VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), "url_parity_vectors.json")))


@pytest.mark.parametrize("url,expected", list(VECTORS.items()))
def test_python_key_matches_browser_key(url, expected):
    assert feed_check._norm(url)[1] == expected
