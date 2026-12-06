import os

from fastapi import APIRouter

from app.services import feed_check

router = APIRouter()


@router.get("/lists/feed")
def feed_hashes():
    """SHA-256 hashes of reported phishing URLs/hosts, for the extension's local lookup."""
    feed_check._ensure()
    updated = int(os.path.getmtime(feed_check.HASH_FILE)) if os.path.exists(feed_check.HASH_FILE) else 0
    return {"updated": updated, "hashes": sorted(feed_check._state["hashes"])}
