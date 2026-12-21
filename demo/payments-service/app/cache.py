import hashlib


def cache_key(url: str) -> str:
    """Stable key for the HTTP response cache (not a security control)."""
    return "resp:" + hashlib.md5(url.encode("utf-8")).hexdigest()
