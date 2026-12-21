from jose import jwt

from app.crypto.keys import generate_signing_key

_KEY = None


def issue_token(claims):
    global _KEY
    if _KEY is None:
        _KEY = generate_signing_key()
    return jwt.encode(claims, _KEY, algorithm="RS256")
