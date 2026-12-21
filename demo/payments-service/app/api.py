import hashlib
import hmac

from flask import Flask, request

from app.cache import cache_key
from app.crypto.tokens import issue_token

app = Flask(__name__)
WEBHOOK_SECRET = b"change-me"


@app.post("/login")
def login():
    return {"token": issue_token({"sub": request.json["user"]})}


@app.post("/webhook")
def webhook():
    sig = hmac.new(WEBHOOK_SECRET, request.data, hashlib.sha1).hexdigest()
    if not hmac.compare_digest(sig, request.headers.get("X-Signature", "")):
        return {"ok": False}, 401
    return {"ok": True, "cache": cache_key(request.url)}
