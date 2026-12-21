from flask import Flask

from shop.crypto_util import _sign_helper

app = Flask(__name__)
KEY = _sign_helper(b"boot")  # reach: module


@app.route("/sign")
def sign():
    return str(_sign_helper(b"payload"))
