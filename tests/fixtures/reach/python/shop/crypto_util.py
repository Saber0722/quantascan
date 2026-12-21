import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def _make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: rsa-keygen  reach: handler


def _legacy_digest(data):
    return hashlib.md5(data).hexdigest()  # expect: weak-hash  reach: unreachable


def _sign_helper(data):
    key = _make_key()
    return key


class _Internal:
    def unused(self):
        return hashlib.sha1(b"x").hexdigest()  # expect: weak-hash  reach: unreachable
