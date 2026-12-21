"""Signing keys for payment tokens."""

from Crypto.Cipher import DES3
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def generate_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_device_key():
    return ec.generate_private_key(ec.SECP256R1())


def _legacy_export(blob, key):
    # Old HSM export path, no longer called anywhere.
    return DES3.new(key, DES3.MODE_ECB).encrypt(blob)
