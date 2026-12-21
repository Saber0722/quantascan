"""Fixture: Python crypto usage. Each vulnerable line carries `# expect: <class>[, <class>]`.

This docstring mentions rsa.generate_private_key(key_size=1024) and hashlib.md5() and must
NOT be reported.
"""

import hashlib
import ssl

import ecdsa
import jwt
import nacl.public
import nacl.signing
import paramiko
import rsa as pyrsa
from Crypto.Cipher import ARC4, DES3, PKCS1_OAEP
from Crypto.Hash import SHA1
from Crypto.PublicKey import DSA, ECC, ElGamal
from Crypto.PublicKey import RSA as PyCryptoRSA
from Crypto.Signature import DSS, pkcs1_15
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

JWT_ALGORITHM = "RS256"  # expect: jwt-classical-alg
JWT_FALLBACK_ALG = "HS256"


def keys():
    k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: rsa-keygen
    k2 = PyCryptoRSA.generate(1024)  # expect: rsa-keygen
    pub, priv = pyrsa.newkeys(2048)  # expect: rsa-keygen
    k3 = ec.generate_private_key(ec.SECP256R1())  # expect: ec-keygen
    k4 = ECC.generate(curve="P-256")  # expect: ec-keygen
    k5 = ed25519.Ed25519PrivateKey.generate()  # expect: eddsa-signature
    k6 = x25519.X25519PrivateKey.generate()  # expect: xdh-key-agreement
    params = dh.generate_parameters(generator=2, key_size=2048)  # expect: dh-key-agreement
    k7 = dsa.generate_private_key(key_size=2048)  # expect: dsa-signature
    k8 = DSA.generate(2048)  # expect: dsa-signature
    k9 = ElGamal.generate(1024, None)  # expect: elgamal
    loaded = PyCryptoRSA.import_key(open("k.pem").read())  # expect: rsa-keygen
    return k1, k2, pub, priv, k3, k4, k5, k6, params, k7, k8, k9, loaded


def operations(private_key, public_key, peer, data):
    ct = public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),  # expect: rsa-encryption
                                               algorithm=hashes.SHA256(), label=None))
    sig = private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),  # expect: rsa-signature
                                             salt_length=32), hashes.SHA256())
    esig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ecdsa-signature
    shared = private_key.exchange(ec.ECDH(), peer)  # expect: ecdh-key-agreement
    cipher = PKCS1_OAEP.new(public_key)  # expect: rsa-encryption
    signer = pkcs1_15.new(private_key)  # expect: rsa-signature
    dss = DSS.new(private_key, "fips-186-3")  # expect: ecdsa-signature
    raw = pyrsa.encrypt(data, public_key)  # expect: rsa-encryption
    return ct, sig, esig, shared, cipher, signer, dss, raw


def third_party(data, key_pem):
    sk = ecdsa.SigningKey.generate(curve=ecdsa.NIST384p)  # expect: ecdsa-signature
    box_key = nacl.public.PrivateKey.generate()  # expect: xdh-key-agreement
    signing = nacl.signing.SigningKey.generate()  # expect: eddsa-signature
    host_key = paramiko.RSAKey.generate(2048)  # expect: ssh-classical
    token = jwt.encode({"sub": "1"}, key_pem, algorithm="ES256")  # expect: jwt-classical-alg
    claims = jwt.decode(token, key_pem, algorithms=["RS256"])  # expect: jwt-classical-alg
    hmac_token = jwt.encode({"sub": "1"}, "secret", algorithm="HS256")
    return sk, box_key, signing, host_key, claims, hmac_token


def tls_setup():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: tls-legacy-version
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # expect: tls-legacy-version
    ctx.set_ecdh_curve("prime256v1")  # expect: tls-classical-kex
    ctx.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384")  # expect: tls-classical-kex
    modern = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    modern.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx, modern


def symmetric_and_hashes(key, data):
    a = DES3.new(key, DES3.MODE_CBC)  # expect: weak-symmetric
    b = ARC4.new(key)  # expect: weak-symmetric
    c = algorithms.TripleDES(key)  # expect: weak-symmetric
    d = hashlib.md5(data).hexdigest()  # expect: weak-hash
    e = hashlib.sha1(data)  # expect: weak-hash
    f = hashlib.new("md5", data)  # expect: weak-hash
    g = SHA1.new(data)  # expect: weak-hash
    h = hashes.SHA1()  # expect: weak-hash
    k128 = AESGCM.generate_key(bit_length=128)  # expect: aes-128
    # Safe / out-of-scope usage below: must not be reported.
    cache_key = hashlib.md5(data, usedforsecurity=False).hexdigest()
    good = hashlib.sha256(data).hexdigest()
    good2 = hashlib.new("sha256", data)
    k256 = AESGCM.generate_key(bit_length=256)
    # rsa.generate_private_key(key_size=1024) in a comment is not code
    note = "hashlib.md5 is deprecated here"
    return a, b, c, d, e, f, g, h, k128, cache_key, good, good2, k256, note
