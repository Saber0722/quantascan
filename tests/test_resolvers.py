"""Unit tests for algorithm-identifier resolvers and Semgrep message parsing."""

from __future__ import annotations

import pytest

from quantascan.discovery import resolvers as R
from quantascan.discovery.semgrep_runner import _parse_message
from quantascan.taxonomy import VulnClass as V


def _pairs(hits):
    return [(h.vuln_class, h.primitive) for h in hits]


@pytest.mark.parametrize(
    ("api", "alg", "expected"),
    [
        ("KeyPairGenerator", "RSA", [(V.RSA_KEYGEN, "RSA")]),
        ("KeyPairGenerator", "ML-KEM-768", []),
        ("Signature", "SHA256withRSA/PSS", [(V.RSA_SIGNATURE, "RSA")]),
        ("Signature", "SHA512withECDSA", [(V.ECDSA_SIGNATURE, "ECDSA")]),
        ("Signature", "ML-DSA-65", []),
        ("Cipher", "RSA/ECB/PKCS1Padding", [(V.RSA_ENCRYPTION, "RSA")]),
        ("Cipher", "AES/GCM/NoPadding", []),
        ("Cipher", "DESede/CBC/PKCS5Padding", [(V.WEAK_SYMMETRIC, "3DES")]),
        ("Cipher", "ECIESwithAES-CBC", [(V.ECDH_KEY_AGREEMENT, "ECDH")]),
        ("KeyAgreement", "XDH", [(V.XDH_KEY_AGREEMENT, "X25519")]),
        ("MessageDigest", "SHA-256", []),
        ("MessageDigest", "SHA1", [(V.WEAK_HASH, "SHA-1")]),
        ("SSLContext", "TLS", []),
        ("SSLContext", "SSLv3", [(V.TLS_LEGACY_VERSION, "SSL 3.0")]),
    ],
)
def test_jca(api, alg, expected):
    assert _pairs(R.jca(api, alg)) == expected


def test_tls_groups_drops_pq_hybrids_and_notes_fallback():
    hits = R.tls_groups("X25519MLKEM768:X25519:prime256v1")
    assert _pairs(hits) == [(V.TLS_CLASSICAL_KEX, "X25519"), (V.TLS_CLASSICAL_KEX, "ECDH")]
    assert hits[1].curve == "P-256"
    assert all(h.note for h in hits)
    assert R.tls_groups("X25519MLKEM768") == []


@pytest.mark.parametrize(
    ("alg", "prim"),
    [
        ("RS256", "RSA"),
        ("'PS512'", "RSA"),
        ("ES384", "ECDSA"),
        ("SigningMethodES256", "ECDSA"),
        ("EdDSA", "Ed25519"),
        ("RSA256", "RSA"),
        ("HS256", None),
    ],
)
def test_jwt_alg(alg, prim):
    hits = R.jwt_alg(alg)
    assert (hits[0].primitive if hits else None) == prim


@pytest.mark.parametrize(
    ("raw", "curve"),
    [
        ("ec.SECP384R1()", "P-384"),
        ("elliptic.P256()", "P-256"),
        ("curve=ecdsa.NIST521p", "P-521"),
        ("'P-256'", "P-256"),
        ("SECP256K1", "secp256k1"),
        ("$CURVE", None),
        ("weird", None),
    ],
)
def test_normalize_curve(raw, curve):
    assert R.normalize_curve(raw) == curve


def test_ssh_algorithm_names():
    assert R.ssh_algorithm("rsa-sha2-512").primitive == "RSA"
    assert R.ssh_algorithm("curve25519-sha256").primitive == "X25519"
    assert R.ssh_algorithm("mlkem768x25519-sha256") is None


def test_parse_message_drops_unbound_metavars():
    assert _parse_message("api=Cipher|alg=RSA|size=$SIZE") == {"api": "Cipher", "alg": "RSA"}
