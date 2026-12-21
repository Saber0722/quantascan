"""Map raw algorithm identifiers (JCA strings, JWT algs, TLS groups, ...) to vulnerability classes.

Every resolver returns a list of Hit; an empty list means "not quantum-relevant, drop it"
(e.g. Cipher.getInstance("AES/GCM/NoPadding") or a hybrid ML-KEM TLS group).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from quantascan.taxonomy import VulnClass as V


@dataclass(frozen=True)
class Hit:
    vuln_class: V
    primitive: str
    curve: str | None = None
    note: str | None = None


def _clean(s: str) -> str:
    return s.strip().strip("\"'`").strip()


# ---------------------------------------------------------------- curves

_CURVES = {
    "P-256": (
        "P256",
        "P-256",
        "PRIME256V1",
        "SECP256R1",
        "NIST256P",
        "NISTP256",
        "CURVEP256",
        "SECP256R1()",
        "ECC_NIST_P256",
    ),
    "P-384": ("P384", "P-384", "SECP384R1", "NIST384P", "NISTP384", "CURVEP384", "ECC_NIST_P384"),
    "P-521": ("P521", "P-521", "SECP521R1", "NIST521P", "NISTP521", "CURVEP521", "ECC_NIST_P521"),
    "P-224": ("P224", "P-224", "SECP224R1", "NIST224P"),
    "P-192": ("P192", "P-192", "PRIME192V1", "SECP192R1", "NIST192P"),
    "secp256k1": ("SECP256K1", "ECC_SECG_P256K1"),
    "brainpoolP256r1": ("BRAINPOOLP256R1",),
    "brainpoolP384r1": ("BRAINPOOLP384R1",),
}
_CURVE_LOOKUP = {alias: name for name, aliases in _CURVES.items() for alias in aliases}


def normalize_curve(raw: str | None) -> str | None:
    """'ec.SECP384R1()' -> 'P-384', 'elliptic.P256()' -> 'P-256', 'NIST256p' -> 'P-256'."""
    if not raw or raw.startswith("$"):
        return None
    token = _clean(raw)
    token = token.split("=")[-1]
    token = re.sub(r"\(.*\)$", "", token).split(".")[-1].upper()
    return _CURVE_LOOKUP.get(token)


# ---------------------------------------------------------------- symmetric / hash

_WEAK_CIPHERS = {
    "DES": "DES",
    "DESEDE": "3DES",
    "DES3": "3DES",
    "TRIPLEDES": "3DES",
    "3DES": "3DES",
    "RC4": "RC4",
    "ARC4": "RC4",
    "ARCFOUR": "RC4",
    "RC2": "RC2",
    "ARC2": "RC2",
    "BLOWFISH": "Blowfish",
    "CAST": "CAST5",
    "CAST5": "CAST5",
    "IDEA": "IDEA",
    "SEED": "SEED",
}


def weak_cipher(alg: str) -> list[Hit]:
    name = _clean(alg).split("/")[0].upper()
    prim = _WEAK_CIPHERS.get(name)
    return [Hit(V.WEAK_SYMMETRIC, prim)] if prim else []


_WEAK_HASHES = {
    "MD5": "MD5",
    "MD5HEX": "MD5",
    "GETMD5DIGEST": "MD5",
    "MD4": "MD4",
    "MD2": "MD2",
    "SHA1": "SHA-1",
    "SHA-1": "SHA-1",
    "SHA": "SHA-1",
    "SHAHEX": "SHA-1",
    "SHA1HEX": "SHA-1",
    "GETSHA1DIGEST": "SHA-1",
}


def weak_hash(alg: str) -> list[Hit]:
    prim = _WEAK_HASHES.get(_clean(alg).upper())
    return [Hit(V.WEAK_HASH, prim)] if prim else []


# ---------------------------------------------------------------- JCA


def jca(api: str, alg: str) -> list[Hit]:
    a = _clean(alg)
    u = a.upper()
    head = u.split("/")[0]
    if api in ("KeyPairGenerator", "KeyFactory"):
        table = {
            "RSA": (V.RSA_KEYGEN, "RSA"),
            "RSASSA-PSS": (V.RSA_KEYGEN, "RSA"),
            "EC": (V.EC_KEYGEN, "EC"),
            "ECDSA": (V.EC_KEYGEN, "EC"),
            "ECDH": (V.EC_KEYGEN, "EC"),
            "DSA": (V.DSA_SIGNATURE, "DSA"),
            "DH": (V.DH_KEY_AGREEMENT, "DH"),
            "DIFFIEHELLMAN": (V.DH_KEY_AGREEMENT, "DH"),
            "ED25519": (V.EDDSA_SIGNATURE, "Ed25519"),
            "ED448": (V.EDDSA_SIGNATURE, "Ed448"),
            "EDDSA": (V.EDDSA_SIGNATURE, "Ed25519"),
            "X25519": (V.XDH_KEY_AGREEMENT, "X25519"),
            "X448": (V.XDH_KEY_AGREEMENT, "X448"),
            "XDH": (V.XDH_KEY_AGREEMENT, "X25519"),
            "ELGAMAL": (V.ELGAMAL, "ElGamal"),
        }
        hit = table.get(head)
        return [Hit(*hit)] if hit else []
    if api == "Signature":
        if "ECDSA" in u or "ECNR" in u:
            return [Hit(V.ECDSA_SIGNATURE, "ECDSA")]
        if "RSA" in u:
            return [Hit(V.RSA_SIGNATURE, "RSA")]
        if u.endswith("WITHDSA") or u in ("DSA", "NONEWITHDSA", "SHA1WITHDSA"):
            return [Hit(V.DSA_SIGNATURE, "DSA")]
        if u in ("ED25519", "EDDSA"):
            return [Hit(V.EDDSA_SIGNATURE, "Ed25519")]
        if u == "ED448":
            return [Hit(V.EDDSA_SIGNATURE, "Ed448")]
        return []
    if api == "Cipher":
        if head == "RSA":
            return [Hit(V.RSA_ENCRYPTION, "RSA")]
        if head == "ELGAMAL":
            return [Hit(V.ELGAMAL, "ElGamal")]
        if head.startswith("ECIES"):
            return [Hit(V.ECDH_KEY_AGREEMENT, "ECDH", note="ECIES")]
        return weak_cipher(head)
    if api == "KeyAgreement":
        if head in ("ECDH", "ECDHC", "ECMQV", "ECCDH"):
            return [Hit(V.ECDH_KEY_AGREEMENT, "ECDH")]
        if head in ("DH", "DIFFIEHELLMAN"):
            return [Hit(V.DH_KEY_AGREEMENT, "DH")]
        if head in ("X25519", "XDH"):
            return [Hit(V.XDH_KEY_AGREEMENT, "X25519")]
        if head == "X448":
            return [Hit(V.XDH_KEY_AGREEMENT, "X448")]
        return []
    if api == "MessageDigest":
        return weak_hash(head)
    if api == "KeyGenerator":
        return weak_cipher(head)
    if api == "SSLContext":
        return tls_version(a)
    return []


# ---------------------------------------------------------------- JWT


def jwt_alg(alg: str) -> list[Hit]:
    a = _clean(alg)
    a = a.removeprefix("SigningMethod")
    u = a.upper()
    if re.match(r"^(RS|PS)\d+$", u) or u.startswith("RSA"):
        return [Hit(V.JWT_CLASSICAL_ALG, "RSA", note=a)]
    if re.match(r"^ES\d+K?$", u) or u.startswith("ECDSA"):
        return [Hit(V.JWT_CLASSICAL_ALG, "ECDSA", note=a)]
    if u in ("EDDSA", "ED25519"):
        return [Hit(V.JWT_CLASSICAL_ALG, "Ed25519", note=a)]
    return []


# ---------------------------------------------------------------- TLS / SSH

_LEGACY = {
    "TLSV1": "TLS 1.0",
    "TLSV1.0": "TLS 1.0",
    "TLSV1_0": "TLS 1.0",
    "PROTOCOL_TLSV1": "TLS 1.0",
    "VERSIONTLS10": "TLS 1.0",
    "TLS1.0": "TLS 1.0",
    "TLS 1.0": "TLS 1.0",
    "TLSV1.1": "TLS 1.1",
    "TLSV1_1": "TLS 1.1",
    "PROTOCOL_TLSV1_1": "TLS 1.1",
    "VERSIONTLS11": "TLS 1.1",
    "TLS1.1": "TLS 1.1",
    "TLS 1.1": "TLS 1.1",
    "SSLV3": "SSL 3.0",
    "PROTOCOL_SSLV3": "SSL 3.0",
    "VERSIONSSL30": "SSL 3.0",
    "SSL": "SSL 3.0",
    "SSLV2": "SSL 2.0",
    "PROTOCOL_SSLV2": "SSL 2.0",
    "SSLV2HELLO": "SSL 2.0",
}


def tls_version(v: str) -> list[Hit]:
    prim = _LEGACY.get(_clean(v).upper())
    return [Hit(V.TLS_LEGACY_VERSION, prim)] if prim else []


def _group(token: str) -> Hit | None:
    t = token.strip().upper().removeprefix("CURVE")
    if not t or "MLKEM" in t or "KYBER" in t or "SNTRUP" in t:
        return None  # hybrid / PQ group: not a finding
    if t in ("X25519", "CURVE25519"):
        return Hit(V.TLS_CLASSICAL_KEX, "X25519")
    if t == "X448":
        return Hit(V.TLS_CLASSICAL_KEX, "X448")
    if t.startswith("FFDHE") or t.startswith("MODP"):
        return Hit(V.TLS_CLASSICAL_KEX, "DH", curve=t.lower())
    curve = (
        normalize_curve(t)
        or normalize_curve("P" + t)
        or (normalize_curve(t.replace("ECP", "P")) if t.startswith("ECP") else None)
    )
    if curve:
        return Hit(V.TLS_CLASSICAL_KEX, "ECDH", curve=curve)
    return None


def tls_groups(s: str) -> list[Hit]:
    """'X25519MLKEM768:X25519:P-256' -> [X25519, ECDH(P-256)] (hybrid group dropped)."""
    hits: list[Hit] = []
    has_pq = bool(re.search(r"MLKEM|KYBER", s, re.IGNORECASE))
    for tok in re.split(r"[:,;\s]+", _clean(s)):
        h = _group(tok)
        if h and h not in hits:
            hits.append(
                Hit(
                    h.vuln_class,
                    h.primitive,
                    h.curve,
                    "classical fallback alongside PQ hybrid" if has_pq else None,
                )
            )
    return hits


def tls_ciphers(s: str) -> list[Hit]:
    """OpenSSL cipher strings or Go/Java suite names -> key-exchange primitives."""
    u = _clean(s).upper()
    prims: list[str] = []
    if re.search(r"ECDHE|ECDH_|\bEECDH\b|KECDHE", u):
        prims.append("ECDH")
    if re.search(r"(^|[-_:\s])(DHE|EDH)([-_]|$)|KDHE", u):
        prims.append("DH")
    if re.search(r"TLS_RSA_WITH|\bKRSA\b|(^|:)RSA($|:)|(^|:)AES\d*-SHA", u):
        prims.append("RSA")
    return [Hit(V.TLS_CLASSICAL_KEX, p) for p in prims]


_SSH = {
    "RSAKEY": "RSA",
    "KEYALGORSA": "RSA",
    "KEYALGORSASHA256": "RSA",
    "KEYALGORSASHA512": "RSA",
    "DSSKEY": "DSA",
    "KEYALGODSA": "DSA",
    "INSECURECERTALGODSAV01": "DSA",
    "ECDSAKEY": "ECDSA",
    "KEYALGOECDSA256": "ECDSA",
    "KEYALGOECDSA384": "ECDSA",
    "KEYALGOECDSA521": "ECDSA",
    "ED25519KEY": "Ed25519",
    "KEYALGOED25519": "Ed25519",
    "KEXALGOECDH256": "ECDH",
    "KEXALGOECDH384": "ECDH",
    "KEXALGOECDH521": "ECDH",
    "KEXALGOCURVE25519SHA256": "X25519",
    "KEXALGODH14SHA256": "DH",
    "KEXALGODH14SHA1": "DH",
    "KEXALGODH1SHA1": "DH",
}


def ssh_key_class(k: str) -> list[Hit]:
    prim = _SSH.get(_clean(k).upper())
    return [Hit(V.SSH_CLASSICAL, prim)] if prim else []


# OpenSSH algorithm names as they appear in sshd_config / known_hosts / authorized_keys
def ssh_algorithm(name: str) -> Hit | None:
    n = name.strip().lower()
    if not n or "mlkem" in n or "sntrup" in n:
        return None
    if n.startswith(("ssh-rsa", "rsa-sha2")) or n == "rsa":
        return Hit(V.SSH_CLASSICAL, "RSA")
    if n.startswith("ssh-dss"):
        return Hit(V.SSH_CLASSICAL, "DSA")
    if n.startswith(("ecdsa-sha2", "sk-ecdsa")):
        return Hit(V.SSH_CLASSICAL, "ECDSA")
    if n.startswith(("ssh-ed25519", "sk-ssh-ed25519")):
        return Hit(V.SSH_CLASSICAL, "Ed25519")
    if n.startswith(("curve25519", "x25519")):
        return Hit(V.SSH_CLASSICAL, "X25519")
    if n.startswith("ecdh-sha2"):
        return Hit(V.SSH_CLASSICAL, "ECDH")
    if n.startswith("diffie-hellman"):
        return Hit(V.SSH_CLASSICAL, "DH")
    return None


# ---------------------------------------------------------------- misc


def named_curve(n: str) -> list[Hit]:
    u = _clean(n).upper()
    return {
        "X25519": [Hit(V.XDH_KEY_AGREEMENT, "X25519")],
        "X448": [Hit(V.XDH_KEY_AGREEMENT, "X448")],
        "ED25519": [Hit(V.EDDSA_SIGNATURE, "Ed25519")],
        "ED448": [Hit(V.EDDSA_SIGNATURE, "Ed448")],
    }.get(u, [])


def go_ecdh(c: str) -> list[Hit]:
    u = _clean(c).upper()
    if u == "X25519":
        return [Hit(V.XDH_KEY_AGREEMENT, "X25519")]
    curve = normalize_curve(u)
    return [Hit(V.ECDH_KEY_AGREEMENT, "ECDH", curve=curve)] if curve else []


_BC = {
    "RSAKeyPairGenerator": (V.RSA_KEYGEN, "RSA"),
    "RSAKeyGenerationParameters": (V.RSA_KEYGEN, "RSA"),
    "RSAEngine": (V.RSA_ENCRYPTION, "RSA"),
    "RSABlindedEngine": (V.RSA_ENCRYPTION, "RSA"),
    "RSAEncrypter": (V.RSA_ENCRYPTION, "RSA"),
    "RSADecrypter": (V.RSA_ENCRYPTION, "RSA"),
    "RSADigestSigner": (V.RSA_SIGNATURE, "RSA"),
    "RSASSASigner": (V.RSA_SIGNATURE, "RSA"),
    "RSASSAVerifier": (V.RSA_SIGNATURE, "RSA"),
    "ECKeyPairGenerator": (V.EC_KEYGEN, "EC"),
    "ECDSASigner": (V.ECDSA_SIGNATURE, "ECDSA"),
    "ECDSAVerifier": (V.ECDSA_SIGNATURE, "ECDSA"),
    "ECNRSigner": (V.ECDSA_SIGNATURE, "ECDSA"),
    "ECDHBasicAgreement": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "ECDHCBasicAgreement": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "ECDHUnifiedAgreement": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "ECMQVBasicAgreement": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "ECDHEncrypter": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "ECDHDecrypter": (V.ECDH_KEY_AGREEMENT, "ECDH"),
    "DHBasicAgreement": (V.DH_KEY_AGREEMENT, "DH"),
    "DHKeyPairGenerator": (V.DH_KEY_AGREEMENT, "DH"),
    "DHParametersGenerator": (V.DH_KEY_AGREEMENT, "DH"),
    "DSASigner": (V.DSA_SIGNATURE, "DSA"),
    "DSAKeyPairGenerator": (V.DSA_SIGNATURE, "DSA"),
    "DSAParametersGenerator": (V.DSA_SIGNATURE, "DSA"),
    "Ed25519Signer": (V.EDDSA_SIGNATURE, "Ed25519"),
    "Ed25519ctxSigner": (V.EDDSA_SIGNATURE, "Ed25519"),
    "Ed25519phSigner": (V.EDDSA_SIGNATURE, "Ed25519"),
    "Ed25519KeyPairGenerator": (V.EDDSA_SIGNATURE, "Ed25519"),
    "Ed25519Verifier": (V.EDDSA_SIGNATURE, "Ed25519"),
    "Ed448Signer": (V.EDDSA_SIGNATURE, "Ed448"),
    "Ed448KeyPairGenerator": (V.EDDSA_SIGNATURE, "Ed448"),
    "X25519Agreement": (V.XDH_KEY_AGREEMENT, "X25519"),
    "X25519KeyPairGenerator": (V.XDH_KEY_AGREEMENT, "X25519"),
    "X25519Encrypter": (V.XDH_KEY_AGREEMENT, "X25519"),
    "X448Agreement": (V.XDH_KEY_AGREEMENT, "X448"),
    "X448KeyPairGenerator": (V.XDH_KEY_AGREEMENT, "X448"),
    "ElGamalEngine": (V.ELGAMAL, "ElGamal"),
    "ElGamalKeyPairGenerator": (V.ELGAMAL, "ElGamal"),
    "DESedeEngine": (V.WEAK_SYMMETRIC, "3DES"),
    "DESEngine": (V.WEAK_SYMMETRIC, "DES"),
    "RC4Engine": (V.WEAK_SYMMETRIC, "RC4"),
    "BlowfishEngine": (V.WEAK_SYMMETRIC, "Blowfish"),
    "MD5Digest": (V.WEAK_HASH, "MD5"),
    "SHA1Digest": (V.WEAK_HASH, "SHA-1"),
}


def bc_class(t: str) -> list[Hit]:
    hit = _BC.get(_clean(t))
    return [Hit(*hit)] if hit else []


RESOLVERS: dict[str, Callable[..., list[Hit]]] = {
    "jca": jca,
    "jwt-alg": jwt_alg,
    "tls-version": tls_version,
    "tls-groups": tls_groups,
    "tls-ciphers": tls_ciphers,
    "weak-cipher": weak_cipher,
    "weak-hash": weak_hash,
    "ssh-key-class": ssh_key_class,
    "named-curve": named_curve,
    "go-ecdh": go_ecdh,
    "bc-class": bc_class,
}
