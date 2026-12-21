"""Vulnerability classes QuantaScan detects, with threat model and NIST PQC replacement.

Each finding carries exactly one VulnClass. Classes are grouped by *why* they matter:

- SHOR: public-key primitives broken outright by Shor's algorithm (RSA, ECC, DH, DSA, ...).
- GROVER: symmetric primitives whose security Grover's algorithm halves (AES-128).
- CLASSICAL: already-weak primitives (MD5, SHA-1, DES/3DES/RC4) that block crypto-agility and
  are usually migrated in the same sweep.
- INVENTORY: things a CBOM must list even if not themselves an algorithm call (dependencies).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Threat(StrEnum):
    SHOR = "shor"
    GROVER = "grover"
    CLASSICAL = "classical-weak"
    INVENTORY = "inventory"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnClass(StrEnum):
    # --- Shor-broken public-key cryptography (code) ---
    RSA_KEYGEN = "rsa-keygen"
    RSA_ENCRYPTION = "rsa-encryption"
    RSA_SIGNATURE = "rsa-signature"
    EC_KEYGEN = "ec-keygen"
    ECDSA_SIGNATURE = "ecdsa-signature"
    ECDH_KEY_AGREEMENT = "ecdh-key-agreement"
    EDDSA_SIGNATURE = "eddsa-signature"
    XDH_KEY_AGREEMENT = "xdh-key-agreement"
    DH_KEY_AGREEMENT = "dh-key-agreement"
    DSA_SIGNATURE = "dsa-signature"
    ELGAMAL = "elgamal"
    JWT_CLASSICAL_ALG = "jwt-classical-alg"
    # --- Protocols / configuration ---
    TLS_CLASSICAL_KEX = "tls-classical-kex"
    TLS_LEGACY_VERSION = "tls-legacy-version"
    SSH_CLASSICAL = "ssh-classical"
    # --- Key material ---
    CERT_CLASSICAL_KEY = "cert-classical-key"
    PRIVATE_KEY_MATERIAL = "private-key-material"
    # --- Grover / classically weak symmetric and hashes ---
    AES_128 = "aes-128"
    WEAK_SYMMETRIC = "weak-symmetric"
    WEAK_HASH = "weak-hash"
    # --- Inventory ---
    CRYPTO_DEPENDENCY = "crypto-dependency"


@dataclass(frozen=True)
class ClassInfo:
    title: str
    threat: Threat
    severity: Severity
    replacement: str
    nist_ref: str


_KEM = "ML-KEM-768 (or hybrid X25519MLKEM768 during transition)"
_SIG = "ML-DSA-65, or SLH-DSA for long-lived roots of trust"

CLASS_INFO: dict[VulnClass, ClassInfo] = {
    VulnClass.RSA_KEYGEN: ClassInfo(
        "RSA key generation",
        Threat.SHOR,
        Severity.HIGH,
        f"{_SIG} (signing keys) / {_KEM} (encryption keys)",
        "FIPS 203, FIPS 204",
    ),
    VulnClass.RSA_ENCRYPTION: ClassInfo(
        "RSA encryption / key transport", Threat.SHOR, Severity.CRITICAL, _KEM, "FIPS 203"
    ),
    VulnClass.RSA_SIGNATURE: ClassInfo(
        "RSA signature", Threat.SHOR, Severity.HIGH, _SIG, "FIPS 204, FIPS 205"
    ),
    VulnClass.EC_KEYGEN: ClassInfo(
        "Elliptic-curve key generation",
        Threat.SHOR,
        Severity.HIGH,
        f"{_SIG} / {_KEM}",
        "FIPS 203, FIPS 204",
    ),
    VulnClass.ECDSA_SIGNATURE: ClassInfo(
        "ECDSA signature", Threat.SHOR, Severity.HIGH, _SIG, "FIPS 204, FIPS 205"
    ),
    VulnClass.ECDH_KEY_AGREEMENT: ClassInfo(
        "ECDH key agreement", Threat.SHOR, Severity.CRITICAL, _KEM, "FIPS 203"
    ),
    VulnClass.EDDSA_SIGNATURE: ClassInfo(
        "EdDSA (Ed25519/Ed448) signature", Threat.SHOR, Severity.HIGH, _SIG, "FIPS 204"
    ),
    VulnClass.XDH_KEY_AGREEMENT: ClassInfo(
        "X25519/X448 key agreement", Threat.SHOR, Severity.CRITICAL, _KEM, "FIPS 203"
    ),
    VulnClass.DH_KEY_AGREEMENT: ClassInfo(
        "Finite-field Diffie-Hellman", Threat.SHOR, Severity.CRITICAL, _KEM, "FIPS 203"
    ),
    VulnClass.DSA_SIGNATURE: ClassInfo(
        "DSA signature", Threat.SHOR, Severity.HIGH, _SIG, "FIPS 204"
    ),
    VulnClass.ELGAMAL: ClassInfo(
        "ElGamal encryption", Threat.SHOR, Severity.CRITICAL, _KEM, "FIPS 203"
    ),
    VulnClass.JWT_CLASSICAL_ALG: ClassInfo(
        "JWT/JOSE classical signature algorithm (RS*/PS*/ES*/EdDSA)",
        Threat.SHOR,
        Severity.HIGH,
        "ML-DSA JOSE algorithms (draft-ietf-cose-dilithium)",
        "FIPS 204",
    ),
    VulnClass.TLS_CLASSICAL_KEX: ClassInfo(
        "TLS/IPsec/VPN classical key exchange or curve",
        Threat.SHOR,
        Severity.CRITICAL,
        "Hybrid X25519MLKEM768 key exchange",
        "FIPS 203",
    ),
    VulnClass.TLS_LEGACY_VERSION: ClassInfo(
        "Legacy TLS/SSL protocol version",
        Threat.CLASSICAL,
        Severity.MEDIUM,
        "TLS 1.3 (required for PQC hybrid key exchange)",
        "SP 800-52r2",
    ),
    VulnClass.SSH_CLASSICAL: ClassInfo(
        "SSH classical host key / key exchange",
        Threat.SHOR,
        Severity.HIGH,
        "mlkem768x25519-sha256 / sntrup761x25519-sha512 KEX",
        "FIPS 203",
    ),
    VulnClass.CERT_CLASSICAL_KEY: ClassInfo(
        "Certificate or public key with classical algorithm",
        Threat.SHOR,
        Severity.HIGH,
        "ML-DSA certificate (or composite ML-DSA + classical)",
        "FIPS 204",
    ),
    VulnClass.PRIVATE_KEY_MATERIAL: ClassInfo(
        "Classical private key stored in repository",
        Threat.SHOR,
        Severity.CRITICAL,
        "Remove from repo; rotate to ML-DSA/ML-KEM key held in a KMS/HSM",
        "FIPS 203, FIPS 204",
    ),
    VulnClass.AES_128: ClassInfo(
        "AES-128 (Grover reduces to ~64-bit)", Threat.GROVER, Severity.LOW, "AES-256", "SP 800-131A"
    ),
    VulnClass.WEAK_SYMMETRIC: ClassInfo(
        "Weak symmetric cipher (DES/3DES/RC4/Blowfish)",
        Threat.CLASSICAL,
        Severity.HIGH,
        "AES-256-GCM",
        "SP 800-131A",
    ),
    VulnClass.WEAK_HASH: ClassInfo(
        "Weak hash (MD5/SHA-1)",
        Threat.CLASSICAL,
        Severity.MEDIUM,
        "SHA-256 / SHA3-256 (SHA-384+ for CNSA 2.0)",
        "FIPS 180-4, FIPS 202",
    ),
    VulnClass.CRYPTO_DEPENDENCY: ClassInfo(
        "Dependency providing classical public-key crypto",
        Threat.INVENTORY,
        Severity.INFO,
        "Upgrade to a PQC-capable release / add PQC provider",
        "-",
    ),
}

assert set(CLASS_INFO) == set(VulnClass), "every VulnClass needs ClassInfo"


def info(cls: VulnClass) -> ClassInfo:
    return CLASS_INFO[cls]
