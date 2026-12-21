"""Certificate and key-material scanner.

Finds PEM blocks anywhere (including indented YAML values and string literals in code), DER
certificates, and OpenSSH public keys, parses them with `cryptography`, and reports the
public-key algorithm, key size and curve. PQC keys (e.g. ML-DSA) are recognised and skipped.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
    load_ssh_private_key,
    load_ssh_public_key,
)

from quantascan.discovery.fs import is_test_path
from quantascan.discovery.resolvers import normalize_curve
from quantascan.models import Finding
from quantascan.taxonomy import VulnClass as V

DER_EXT = {".der", ".cer", ".crt"}
SSH_PUB_NAMES = {"authorized_keys", "known_hosts", "authorized_keys2"}

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)
_SSH_PUB = re.compile(
    r"\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
    r"sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[A-Za-z0-9+/=]{20,})"
)

# OIDs for algorithms cryptography may not be able to instantiate
_OID_NAMES = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.2.840.10046.2.1": "DH",
}
_PQC_OID_PREFIXES = (
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
    "2.16.840.1.101.3.4.3.2",  # ML-DSA / SLH-DSA
    "2.16.840.1.101.3.4.4.",
)  # ML-KEM


def _describe_key(key: object) -> tuple[str, int | None, str | None] | None:
    """(primitive, key_size, curve) for a cryptography key object; None if not classical."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size, None
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "ECDSA", key.curve.key_size, normalize_curve(key.curve.name) or key.curve.name
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256, None
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456, None
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "X25519", 256, None
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "X448", 448, None
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size, None
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "DH", key.key_size, None
    return None


def _cert_info(cert: x509.Certificate) -> tuple[str, int | None, str | None, dict] | None:
    extra = {"subject": cert.subject.rfc4514_string()[:200]}
    with contextlib.suppress(Exception):
        extra["signature_algorithm"] = cert.signature_algorithm_oid._name  # noqa: SLF001
    try:
        oid = cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        oid = ""
    if oid.startswith(_PQC_OID_PREFIXES):
        return None
    try:
        desc = _describe_key(cert.public_key())
    except Exception:  # noqa: BLE001  (unsupported algorithm)
        name = _OID_NAMES.get(oid)
        desc = (name, None, None) if name else None
    if not desc:
        return None
    return (*desc, extra)


def _pem_body_to_der(body: str) -> bytes | None:
    body = re.sub(r"\\[nr]", "\n", body)
    chunks = []
    for line in body.splitlines():
        if ":" in line and not line.strip().startswith(('"', "'")):
            continue  # Proc-Type / DEK-Info headers of legacy encrypted PEM
        line = line.strip()
        # string-literal wrapping in code: b"MIIB..." + / 'MIIB...',  (quotes delimit the data;
        # never strip bare '+', which is a valid base64 character)
        line = re.sub(r"^\+?\s*[bBrRuU]*[\"']", "", line)
        line = re.sub(r"[\"'][,;)+\s\\]*$", "", line)
        chunks.append(re.sub(r"[^A-Za-z0-9+/=]", "", line))
    data = "".join(chunks)
    if len(data) < 32:
        return None
    try:
        return base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _to_pem(label: str, der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode().replace("\n", "")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n").encode()


def _private_key_primitive(label: str) -> str | None:
    if label.startswith("RSA"):
        return "RSA"
    if label.startswith("EC"):
        return "ECDSA"
    if label.startswith("DSA"):
        return "DSA"
    return None


def _finding(
    vc: V,
    prim: str,
    relpath: str,
    line: int,
    snippet: str,
    rule: str,
    size: int | None = None,
    curve: str | None = None,
    extra: dict | None = None,
) -> Finding:
    return Finding(
        vuln_class=vc,
        primitive=prim,
        file=relpath,
        line=line,
        source="certificate",
        rule_id=rule,
        snippet=snippet[:400],
        key_size=size,
        curve=curve,
        is_test_path=is_test_path(relpath),
        extra={k: str(v) for k, v in (extra or {}).items()},
    )


def scan_pem_blocks(relpath: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in _PEM.finditer(text):
        label = m.group(1).strip()
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start() : m.start() + 120].splitlines()[0]
        der = _pem_body_to_der(m.group(2))
        if der is None:
            continue
        pem = _to_pem(label, der)
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                info = _cert_info(x509.load_pem_x509_certificate(pem))
                if info:
                    prim, size, curve, extra = info
                    findings.append(
                        _finding(
                            V.CERT_CLASSICAL_KEY,
                            prim,
                            relpath,
                            line,
                            snippet,
                            "qs-cert-x509",
                            size,
                            curve,
                            extra,
                        )
                    )
            elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                csr = x509.load_pem_x509_csr(pem)
                desc = _describe_key(csr.public_key())
                if desc:
                    findings.append(
                        _finding(
                            V.CERT_CLASSICAL_KEY,
                            desc[0],
                            relpath,
                            line,
                            snippet,
                            "qs-cert-csr",
                            desc[1],
                            desc[2],
                        )
                    )
            elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
                desc = _describe_key(load_pem_public_key(pem))
                if desc:
                    findings.append(
                        _finding(
                            V.CERT_CLASSICAL_KEY,
                            desc[0],
                            relpath,
                            line,
                            snippet,
                            "qs-public-key",
                            desc[1],
                            desc[2],
                        )
                    )
            elif label == "OPENSSH PRIVATE KEY":
                desc = _describe_key(load_ssh_private_key(pem, password=None))
                if desc:
                    findings.append(
                        _finding(
                            V.PRIVATE_KEY_MATERIAL,
                            desc[0],
                            relpath,
                            line,
                            snippet,
                            "qs-private-key",
                            desc[1],
                            desc[2],
                        )
                    )
            elif label == "ENCRYPTED PRIVATE KEY":
                findings.append(
                    _finding(
                        V.PRIVATE_KEY_MATERIAL,
                        "unknown",
                        relpath,
                        line,
                        snippet,
                        "qs-private-key-encrypted",
                    )
                )
            elif label.endswith("PRIVATE KEY"):
                try:
                    desc = _describe_key(load_pem_private_key(pem, password=None))
                except TypeError:  # encrypted legacy PEM
                    prim = _private_key_primitive(label)
                    desc = (prim, None, None) if prim else None
                if desc:
                    findings.append(
                        _finding(
                            V.PRIVATE_KEY_MATERIAL,
                            desc[0],
                            relpath,
                            line,
                            snippet,
                            "qs-private-key",
                            desc[1],
                            desc[2],
                        )
                    )
            elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
                findings.append(
                    _finding(V.DH_KEY_AGREEMENT, "DH", relpath, line, snippet, "qs-dh-params")
                )
        except Exception:  # noqa: BLE001  - malformed or placeholder block
            continue
    return findings


def scan_der(path: Path, relpath: str) -> list[Finding]:
    try:
        cert = x509.load_der_x509_certificate(path.read_bytes())
    except Exception:  # noqa: BLE001
        return []
    info = _cert_info(cert)
    if not info:
        return []
    prim, size, curve, extra = info
    return [
        _finding(
            V.CERT_CLASSICAL_KEY,
            prim,
            relpath,
            0,
            f"<DER certificate {path.name}>",
            "qs-cert-x509-der",
            size,
            curve,
            extra,
        )
    ]


def scan_ssh_public_keys(relpath: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _SSH_PUB.search(line)
        if not m:
            continue
        try:
            desc = _describe_key(load_ssh_public_key(f"{m.group(1)} {m.group(2)}".encode()))
        except Exception:  # noqa: BLE001
            desc = None
        if not desc:
            alg = m.group(1)
            prim = (
                "RSA"
                if "rsa" in alg
                else "DSA"
                if "dss" in alg
                else "Ed25519"
                if "ed25519" in alg
                else "ECDSA"
            )
            desc = (prim, None, None)
        findings.append(
            _finding(
                V.SSH_CLASSICAL,
                desc[0],
                relpath,
                lineno,
                line.strip()[:120],
                "qs-ssh-public-key",
                desc[1],
                desc[2],
            )
        )
    return findings


def is_ssh_pub_candidate(path: Path) -> bool:
    return path.suffix.lower() == ".pub" or path.name in SSH_PUB_NAMES
