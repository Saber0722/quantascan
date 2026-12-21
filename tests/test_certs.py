"""Certificate / key-material scanner tests. Keys are generated at test time (none committed)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from quantascan.discovery.engine import scan_files
from quantascan.taxonomy import VulnClass as V


def _self_signed(key) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    algo = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, algo)
    )


@pytest.fixture(scope="module")
def tree(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("certs")
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP384R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pem = serialization.Encoding.PEM

    (root / "server.pem").write_bytes(_self_signed(rsa_key).public_bytes(pem))
    (root / "root.der").write_bytes(_self_signed(ec_key).public_bytes(serialization.Encoding.DER))
    (root / "legacy.key").write_bytes(
        rsa_key.private_bytes(
            pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    )
    (root / "enc.key").write_bytes(
        ec_key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")
        )
    )
    (root / "id_ed25519.pub").write_bytes(
        ed_key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        + b" user@host\n"
    )

    # PEM indented inside YAML (Helm values) - begins on line 4
    cert_lines = _self_signed(ec_key).public_bytes(pem).decode().strip().splitlines()
    yaml = "ingress:\n  tls:\n    crt: |\n" + "\n".join("      " + ln for ln in cert_lines) + "\n"
    (root / "values.yaml").write_text(yaml)

    # Hardcoded private key in a Python string literal with \n escapes - line 2
    one_line = (
        rsa_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        .decode()
        .replace("\n", "\\n")
    )
    (root / "settings.py").write_text(f'DEBUG = True\nSIGNING_KEY = "{one_line}"\n')

    # Placeholder PEM in docs: must not be reported
    (root / "README.md").write_text(
        "Example:\n-----BEGIN PRIVATE KEY-----\n...your key here...\n-----END PRIVATE KEY-----\n"
    )
    return root


@pytest.fixture(scope="module")
def found(tree: Path) -> dict[str, list[tuple]]:
    findings, _ = scan_files(tree)
    out: dict[str, list[tuple]] = {}
    for f in findings:
        out.setdefault(f.file.split("/")[-1], []).append(
            (f.line, f.vuln_class, f.primitive, f.key_size, f.curve)
        )
    return out


def test_pem_certificate(found):
    assert found["server.pem"] == [(1, V.CERT_CLASSICAL_KEY, "RSA", 2048, None)]


def test_der_certificate(found):
    assert found["root.der"] == [(0, V.CERT_CLASSICAL_KEY, "ECDSA", 384, "P-384")]


def test_private_keys(found):
    assert found["legacy.key"] == [(1, V.PRIVATE_KEY_MATERIAL, "RSA", 2048, None)]
    assert found["enc.key"] == [(1, V.PRIVATE_KEY_MATERIAL, "unknown", None, None)]


def test_ssh_public_key(found):
    assert found["id_ed25519.pub"] == [(1, V.SSH_CLASSICAL, "Ed25519", 256, None)]


def test_indented_pem_in_yaml(found):
    assert found["values.yaml"] == [(4, V.CERT_CLASSICAL_KEY, "ECDSA", 384, "P-384")]


def test_escaped_pem_in_code_string(found):
    assert found["settings.py"] == [(2, V.PRIVATE_KEY_MATERIAL, "RSA", 2048, None)]


def test_placeholder_pem_ignored(found):
    assert "README.md" not in found
