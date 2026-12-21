"""Dependency-manifest scanner (Python, Maven/Gradle, Go modules).

Reports dependencies that provide classical public-key cryptography, for the CBOM inventory,
and flags Go toolchains older than 1.24 whose crypto/tls default key exchange has no PQ hybrid.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from quantascan.discovery.fs import is_test_path
from quantascan.models import Finding
from quantascan.taxonomy import VulnClass as V


@dataclass(frozen=True)
class Lib:
    provides: str
    pq_capable: bool = False


PY_LIBS: dict[str, Lib] = {
    "cryptography": Lib("RSA, ECDSA, ECDH, Ed25519, X25519, DH, DSA"),
    "pycryptodome": Lib("RSA, ECC, DSA, ElGamal, DES/3DES"),
    "pycryptodomex": Lib("RSA, ECC, DSA, ElGamal, DES/3DES"),
    "pycrypto": Lib("RSA, DSA, ElGamal, DES (unmaintained)"),
    "rsa": Lib("RSA"),
    "ecdsa": Lib("ECDSA, ECDH, EdDSA"),
    "starkbank-ecdsa": Lib("ECDSA"),
    "coincurve": Lib("ECDSA secp256k1"),
    "pyjwt": Lib("JWT RS*/ES*/PS*/EdDSA"),
    "python-jose": Lib("JWT RS*/ES*"),
    "jwcrypto": Lib("JOSE RSA/EC/OKP"),
    "authlib": Lib("JOSE RSA/EC"),
    "josepy": Lib("JOSE RSA/EC"),
    "paramiko": Lib("SSH RSA/ECDSA/Ed25519, DH/ECDH kex"),
    "asyncssh": Lib("SSH RSA/ECDSA/Ed25519, DH/ECDH kex"),
    "pynacl": Lib("Ed25519, X25519"),
    "pyopenssl": Lib("TLS / X.509 RSA/EC"),
    "m2crypto": Lib("RSA, DSA, EC"),
    "tink": Lib("ECDSA, ECIES, RSA"),
}
JAVA_LIBS: dict[str, Lib] = {
    "org.bouncycastle:": Lib("RSA, EC, DH, DSA, EdDSA (PQC available from 1.79)", pq_capable=True),
    "io.jsonwebtoken:": Lib("JWT RS*/ES*/PS*"),
    "com.nimbusds:nimbus-jose-jwt": Lib("JOSE RSA/EC/OKP"),
    "com.auth0:java-jwt": Lib("JWT RSA/ECDSA"),
    "org.bitbucket.b_c:jose4j": Lib("JOSE RSA/EC"),
    "org.apache.sshd:": Lib("SSH RSA/EC/Ed25519"),
    "com.jcraft:jsch": Lib("SSH RSA/DSA/EC"),
    "com.github.mwiede:jsch": Lib("SSH RSA/EC/Ed25519"),
    "com.google.crypto.tink:": Lib("ECDSA, ECIES, RSA"),
    "org.conscrypt:": Lib("TLS RSA/EC"),
    "com.hierynomus:sshj": Lib("SSH RSA/EC/Ed25519"),
}
GO_LIBS: dict[str, Lib] = {
    "golang.org/x/crypto": Lib("SSH, curve25519, ed25519, nacl, openpgp"),
    "github.com/golang-jwt/jwt": Lib("JWT RS*/ES*/PS*/EdDSA"),
    "github.com/dgrijalva/jwt-go": Lib("JWT RS*/ES* (unmaintained)"),
    "github.com/lestrrat-go/jwx": Lib("JOSE RSA/EC/OKP"),
    "github.com/go-jose/go-jose": Lib("JOSE RSA/EC"),
    "gopkg.in/square/go-jose": Lib("JOSE RSA/EC"),
    "gopkg.in/go-jose/go-jose": Lib("JOSE RSA/EC"),
    "github.com/protonmail/go-crypto": Lib("OpenPGP RSA/ECC"),
    "github.com/cloudflare/circl": Lib("X25519, Ed25519 (+ ML-KEM/ML-DSA)", pq_capable=True),
    "filippo.io/edwards25519": Lib("Ed25519 group"),
    "github.com/decred/dcrd/dcrec/secp256k1": Lib("ECDSA secp256k1"),
    "github.com/btcsuite/btcd/btcec": Lib("ECDSA secp256k1"),
}


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _py_lookup(name: str) -> Lib | None:
    return PY_LIBS.get(_norm_py(name))


def _java_lookup(coord: str) -> Lib | None:
    for prefix, lib in JAVA_LIBS.items():
        if coord == prefix or (prefix.endswith(":") and coord.startswith(prefix)):
            return lib
    return None


def _go_lookup(module: str) -> Lib | None:
    m = module.lower()
    for prefix, lib in GO_LIBS.items():
        if m == prefix or m.startswith(prefix):
            return lib
    return None


def _dep(
    relpath: str, line: int, coord: str, eco: str, lib: Lib, snippet: str, version: str | None
) -> Finding:
    extra = {"ecosystem": eco, "provides": lib.provides, "pq_capable": str(lib.pq_capable).lower()}
    if version:
        extra["version"] = version
    return Finding(
        vuln_class=V.CRYPTO_DEPENDENCY,
        primitive=coord,
        file=relpath,
        line=line,
        source="dependency",
        rule_id=f"qs-dep-{eco}",
        snippet=snippet.strip()[:300],
        library=coord,
        is_test_path=is_test_path(relpath),
        extra=extra,
    )


_REQ = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;#,]+))?"
)


def scan_requirements(relpath: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith("-"):
            continue
        m = _REQ.match(s)
        if m and (lib := _py_lookup(m.group(1))):
            out.append(_dep(relpath, i, _norm_py(m.group(1)), "pypi", lib, line, m.group(3)))
    return out


def _line_of(text: str, needle: str, start_hint: int = 0) -> int:
    lines = text.splitlines()
    pat = re.compile(r"(^|[\"'\s])" + re.escape(needle) + r"($|[\"'\s\[=<>~!;,])", re.IGNORECASE)
    for i in range(start_hint, len(lines)):
        if pat.search(lines[i]):
            return i + 1
    return 1


def scan_pyproject(relpath: str, text: str) -> list[Finding]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    specs: list[str] = []
    proj = data.get("project", {})
    specs += proj.get("dependencies", [])
    for group in proj.get("optional-dependencies", {}).values():
        specs += group
    for group in data.get("dependency-groups", {}).values():
        specs += [g for g in group if isinstance(g, str)]
    poetry = data.get("tool", {}).get("poetry", {})
    names = list(poetry.get("dependencies", {}).keys())
    for grp in poetry.get("group", {}).values():
        names += list(grp.get("dependencies", {}).keys())
    names += list(data.get("packages", {}).keys()) + list(data.get("dev-packages", {}).keys())
    for spec in specs:
        m = _REQ.match(spec)
        if m:
            names.append(m.group(1))
    out, seen = [], set()
    for name in names:
        key = _norm_py(name)
        if key in seen or not (lib := _py_lookup(name)):
            continue
        seen.add(key)
        ln = _line_of(text, name)
        out.append(_dep(relpath, ln, key, "pypi", lib, text.splitlines()[ln - 1], None))
    return out


_POM_DEP = re.compile(r"<dependency>(.*?)</dependency>", re.DOTALL)


def scan_pom(relpath: str, text: str) -> list[Finding]:
    out = []
    for m in _POM_DEP.finditer(text):
        block = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
        if not (g and a):
            continue
        coord = f"{g.group(1)}:{a.group(1)}"
        if not (lib := _java_lookup(coord)):
            continue
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", block)
        a_off = m.start(1) + a.start()
        line = text.count("\n", 0, a_off) + 1
        out.append(
            _dep(
                relpath,
                line,
                coord,
                "maven",
                lib,
                text.splitlines()[line - 1],
                v.group(1) if v else None,
            )
        )
    return out


_GRADLE = re.compile(r"""["']([\w.\-]+):([\w.\-]+)(?::([\w.\-$]+))?["']""")


def scan_gradle(relpath: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("//"):
            continue
        for m in _GRADLE.finditer(line):
            coord = f"{m.group(1)}:{m.group(2)}"
            if lib := _java_lookup(coord):
                out.append(_dep(relpath, i, coord, "maven", lib, line, m.group(3)))
    return out


_GO_REQ = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/~]+\.[a-z]{2,}[^\s]*)\s+(v[^\s/]+)")
_GO_DIRECTIVE = re.compile(r"^\s*go\s+(\d+)\.(\d+)")


def scan_gomod(relpath: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        s = line.split("//", 1)[0]
        if gm := _GO_DIRECTIVE.match(s):
            major, minor = int(gm.group(1)), int(gm.group(2))
            if (major, minor) < (1, 24):
                out.append(
                    Finding(
                        vuln_class=V.TLS_CLASSICAL_KEX,
                        primitive="X25519",
                        file=relpath,
                        line=i,
                        source="dependency",
                        rule_id="qs-dep-go-toolchain",
                        snippet=line.strip(),
                        library="go",
                        is_test_path=is_test_path(relpath),
                        extra={
                            "note": f"go {major}.{minor}: crypto/tls defaults lack "
                            "X25519MLKEM768 (added in Go 1.24)"
                        },
                    )
                )
            continue
        m = _GO_REQ.match(s)
        skip = s.strip().startswith(("module", "replace", "exclude", "retract"))
        if m and not skip and (lib := _go_lookup(m.group(1))):
            out.append(_dep(relpath, i, m.group(1), "go", lib, line, m.group(2)))
    return out


def scan_manifest(path: Path, relpath: str, text: str) -> list[Finding] | None:
    """Return findings if `path` is a supported manifest, else None."""
    name = path.name.lower()
    if re.fullmatch(r"(.*requirements.*|constraints)\.(txt|in)", name):
        return scan_requirements(relpath, text)
    if name in ("pyproject.toml", "pipfile"):
        return scan_pyproject(relpath, text)
    if name == "pom.xml":
        return scan_pom(relpath, text)
    if name in ("build.gradle", "build.gradle.kts"):
        return scan_gradle(relpath, text)
    if name == "go.mod":
        return scan_gomod(relpath, text)
    return None
