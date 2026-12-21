"""Configuration-file scanner: TLS, SSH, VPN/IPsec, JWT and key-algorithm settings.

Works line by line on comment-stripped `key value` / `key = value` / `key: value` lines, and
dispatches on the normalised key name. Keys that describe *disabled* algorithms (e.g.
`jdk.tls.disabledAlgorithms`, `!RC4` tokens) are deliberately ignored.
"""

from __future__ import annotations

import re
from pathlib import Path

from quantascan.discovery import resolvers as R
from quantascan.discovery.fs import is_test_path
from quantascan.discovery.resolvers import Hit
from quantascan.models import Finding
from quantascan.taxonomy import VulnClass as V

CONFIG_EXT = {
    ".conf",
    ".cfg",
    ".cnf",
    ".ini",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".properties",
    ".tf",
    ".tfvars",
    ".hcl",
    ".ovpn",
    ".env",
    ".config",
}
CONFIG_NAMES = {
    "sshd_config",
    "ssh_config",
    "caddyfile",
    "haproxy.cfg",
    "ipsec.conf",
    "swanctl.conf",
    "openssl.cnf",
    "nginx.conf",
    "httpd.conf",
    "ssl.conf",
    "java.security",
}
SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "composer.lock",
    "pnpm-lock.yaml",
    "go.sum",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
    "pipfile.lock",
}
MAX_CONFIG_BYTES = 512_000

_NEGATED_KEY = re.compile(
    r"disabl|exclud|deny|blacklist|blocklist|forbid|reject|insecure_skip", re.IGNORECASE
)
_KV = re.compile(r"""^\s*["']?([A-Za-z0-9_.\-/]+)["']?\s*(?:=>|=|:|\s)\s*(.*?)\s*[;,]?\s*$""")
_JWT_VALUE = re.compile(r"^(RS|PS|ES)(256|384|512)$|^EdDSA$")


def is_config_file(path: Path) -> bool:
    name = path.name.lower()
    if name in SKIP_NAMES:
        return False
    if name in CONFIG_NAMES or name.startswith(("sshd_config", "ssh_config")):
        return True
    return path.suffix.lower() in CONFIG_EXT


def _strip_comment(line: str) -> str:
    s = line.strip()
    if not s or s[0] in "#;" or s.startswith(("//", "<!--", "/*", "*")):
        return ""
    # trailing comment: whitespace + '#' or '//' outside quotes
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif (
            ch == "#"
            and (i == 0 or line[i - 1].isspace())
            or line.startswith("//", i)
            and (i == 0 or line[i - 1].isspace())
        ):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _norm_key(key: str) -> str:
    last = re.split(r"[./]", key.strip("\"'"))[-1]
    return re.sub(r"[-_]", "", last.lower())


def _tokens(value: str, seps: str = r"[\s,]+") -> list[str]:
    v = value.strip().strip("[]{}()").strip()
    return [t.strip("\"'[]") for t in re.split(seps, v) if t.strip("\"'[]")]


PROTO_KEYS = {
    "sslprotocols",
    "sslprotocol",
    "protocols",
    "enabledprotocols",
    "tlsversionmin",
    "sslminver",
    "minprotocol",
    "minversion",
    "minimumtlsversion",
    "minimumprotocolversion",
    "sslminprotocolversion",
    "tlsminversion",
    "mintlsversion",
    "tlsversion",
    "sslversion",
    "minimumversion",
    "protocol",
}
CURVE_KEYS = {
    "sslecdhcurve",
    "ssldefaultbindcurves",
    "ssldefaultservercurves",
    "curves",
    "ecdhcurve",
    "groups",
    "sslcurves",
    "supportedgroups",
    "curvepreferences",
    "sslgroups",
    "ecdhcurves",
}
CIPHER_KEYS = {
    "sslciphers",
    "sslciphersuite",
    "ciphers",
    "ciphersuites",
    "ssldefaultbindciphers",
    "ssldefaultserverciphers",
    "tlscipher",
    "cipherstring",
    "cipher",
    "sslcipher",
    "ciphersuite",
    "tlsciphersuites",
}
SSH_LIST_KEYS = {
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
    "hostbasedacceptedkeytypes",
}
KEYALG_KEYS = {
    "algorithm",
    "keyalgorithm",
    "keytype",
    "keyalg",
    "privatekeyalgorithm",
    "customermasterkeyspec",
    "keyspec",
    "signingalgorithm",
    "sigalg",
    "publickeyalgorithm",
}
JWT_KEYS = {
    "alg",
    "algorithm",
    "jwtalgorithm",
    "signingalgorithm",
    "jwsalgorithm",
    "tokenalgorithm",
    "algorithms",
}

_MIN_VERSION_NUMERIC = {
    "1.0": "TLSv1",
    "1.1": "TLSv1.1",
    "tls10": "TLSv1",
    "tls11": "TLSv1.1",
    "tls1_0": "TLSv1",
    "tls1_1": "TLSv1.1",
    "tlsv1_0": "TLSv1",
    "tlsv1_1": "TLSv1.1",
}


def _proto_hits(key: str, value: str) -> list[Hit]:
    hits: list[Hit] = []
    numeric_ok = "min" in key or key in ("tlsversion", "sslversion")
    for tok in _tokens(value, r"[\s,:]+"):
        if tok.startswith(("-", "!")):
            continue  # Apache "-TLSv1" = disabled
        t = _MIN_VERSION_NUMERIC.get(tok.lower(), tok) if numeric_ok else tok
        hits += R.tls_version(t)
    return hits


def _cipher_hits(value: str) -> list[Hit]:
    hits: list[Hit] = []
    for tok in _tokens(value, r"[\s,:]+"):
        if tok.startswith(("!", "-")):
            continue
        u = tok.upper()
        for h in R.tls_ciphers(tok):
            if h not in hits:
                hits.append(h)
        m = re.search(r"(^|[-_])(3DES|DES-CBC3|DES|RC4|BF|BLOWFISH|RC2|IDEA|SEED)([-_]|$)", u)
        if m:
            prim = {"DES-CBC3": "3DES", "BF": "Blowfish", "BLOWFISH": "Blowfish"}.get(
                m.group(2), m.group(2)
            )
            if u.startswith("DES-CBC3") or "3DES" in u or "DES3" in u:
                prim = "3DES"
            h = Hit(V.WEAK_SYMMETRIC, prim)
            if h not in hits:
                hits.append(h)
    return hits


def _ssh_hostkey(value: str) -> list[Hit]:
    name = Path(value.strip("\"'")).name.lower()
    for frag, prim in (("rsa", "RSA"), ("ecdsa", "ECDSA"), ("ed25519", "Ed25519"), ("dsa", "DSA")):
        if f"_{frag}_" in name or name.endswith(f"_{frag}_key") or f"{frag}_key" in name:
            return [Hit(V.SSH_CLASSICAL, prim)]
    return []


def _ipsec_hits(value: str) -> list[Hit]:
    hits: list[Hit] = []
    for proposal in _tokens(value, r"[\s,]+"):
        for part in re.split(r"[-!]+", proposal.lower()):
            h: Hit | None = None
            if re.fullmatch(r"modp\d+", part):
                h = Hit(V.TLS_CLASSICAL_KEX, "DH", curve=part)
            elif re.fullmatch(r"ecp\d+(bp)?", part):
                h = Hit(V.TLS_CLASSICAL_KEX, "ECDH", curve=R.normalize_curve("P" + part[3:]))
            elif part in ("x25519", "curve25519"):
                h = Hit(V.TLS_CLASSICAL_KEX, "X25519")
            elif part in ("x448", "curve448"):
                h = Hit(V.TLS_CLASSICAL_KEX, "X448")
            elif part in ("3des", "des", "blowfish"):
                h = Hit(V.WEAK_SYMMETRIC, {"3des": "3DES", "des": "DES"}.get(part, "Blowfish"))
            elif part in ("md5", "sha1"):
                h = Hit(V.WEAK_HASH, "MD5" if part == "md5" else "SHA-1")
            if h and h not in hits:
                hits.append(h)
    return hits


def _keyalg_hits(value: str) -> list[Hit]:
    v = value.strip("\"'").upper()
    m = re.fullmatch(r"RSA(?:[_-]?(\d{3,5}))?", v)
    if m:
        return [Hit(V.RSA_KEYGEN, "RSA", note=m.group(1))]
    if re.fullmatch(
        r"ECDSA(?:[_-]?P?\d{3})?|ECC_NIST_P\d{3}|ECC_SECG_P256K1|EC(?:[_-]P?\d{3})?|ECC", v
    ):
        return [Hit(V.EC_KEYGEN, "ECDSA", curve=R.normalize_curve(v.split("_")[-1]))]
    if v in ("ED25519", "EDDSA"):
        return [Hit(V.EDDSA_SIGNATURE, "Ed25519")]
    if v == "DSA":
        return [Hit(V.DSA_SIGNATURE, "DSA")]
    return []


def _line_hits(key: str, value: str, raw: str, kind: str) -> list[Hit]:
    nk = _norm_key(key)
    if _NEGATED_KEY.search(key):
        return []
    hits: list[Hit] = []
    if nk == "sslopensslconfcmd":  # Apache: SSLOpenSSLConfCmd Curves X25519:prime256v1
        parts = value.split(None, 1)
        if len(parts) == 2:
            return _line_hits(parts[0], parts[1], raw, kind)
    if nk in PROTO_KEYS:
        hits += _proto_hits(nk, value)
    if nk in CURVE_KEYS:
        hits += R.tls_groups(value.strip("\"'"))
    if nk in CIPHER_KEYS:
        hits += _cipher_hits(value)
    # haproxy-style inline options: "bind :443 ssl crt x.pem curves P-384 ciphers ..."
    if nk not in CURVE_KEYS:
        for m in re.finditer(r"\bcurves\s+(\S+)", value):
            hits += R.tls_groups(m.group(1))
    if nk not in CIPHER_KEYS:
        for m in re.finditer(r"\bciphers\s+(\S+)", value):
            hits += _cipher_hits(m.group(1))
    if nk == "hostkey":
        hits += _ssh_hostkey(value)
    if nk in SSH_LIST_KEYS:
        for tok in _tokens(value):
            h = R.ssh_algorithm(tok.lstrip("+^"))
            if h and not tok.startswith("-") and h not in hits:
                hits.append(h)
    if kind == "openvpn" and nk == "dh" and value.strip().lower() != "none":
        hits.append(Hit(V.TLS_CLASSICAL_KEX, "DH"))
    if nk in ("ike", "esp", "proposals", "ikeproposals", "espproposals"):
        hits += _ipsec_hits(value)
    if nk in ("defaultmd", "digest", "digestalgorithm", "hashalgorithm") and value:
        hits += R.weak_hash(value.strip("\"'"))
    clean_value = value.strip().strip("\"'")
    if nk in JWT_KEYS or ("jwt" in key.lower() and "alg" in nk):
        for tok in _tokens(value):
            if _JWT_VALUE.match(tok):
                hits += R.jwt_alg(tok)
    if nk in KEYALG_KEYS and not _JWT_VALUE.match(clean_value):
        hits += _keyalg_hits(clean_value)
    if clean_value.startswith("ELBSecurityPolicy-") and "PQ" not in clean_value.upper():
        hits.append(Hit(V.TLS_CLASSICAL_KEX, "ECDH", note="AWS ELB policy without PQ hybrid"))
    # dedupe preserving order
    out: list[Hit] = []
    for h in hits:
        if h not in out:
            out.append(h)
    return out


def _file_kind(path: Path, text: str) -> str:
    name = path.name.lower()
    if name.startswith(("sshd_config", "ssh_config")):
        return "ssh"
    if path.suffix.lower() == ".ovpn" or re.search(r"^\s*(client|remote|dev tun)\b", text, re.M):
        return "openvpn"
    if re.search(r"^\s*\[Interface\]", text, re.M) and re.search(r"^\s*PrivateKey\s*=", text, re.M):
        return "wireguard"
    return "generic"


def scan_config(path: Path, relpath: str, text: str) -> list[Finding]:
    if len(text) > MAX_CONFIG_BYTES:
        return []
    kind = _file_kind(path, text)
    findings: list[Finding] = []
    wg_done = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw)
        if not line or "-----BEGIN" in line:
            continue
        if kind == "wireguard" and not wg_done and re.match(r"\s*PrivateKey\s*=", line):
            hits = [Hit(V.TLS_CLASSICAL_KEX, "X25519", note="WireGuard (Noise IK, Curve25519)")]
            wg_done = True
        else:
            m = _KV.match(line)
            if not m:
                continue
            hits = _line_hits(m.group(1), m.group(2), line, kind)
        for h in hits:
            extra = {"note": h.note} if h.note else {}
            findings.append(
                Finding(
                    vuln_class=h.vuln_class,
                    primitive=h.primitive,
                    file=relpath,
                    line=lineno,
                    source="config",
                    rule_id=f"qs-config-{h.vuln_class.value}",
                    language=kind,
                    snippet=raw.strip()[:400],
                    curve=h.curve,
                    is_test_path=is_test_path(relpath),
                    extra=extra,
                )
            )
    return findings
