"""URL feature extraction.

Every feature here is computed from the URL string alone: no DNS, no HTTP,
no page content. That is a hard constraint, because the shipped model has to
run in a browser tab with no backend. It also means the model cannot use
domain age, certificate history or blocklist age, which are the strongest
signals a production detector would lean on.

The same feature set is re-implemented in TypeScript (src/lib/features.ts).
`research/export.py` writes a parity fixture and the web test suite compares
the two implementations row by row.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlsplit

# Two-level public suffixes we need to resolve the registrable domain without
# pulling in the full Public Suffix List (which would add ~230 KB to the page).
# Anything not listed is treated as one label, which is correct for the vast
# majority of hosts and harmless for the features that use it.
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "net.za", "gov.za",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg", "info.eg", "science.eg",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
    "com.mx", "org.mx", "gob.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "com.sg", "com.my", "com.hk", "com.tw", "com.pk", "com.bd", "com.ng",
    "com.ua", "com.pl", "com.ru", "co.in", "net.in", "org.in", "gov.in",
    "co.il", "org.il", "co.id", "or.id", "co.th", "in.th", "co.ke", "co.ma",
    "com.ph", "com.vn", "com.qa", "com.kw", "com.ae", "co.ae", "com.jo",
}

SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "tiny.cc",
    "bit.do", "s.id", "lnkd.in", "trib.al", "v.gd", "shorte.st", "adf.ly",
}

# Words that show up in the parts of a URL a phishing kit controls.
SUSPICIOUS_WORDS = [
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "password", "passwd", "billing",
    "invoice", "payment", "wallet", "unlock", "recover", "support", "helpdesk",
    "webscr", "auth", "session", "token", "banking", "alert", "suspend",
    "limited", "restore", "validate", "authorize", "refund", "tax", "delivery",
]

EXECUTABLE_EXTS = {
    ".exe", ".scr", ".apk", ".msi", ".bat", ".cmd", ".com", ".pif", ".jar",
    ".vbs", ".js", ".zip", ".rar", ".7z", ".php", ".asp", ".aspx", ".cgi",
    ".pl", ".py", ".sh",
}

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
TOKEN_RE = re.compile(r"[a-z0-9]+")


def split_url(url: str):
    """Return (scheme, host, port, path, query) with forgiving parsing."""
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = parts.port
        path = parts.path or ""
        query = parts.query or ""
        scheme = parts.scheme.lower()
    except ValueError:
        # Malformed authority (bad port, unclosed IPv6). Fall back to a manual
        # split so a broken URL still yields a feature vector.
        rest = raw.split("://", 1)[1]
        scheme = raw.split("://", 1)[0].lower()
        authority = rest.split("/", 1)[0]
        path = "/" + rest.split("/", 1)[1] if "/" in rest else ""
        query = path.split("?", 1)[1] if "?" in path else ""
        path = path.split("?", 1)[0]
        host = authority.split("@")[-1].split(":")[0].lower()
        port = None
    return scheme, host, port, path, query


def registrable_domain(host: str) -> str:
    host = host.strip(".").lower()
    if not host or IPV4_RE.match(host) or ":" in host:
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


FEATURE_KEYS = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "host_dots",
    "host_hyphens",
    "host_digits",
    "subdomain_depth",
    "host_tokens",
    "longest_host_token",
    "host_entropy",
    "is_ip_host",
    "is_punycode",
    "has_at_symbol",
    "path_double_slash",
    "query_params",
    "path_segments",
    "suspicious_words",
    "brand_in_host",
    "brand_in_path",
    "tld_risk",
    "is_https",
    "has_port",
    "special_ratio",
    "digit_ratio",
    "has_executable_ext",
    "is_shortener",
    "url_slashes",
    "path_is_root",
]


def extract(url: str, tld_table: dict[str, float] | None = None,
            brands: set[str] | None = None) -> dict[str, float]:
    """Compute the feature vector for one URL.

    `tld_table` and `brands` come from the training split so that nothing about
    the test split leaks into the vector.
    """
    scheme, host, port, path, query = split_url(url)
    full = f"{scheme}://{host}{path}" + (f"?{query}" if query else "")
    reg = registrable_domain(host)
    host_labels = [l for l in host.split(".") if l]
    tld = host_labels[-1] if host_labels else ""
    tld = f"{host_labels[-2]}.{tld}" if len(host_labels) >= 2 and f"{host_labels[-2]}.{tld}" in MULTI_SUFFIXES else tld

    tokens = TOKEN_RE.findall(host)
    lower_full = full.lower()

    if brands is None:
        brands = set()
    host_outside_reg = host[: -len(reg)] if reg and host.endswith(reg) else host
    brand_in_host = 0.0
    for b in brands:
        if len(b) >= 4 and b in host_outside_reg.replace("-", ""):
            brand_in_host = 1.0
            break
    brand_in_path = 0.0
    path_l = path.lower()
    for b in brands:
        if len(b) >= 4 and b in path_l:
            brand_in_path = 1.0
            break

    if tld_table is None:
        tld_risk = 0.5
    else:
        tld_risk = tld_table.get(tld, 0.5)

    ext = ""
    last_segment = path.rsplit("/", 1)[-1].lower()
    if "." in last_segment:
        ext = "." + last_segment.rsplit(".", 1)[-1]

    specials = sum(full.count(c) for c in "%&=?~_")
    digits = sum(ch.isdigit() for ch in full)
    length = max(len(full), 1)

    return {
        "url_length": float(len(full)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "host_dots": float(host.count(".")),
        "host_hyphens": float(host.count("-")),
        "host_digits": float(sum(ch.isdigit() for ch in host)),
        "subdomain_depth": float(max(0, len(host_labels) - (3 if reg.count(".") == 2 else 2))),
        "host_tokens": float(len(tokens)),
        "longest_host_token": float(max((len(t) for t in tokens), default=0)),
        "host_entropy": round(shannon_entropy(host), 4),
        "is_ip_host": 1.0 if IPV4_RE.match(host) or ":" in host else 0.0,
        "is_punycode": 1.0 if "xn--" in host else 0.0,
        "has_at_symbol": 1.0 if "@" in full else 0.0,
        "path_double_slash": 1.0 if "//" in path else 0.0,
        "query_params": float(query.count("&") + 1) if query else 0.0,
        "path_segments": float(len([s for s in path.split("/") if s])),
        "suspicious_words": float(sum(1 for w in SUSPICIOUS_WORDS if w in lower_full)),
        "brand_in_host": brand_in_host,
        "brand_in_path": brand_in_path,
        "tld_risk": float(tld_risk),
        "is_https": 1.0 if scheme == "https" else 0.0,
        "has_port": 1.0 if port else 0.0,
        "special_ratio": round(specials / length, 4),
        "digit_ratio": round(digits / length, 4),
        "has_executable_ext": 1.0 if ext in EXECUTABLE_EXTS else 0.0,
        "is_shortener": 1.0 if reg in SHORTENERS else 0.0,
        "url_slashes": float(full.count("/")),
        "path_is_root": 1.0 if path in ("", "/") and not query else 0.0,
    }


FEATURE_LABELS = {
    "url_length": ("URL length", "characters"),
    "host_length": ("Host length", "characters"),
    "path_length": ("Path length", "characters"),
    "query_length": ("Query length", "characters"),
    "host_dots": ("Dots in host", "count"),
    "host_hyphens": ("Hyphens in host", "count"),
    "host_digits": ("Digits in host", "count"),
    "subdomain_depth": ("Subdomain depth", "levels"),
    "host_tokens": ("Host tokens", "count"),
    "longest_host_token": ("Longest host token", "characters"),
    "host_entropy": ("Host entropy", "bits/char"),
    "is_ip_host": ("Host is an IP address", "yes/no"),
    "is_punycode": ("Punycode host", "yes/no"),
    "has_at_symbol": ("'@' in URL", "yes/no"),
    "path_double_slash": ("'//' inside path", "yes/no"),
    "query_params": ("Query parameters", "count"),
    "path_segments": ("Path segments", "count"),
    "suspicious_words": ("Credential/urgency words", "count"),
    "brand_in_host": ("Brand name outside domain", "yes/no"),
    "brand_in_path": ("Brand name in path", "yes/no"),
    "tld_risk": ("TLD phishing rate", "train prior"),
    "is_https": ("HTTPS", "yes/no"),
    "has_port": ("Explicit port", "yes/no"),
    "special_ratio": ("Special-char density", "ratio"),
    "digit_ratio": ("Digit density", "ratio"),
    "has_executable_ext": ("Executable/script extension", "yes/no"),
    "is_shortener": ("URL shortener", "yes/no"),
    "url_slashes": ("Slashes in URL", "count"),
    "path_is_root": ("Bare domain, no path", "yes/no"),
}
