import re
import math
from urllib.parse import urlparse


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def extract_features(url: str) -> list[float]:
    parsed = urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()
    # « site.com » et « site.com/ » désignent la même page
    path = "" if parsed.path == "/" else parsed.path
    query = parsed.query or ""

    parts = hostname.split(".")
    main_domain = parts[-2] if len(parts) >= 2 else hostname
    subdomains = ".".join(parts[:-2]).lower() if len(parts) > 2 else ""

    # On ignore la query string pour éviter les faux positifs sur les URLs légitimes longues
    clean_url = f"{parsed.scheme}://{hostname}{path}"

    has_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname) else 0.0
    has_at = 1.0 if "@" in url else 0.0
    is_https = 1.0 if parsed.scheme == "https" else 0.0
    has_punycode = 1.0 if ("xn--" in hostname or any(ord(ch) > 127 for ch in hostname)) else 0.0
    has_auth_subdomain = 1.0 if any(
        k in subdomains for k in ("login", "auth", "verify", "secure", "account", "signin", "webscr")
    ) else 0.0
    has_redirect_param = 1.0 if any(
        p in query.lower() for p in ("url=", "next=", "redirect=", "return=", "dest=", "target=")
    ) else 0.0

    url_len = float(len(clean_url))
    host_len = float(len(hostname))
    path_len = float(len(path))
    domain_len = float(len(main_domain))

    dot_count = float(hostname.count("."))
    hyphen_count = float(hostname.count("-"))
    slash_count = float(path.count("/"))
    digit_count_host = float(sum(c.isdigit() for c in hostname))
    digit_count_path = float(sum(c.isdigit() for c in path))
    upper_count_path = float(sum(c.isupper() for c in path))

    host_entropy = _entropy(hostname)
    domain_entropy = _entropy(main_domain)
    path_entropy = _entropy(path.lower())

    digit_ratio_url = digit_count_path / max(len(clean_url), 1)
    upper_ratio_path = upper_count_path / max(len(path), 1)

    return [
        url_len,
        host_len,
        path_len,
        domain_len,
        dot_count,
        hyphen_count,
        slash_count,
        digit_count_host,
        digit_count_path,
        upper_count_path,
        has_ip,
        has_at,
        is_https,
        has_punycode,
        has_auth_subdomain,
        has_redirect_param,
        host_entropy,
        domain_entropy,
        path_entropy,
        digit_ratio_url,
        upper_ratio_path,
    ]


FEATURE_NAMES = [
    "url_len",
    "host_len",
    "path_len",
    "domain_len",
    "dot_count",
    "hyphen_count",
    "slash_count",
    "digit_count_host",
    "digit_count_path",
    "upper_count_path",
    "has_ip",
    "has_at",
    "is_https",
    "has_punycode",
    "has_auth_subdomain",
    "has_redirect_param",
    "host_entropy",
    "domain_entropy",
    "path_entropy",
    "digit_ratio_url",
    "upper_ratio_path",
]