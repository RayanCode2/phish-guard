import ipaddress
import logging
import os
import re
import math
import socket
import time
from collections import OrderedDict
from urllib.parse import urljoin, urlparse
from difflib import SequenceMatcher
import requests
import joblib
from features import extract_features

BASE_DIR = os.path.dirname(__file__)
logger = logging.getLogger("uvicorn.error")

# Clé gratuite à créer sur https://auth.abuse.ch (sans clé, URLhaus n'est pas interrogé)
URLHAUS_AUTH_KEY = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
if not URLHAUS_AUTH_KEY:
    logger.warning("URLHAUS_AUTH_KEY absente : la vérification URLhaus est désactivée.")

# Chargement du modèle ML au démarrage
MODEL_PATH = os.path.join(BASE_DIR, "phish_model.joblib")
ml_model = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None

# Chargement du Top 100 000 mondial (Tranco) en RAM — lookup en O(1)
TOP_DOMAINS_PATH = os.path.join(BASE_DIR, "top_domains.txt")
if os.path.exists(TOP_DOMAINS_PATH):
    with open(TOP_DOMAINS_PATH, "r", encoding="utf-8") as f:
        TOP_DOMAINS = {line.strip() for line in f if line.strip()}
else:
    TOP_DOMAINS = set()

# Cache en mémoire (max 2 000 URLs, durée de vie 5 minutes)
CACHE_TTL_SECONDS = 300
CACHE_MAX_SIZE = 2000
_analysis_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rb.gy", "cutt.ly", "rebrand.ly"
}

TARGET_BRANDS = [
    "paypal", "google", "apple", "amazon", "microsoft",
    "netflix", "facebook", "instagram", "linkedin", "dropbox",
    "chase", "wellsfargo", "desjardins", "rbc", "scotiabank"
]

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz", ".work", ".click"}
SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "banking", "signin", "confirm", "wallet"]

# Hébergeurs où n'importe qui peut publier : jamais de confiance automatique
SHARED_HOSTS = (
    "sites.google.com", "docs.google.com", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "amazonaws.com", "github.io", "web.app",
    "firebaseapp.com", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "blogspot.com", "weebly.com", "wixsite.com",
)


def is_shared_host(hostname: str) -> bool:
    return any(hostname == h or hostname.endswith("." + h) for h in SHARED_HOSTS)


def find_brand(text: str) -> str | None:
    """Cherche une marque comme mot entier : « pineapple » ne contient pas « apple »."""
    words = set(re.split(r"[^a-z0-9]+", text.lower()))
    words |= {w.replace("1", "l").replace("0", "o") for w in words}
    for brand in TARGET_BRANDS:
        forms = {brand}
        for kw in SUSPICIOUS_KEYWORDS:
            forms |= {brand + kw, kw + brand}
        if words & forms:
            return brand
    return None


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def check_urlhaus(url: str) -> bool:
    if not URLHAUS_AUTH_KEY:
        return False
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": URLHAUS_AUTH_KEY},
            data={"url": url},
            timeout=2.5
        )
        if response.status_code == 200:
            return response.json().get("query_status") == "ok"
        logger.warning("URLhaus a refusé la requête (code %s) : vérifie ta clé.", response.status_code)
    except (requests.RequestException, ValueError) as error:
        logger.warning("URLhaus injoignable : %s", type(error).__name__)
    return False


def is_public_url(url: str) -> bool:
    """Vrai seulement pour une adresse web qui ne vise pas le réseau local."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        infos = socket.getaddrinfo(parsed.hostname, None)
        return all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
    except (OSError, ValueError):
        return False


def resolve_redirects(url: str) -> tuple[str, int, bool]:
    """
    Suit les redirections (max 5 sauts) pour obtenir l'URL finale réelle.
    Retourne (url_finale, nb_redirections, redirection_bloquee).
    """
    session = requests.Session()
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/128.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    try:
        final_url, hops = url, 0
        while True:
            # Chaque saut est vérifié avant d'être visité
            if not is_public_url(final_url):
                return final_url, hops, (urlparse(final_url).hostname or "") in SHORTENERS
            resp = session.get(final_url, allow_redirects=False, timeout=3.0, headers=headers, stream=True)
            status = resp.status_code
            location = resp.headers.get("Location")
            resp.close()
            if status not in (301, 302, 303, 307, 308) or not location:
                break
            if hops >= 5:
                raise requests.TooManyRedirects()
            final_url = urljoin(final_url, location)
            hops += 1

        host = (urlparse(url).hostname or "").lower()
        final_host = (urlparse(final_url).hostname or "").lower()
        blocked = (
            host in SHORTENERS
            and final_host in SHORTENERS
            and status in (401, 403, 404, 429)
        )
        return final_url, hops, blocked
    except Exception:
        host = (urlparse(url).hostname or "").lower()
        return url, 0, (host in SHORTENERS)


def analyze_url_full(raw_url: str, dom_signals: dict | None = None) -> dict:
    cache_key = raw_url.strip()
    now = time.time()

    if not dom_signals and cache_key in _analysis_cache:
        timestamp, cached_result = _analysis_cache[cache_key]
        if now - timestamp < CACHE_TTL_SECONDS:
            _analysis_cache.move_to_end(cache_key)
            return dict(cached_result)
        del _analysis_cache[cache_key]

    url = cache_key
    initial_host = (urlparse(url).hostname or "").lower()
    initial_parts = initial_host.split(".")
    initial_root = ".".join(initial_parts[-2:]) if len(initial_parts) >= 2 else initial_host

    # Résoudre les redirections si le domaine de départ n'est pas dans le Top 100k
    redirect_count = 0
    redirect_blocked = False
    if initial_host not in TOP_DOMAINS and initial_root not in TOP_DOMAINS:
        url, redirect_count, redirect_blocked = resolve_redirects(url)

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    clean_url = f"{parsed.scheme}://{hostname}{path}"

    domain_parts = hostname.split(".")
    root_domain = ".".join(domain_parts[-2:]) if len(domain_parts) >= 2 else hostname
    main_domain = domain_parts[-2] if len(domain_parts) >= 2 else hostname

    score = 0
    reasons = []

    # 1. Base de menaces réelle (URLhaus)
    if check_urlhaus(url):
        score = 100
        reasons.append("CRITIQUE : URL répertoriée comme malveillante dans URLhaus")

    # 0. Safelist mondiale Tranco Top 100k (si HTTPS, pas de '@', et absent d'URLhaus)
    if score == 0 and parsed.scheme == "https" and "@" not in url and not is_shared_host(hostname):
        if hostname in TOP_DOMAINS or root_domain in TOP_DOMAINS:
            result = {
                "url": raw_url,
                "final_url": url,
                "redirects": redirect_count,
                "score": 0,
                "risk_level": "safe",
                "ml_probability": 0.0,
                "reasons": [],
            }
            if not dom_signals:
                _analysis_cache[cache_key] = (now, result)
                _analysis_cache.move_to_end(cache_key)
                if len(_analysis_cache) > CACHE_MAX_SIZE:
                    _analysis_cache.popitem(last=False)
            return result

    # 2. Heuristiques (sur l'URL sans les paramètres de tracking)
    if redirect_blocked:
        score = max(score, 35)
        reasons.append("Redirection raccourcie bloquée ou inaccessible côté serveur (destination non vérifiable)")

    if redirect_count >= 3:
        score += 15
        reasons.append(f"Chaîne de redirections suspecte ({redirect_count} sauts)")

    if parsed.scheme != "https":
        score += 25
        reasons.append("Connexion non sécurisée (absence de HTTPS)")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        score += 45
        reasons.append("Utilisation directe d'une adresse IP au lieu d'un nom de domaine")

    if "@" in url:
        score += 40
        reasons.append("Caractère '@' suspect détecté dans l'URL")

    if len(clean_url) > 75:
        score += 15
        reasons.append(f"URL anormalement longue ({len(clean_url)} caractères)")

    if hostname.count(".") >= 3:
        score += 20
        reasons.append("Nombre suspect de sous-domaines")

    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 20
        reasons.append("Extension de domaine fréquemment utilisée pour le phishing")

    spoofed = None
    if main_domain not in TARGET_BRANDS:
        spoofed = find_brand(hostname) or next(
            (br for br in TARGET_BRANDS if SequenceMatcher(None, main_domain, br).ratio() >= 0.8),
            None,
        )
    if spoofed:
        score += 45
        reasons.append(f"Typosquatting suspecté (imitation possible de '{spoofed}')")

    if is_shared_host(hostname):
        hosted_brand = find_brand(path)
        if hosted_brand:
            score += 30
            reasons.append(f"Page hébergée par un tiers qui mentionne '{hosted_brand}'")

    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in hostname or kw in path]
    if found_keywords:
        score += 15
        reasons.append(f"Mots-clés sensibles détectés : {', '.join(found_keywords[:3])}")

    if len(main_domain) > 10 and calculate_entropy(main_domain) > 3.8:
        score += 15
        reasons.append("Nom de domaine à apparence aléatoire (entropie élevée)")

    # 3. Prédiction Machine Learning
    ml_probability = None
    if ml_model is not None:
        feats = [extract_features(url)]
        proba = float(ml_model.predict_proba(feats)[0][1])
        ml_probability = round(proba * 100, 1)
        if ml_probability >= 60:
            # Sans autre indice solide, le modèle seul avertit mais ne bloque pas
            ml_score = int(ml_probability) if score >= 30 else 45
            score = max(score, ml_score)
            reasons.append(f"Modèle IA (HistGradientBoosting) : {ml_probability}% de probabilité de phishing")

    # 4. Analyse du contenu HTML (Content Script)
    if dom_signals:
        if dom_signals.get("has_password_field") and parsed.scheme != "https":
            score += 30
            reasons.append("Champ de mot de passe détecté sur une page non sécurisée (HTTP)")
        if dom_signals.get("external_form_action"):
            score += 35
            reasons.append("Formulaire envoyant les données vers un domaine externe suspect")
        if dom_signals.get("has_card_field"):
            score += 20
            reasons.append("Formulaire de carte bancaire détecté sur un domaine non vérifié")

    final_score = min(score, 100)
    if final_score >= 60:
        risk_level = "danger"
    elif final_score >= 30:
        risk_level = "warning"
    else:
        risk_level = "safe"

    result = {
        "url": raw_url,
        "final_url": url,
        "redirects": redirect_count,
        "score": final_score,
        "risk_level": risk_level,
        "ml_probability": ml_probability,
        "reasons": reasons,
    }

    if not dom_signals:
        _analysis_cache[cache_key] = (now, result)
        _analysis_cache.move_to_end(cache_key)
        if len(_analysis_cache) > CACHE_MAX_SIZE:
            _analysis_cache.popitem(last=False)

    return result