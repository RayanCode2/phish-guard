"""Récupère de vraies URLs légitimes : les liens des pages d'accueil de sites populaires."""
import random
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse

import requests

from analyzer import TOP_DOMAINS_PATH, is_shared_host

OUTPUT = "legit_urls.txt"
TARGET = 10000
PER_DOMAIN = 15
HEADERS = {"User-Agent": "Mozilla/5.0 (PhishGuard, projet etudiant)"}
# Évite de visiter des sites pour adultes ou de jeux d'argent depuis ta connexion
EXCLUDED = re.compile(r"sex|porn|xxx|adult|nude|undress|hentai|escort|casino|bet|poker")


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        href = dict(attrs).get("href")
        if tag == "a" and href:
            self.links.append(href)


def urls_for(domain: str) -> list[str]:
    try:
        with requests.get(f"https://{domain}/", headers=HEADERS, timeout=(4, 6), stream=True) as resp:
            if resp.status_code != 200 or "text/html" not in resp.headers.get("Content-Type", ""):
                return []
            html = resp.raw.read(1_000_000, decode_content=True).decode("utf-8", "ignore")
            base = resp.url
        parser = LinkParser()
        parser.feed(html)
        found = set()
        for href in parser.links:
            url = urldefrag(urljoin(base, href.strip()))[0]
            host = urlparse(url).hostname or ""
            # Seulement les liens internes au site, sans espaces
            if url.startswith("http") and (host == domain or host.endswith("." + domain)):
                if not any(c.isspace() for c in url):
                    found.add(url)
        return random.sample(sorted(found), min(PER_DOMAIN, len(found)))
    except Exception:  # un site qui ne répond pas est simplement ignoré
        return []


def main():
    with open(TOP_DOMAINS_PATH, encoding="utf-8") as f:
        top = [d.strip() for d in f if d.strip()][:20000]
    domains = [d for d in top if not is_shared_host(d) and not EXCLUDED.search(d)]
    random.shuffle(domains)

    try:
        with open(OUTPUT, encoding="utf-8") as f:
            seen = set(f.read().split())
    except FileNotFoundError:
        seen = set()

    pool = ThreadPoolExecutor(max_workers=20)
    with open(OUTPUT, "a", encoding="utf-8") as out:
        jobs = [pool.submit(urls_for, d) for d in domains]
        for done, job in enumerate(as_completed(jobs), 1):
            new = [u for u in job.result() if u not in seen]
            seen.update(new)
            out.writelines(u + "\n" for u in new)
            out.flush()
            if done % 100 == 0:
                print(f"{len(seen)}/{TARGET} URLs ({done} sites visités)")
            if len(seen) >= TARGET:
                break
    pool.shutdown(cancel_futures=True)
    print(f"Terminé : {len(seen)} URLs dans {OUTPUT}")


if __name__ == "__main__":
    main()
