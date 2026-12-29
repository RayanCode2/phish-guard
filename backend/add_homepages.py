"""Ajoute des pages d'accueil aux URLs légitimes (absentes de la première collecte)."""
import os
import random
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests

from analyzer import TOP_DOMAINS_PATH, is_shared_host
from collect_urls import EXCLUDED, HEADERS, OUTPUT

BACKUP = "legit_urls_avant.txt"
TARGET = 4000


def homepage(domain: str) -> str | None:
    """Adresse finale de la page d'accueil, si elle répond et reste sur le même site."""
    try:
        with requests.get(f"https://{domain}/", headers=HEADERS, timeout=(4, 6), stream=True) as resp:
            host = urlparse(resp.url).hostname or ""
            same_site = host == domain or host.endswith("." + domain)
            html = "text/html" in resp.headers.get("Content-Type", "")
            return resp.url if resp.status_code == 200 and same_site and html else None
    except Exception:  # un site qui ne répond pas est simplement ignoré
        return None


def main():
    if not os.path.exists(BACKUP):
        shutil.copy(OUTPUT, BACKUP)
    with open(OUTPUT, encoding="utf-8") as f:
        seen = set(f.read().split())
    with open(TOP_DOMAINS_PATH, encoding="utf-8") as f:
        top = [d.strip() for d in f if d.strip()][:20000]
    domains = [d for d in top if not is_shared_host(d) and not EXCLUDED.search(d)]
    random.shuffle(domains)

    added = 0
    pool = ThreadPoolExecutor(max_workers=20)
    with open(OUTPUT, "a", encoding="utf-8") as out:
        out.write("\n")
        jobs = [pool.submit(homepage, d) for d in domains]
        for done, job in enumerate(as_completed(jobs), 1):
            url = job.result()
            if url and url not in seen:
                seen.add(url)
                out.write(url + "\n")
                out.flush()
                added += 1
            if done % 500 == 0:
                print(f"{added}/{TARGET} pages d'accueil ({done} sites visités)")
            if added >= TARGET:
                break
    pool.shutdown(cancel_futures=True)
    print(f"Terminé : {added} pages d'accueil ajoutées à {OUTPUT}")


if __name__ == "__main__":
    main()
