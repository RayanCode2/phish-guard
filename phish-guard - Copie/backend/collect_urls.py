"""Récupère de vraies URLs légitimes (Common Crawl) pour les domaines populaires."""
import json
import random
import time

import requests

from analyzer import TOP_DOMAINS_PATH, is_shared_host

OUTPUT = "legit_urls.txt"
TARGET = 10000
PER_DOMAIN = 15
HEADERS = {"User-Agent": "PhishGuard-projet-etudiant/1.0"}


def urls_for(api: str, domain: str) -> list[str]:
    params = {"url": domain, "matchType": "domain", "output": "json", "limit": 300,
              "filter": ["=status:200", "=mime:text/html"]}
    resp = requests.get(api, params=params, headers=HEADERS, timeout=30)
    if resp.status_code == 404:  # domaine absent de l'index
        return []
    resp.raise_for_status()
    found = {json.loads(line)["url"] for line in resp.text.splitlines() if line.strip()}
    return random.sample(sorted(found), min(PER_DOMAIN, len(found)))


def main():
    info = requests.get("https://index.commoncrawl.org/collinfo.json", headers=HEADERS, timeout=30)
    info.raise_for_status()
    api = info.json()[0]["cdx-api"]

    with open(TOP_DOMAINS_PATH, encoding="utf-8") as f:
        domains = [d.strip() for d in f if d.strip() and not is_shared_host(d.strip())]
    random.shuffle(domains)

    try:
        with open(OUTPUT, encoding="utf-8") as f:
            seen = set(f.read().split())
    except FileNotFoundError:
        seen = set()

    errors = 0
    with open(OUTPUT, "a", encoding="utf-8") as out:
        for domain in domains:
            if len(seen) >= TARGET:
                break
            try:
                new = [u for u in urls_for(api, domain) if u not in seen]
                errors = 0
            except (requests.RequestException, ValueError, KeyError) as e:
                errors += 1
                print(f"Erreur pour {domain} : {e}")
                if errors >= 10:
                    print("Trop d'erreurs de suite. Relance plus tard : le travail est conservé.")
                    break
                time.sleep(5 * errors)
                continue
            seen.update(new)
            out.writelines(u + "\n" for u in new)
            out.flush()
            print(f"{len(seen)}/{TARGET}  {domain}")
            time.sleep(1)  # on ménage le serveur public


if __name__ == "__main__":
    main()
