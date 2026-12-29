"""Vérifie les résultats sur un second jeu de données : PhiUSIIL.

Source : Prasad et Chandra (2024), UCI Machine Learning Repository, licence CC BY 4.0.
  1. même protocole, à l'intérieur de PhiUSIIL ;
  2. entraînement et seuils sur nos données, test sur PhiUSIIL ;
  3. entraînement et seuils sur PhiUSIIL, test sur nos données.
"""
import os
import zipfile
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import HistGradientBoostingClassifier

from experiment import ERREURS_VISEES, GRAINES, evaluate, load_urls, split, thresholds
from features import extract_features
from retrain import domain_of, prepare

ARCHIVE = "phiusiil.zip"
ADRESSE = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def load_phiusiil():
    if not os.path.exists(ARCHIVE):
        print("Téléchargement de PhiUSIIL (environ 15 Mo)...")
        resp = requests.get(ADRESSE, timeout=300)
        resp.raise_for_status()
        with open(ARCHIVE, "wb") as f:
            f.write(resp.content)
    with zipfile.ZipFile(ARCHIVE) as z:
        name = next(n for n in z.namelist() if n.lower().endswith(".csv"))
        with z.open(name) as f:
            data = pd.read_csv(f, usecols=["URL", "label"], encoding="utf-8-sig")
    # Dans PhiUSIIL, 1 = légitime et 0 = phishing : l'inverse de notre convention
    legit = prepare(sorted(set(data.URL[data.label == 1].astype(str))))
    phishing = prepare(sorted(set(data.URL[data.label == 0].astype(str))))
    return legit + phishing, np.array([0] * len(legit) + [1] * len(phishing))


def dataset(urls, y):
    X = np.array([extract_features(u) for u in urls])
    return X, y, np.array([domain_of(u) for u in urls])


def describe(name, urls, y):
    """Montre les différences de forme entre les classes, source possible de biais."""
    for label, text in ((0, "légitimes"), (1, "phishing")):
        group = [u for u, value in zip(urls, y) if value == label]
        path = np.mean([urlparse(u).path not in ("", "/") for u in group])
        https = np.mean([u.lower().startswith("https://") for u in group])
        print(f"{name:<9} {text:<10} {len(group):>7} URLs   avec chemin : {path:6.1%}   https : {https:6.1%}")


def run(source, target=None):
    """Entraîne sur `source` ; teste sur `target`, ou sur des domaines mis de côté."""
    X, y, groups = source
    results = {}
    for seed in GRAINES:
        rest = np.arange(len(y))
        if target is None:
            rest, test = split(rest, groups, 0.2, seed)
            X_test, y_test = X[test], y[test]
        train, val = split(rest, groups, 0.25, seed)
        if target is not None:
            unseen = ~np.isin(target[2], groups)  # aucun domaine déjà vu
            X_test, y_test = target[0][unseen], target[1][unseen]
        model = HistGradientBoostingClassifier(
            max_iter=250, max_depth=10, min_samples_leaf=20, l2_regularization=0.1, random_state=seed
        ).fit(X[train], y[train])
        p_val, p_test = model.predict_proba(X[val])[:, 1], model.predict_proba(X_test)[:, 1]

        results.setdefault("Sans incertitude", []).append(evaluate(p_test, y_test, 0.5, 0.5))
        for error in ERREURS_VISEES:
            low, high = thresholds(p_val, y[val], error)
            results.setdefault(f"Erreur visée {error:.0%}", []).append(
                evaluate(p_test, y_test, low, high))

    for name, runs in results.items():
        print(f"  {name}")
        for metric in runs[0]:
            values = [r[metric] for r in runs]
            print(f"    {metric:<30} {np.mean(values):6.1%}  (± {np.std(values):.1%})")


def main():
    ours_urls, ours_y = load_urls()
    other_urls, other_y = load_phiusiil()
    describe("Nos URLs", ours_urls, ours_y)
    describe("PhiUSIIL", other_urls, other_y)
    ours, other = dataset(ours_urls, ours_y), dataset(other_urls, other_y)

    print("\n1. PhiUSIIL seulement")
    run(other)
    print("\n2. Entraîné sur nos données, testé sur PhiUSIIL")
    run(ours, other)
    print("\n3. Entraîné sur PhiUSIIL, testé sur nos données")
    run(other, ours)


if __name__ == "__main__":
    main()
