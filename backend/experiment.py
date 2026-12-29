"""Expérience : détection par l'URL seule, avec une zone « à vérifier ».

Le modèle est évalué seul, sans les règles de l'application. Les domaines sont
séparés en trois groupes : entraînement (60 %), validation pour choisir les
seuils (20 %) et test (20 %). L'expérience est répétée avec 5 découpages.
"""
import os
import random

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import GroupShuffleSplit

from features import extract_features
from retrain import domain_of, prepare
from train_model import fetch_malicious_urls

PHISHING_FILE = "phishing_urls.txt"  # copie conservée pour pouvoir refaire l'expérience
ERREURS_VISEES = (0.05, 0.02)
GRAINES = range(5)


def load_urls():
    random.seed(42)
    if not os.path.exists(PHISHING_FILE):
        with open(PHISHING_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(fetch_malicious_urls(20000)))
    with open("legit_urls.txt", encoding="utf-8") as f:
        legit = prepare(sorted(set(f.read().split())))
    with open(PHISHING_FILE, encoding="utf-8") as f:
        phishing = prepare(sorted(set(f.read().split())))
    return legit + phishing, np.array([0] * len(legit) + [1] * len(phishing))


def split(indices, groups, test_size, seed):
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    a, b = next(splitter.split(indices, groups=groups[indices]))
    return indices[a], indices[b]


def thresholds(p, y, target):
    """p <= bas : légitime. p >= haut : phishing. Entre les deux : à vérifier.

    Les seuils sont les plus larges qui respectent le taux d'erreur visé sur la
    validation, séparément pour chaque type de décision.
    """
    def limit(scores, wrong):
        order = np.argsort(scores, kind="stable")
        s, w = scores[order], wrong[order]
        rate = np.cumsum(w) / np.arange(1, len(w) + 1)
        last_of_value = np.append(s[1:] != s[:-1], True)
        ok = np.where((rate <= target) & last_of_value)[0]
        return s[ok[-1]] if len(ok) else -np.inf

    low = limit(p, y == 1)
    high = -limit(-p, y == 0)
    if low >= high:  # les zones se chevauchent : aucune incertitude nécessaire
        low = high = 0.5
    return low, high


def evaluate(p, y, low, high):
    phishing = p >= high
    legit = (p <= low) & ~phishing
    decided = phishing | legit
    wrong = (phishing & (y == 0)) | (legit & (y == 1))
    return {
        "tranchés": decided.mean(),
        "erreurs parmi les tranchés": wrong.sum() / max(decided.sum(), 1),
        "légitimes déclarés phishing": (phishing & (y == 0)).sum() / (y == 0).sum(),
        "phishing déclaré légitime": (legit & (y == 1)).sum() / (y == 1).sum(),
    }


def main():
    urls, y = load_urls()
    X = np.array([extract_features(u) for u in urls])
    groups = np.array([domain_of(u) for u in urls])
    print(f"{(y == 0).sum()} URLs légitimes, {(y == 1).sum()} de phishing\n")

    results = {}
    for seed in GRAINES:
        rest, test = split(np.arange(len(y)), groups, 0.2, seed)
        train, val = split(rest, groups, 0.25, seed)
        model = HistGradientBoostingClassifier(
            max_iter=250, max_depth=10, min_samples_leaf=20, l2_regularization=0.1, random_state=seed
        ).fit(X[train], y[train])
        p_val, p_test = model.predict_proba(X[val])[:, 1], model.predict_proba(X[test])[:, 1]

        results.setdefault("Sans incertitude (seuil 50 %)", []).append(
            evaluate(p_test, y[test], 0.5, 0.5))
        for target in ERREURS_VISEES:
            low, high = thresholds(p_val, y[val], target)
            results.setdefault(f"Avec incertitude, erreur visée {target:.0%}", []).append(
                evaluate(p_test, y[test], low, high))

    for name, runs in results.items():
        print(name)
        for metric in runs[0]:
            values = [r[metric] for r in runs]
            print(f"  {metric:<30} {np.mean(values):6.1%}  (± {np.std(values):.1%})")
        print()


if __name__ == "__main__":
    main()
