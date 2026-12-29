"""Entraîne un nouveau modèle sur de vraies URLs et le compare à l'actuel."""
import random
from urllib.parse import urlparse

import joblib
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import GroupShuffleSplit

from features import extract_features
from train_model import fetch_malicious_urls

PER_DOMAIN = 20


def domain_of(url: str) -> str:
    return ".".join((urlparse(url).hostname or "").split(".")[-2:])


def prepare(urls):
    """Retire les URLs illisibles et limite le poids de chaque domaine."""
    random.shuffle(urls)
    count, kept = {}, []
    for url in urls:
        try:
            domain = domain_of(url)
            extract_features(url)
        except ValueError:
            continue
        count[domain] = count.get(domain, 0) + 1
        if domain and count[domain] <= PER_DOMAIN:
            kept.append(url)
    return kept


def report(name, model, X, y):
    flagged = model.predict_proba(X)[:, 1] >= 0.6
    false_pos = sum(f for f, label in zip(flagged, y) if label == 0) / y.count(0)
    detected = sum(f for f, label in zip(flagged, y) if label == 1) / y.count(1)
    print(f"  {name:<8} faux positifs : {false_pos:6.1%}   phishing détecté : {detected:6.1%}")


def main():
    random.seed(42)
    with open("legit_urls.txt", encoding="utf-8") as f:
        legit = prepare(f.read().split())
    if len(legit) < 3000:
        raise SystemExit(f"Seulement {len(legit)} URLs légitimes : relance collect_urls.py.")
    malicious = prepare(fetch_malicious_urls(20000))
    if len(malicious) < 3000:
        raise SystemExit(f"Seulement {len(malicious)} URLs de phishing : résultats non fiables, réessaie plus tard.")

    urls = legit + malicious
    y = [0] * len(legit) + [1] * len(malicious)
    X = [extract_features(u) for u in urls]
    # Un même domaine ne peut pas être à la fois dans l'entraînement et dans le test
    split = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train, test = next(split.split(X, y, groups=[domain_of(u) for u in urls]))

    model = HistGradientBoostingClassifier(
        max_iter=250, max_depth=10, min_samples_leaf=20, l2_regularization=0.1, random_state=42
    )
    model.fit([X[i] for i in train], [y[i] for i in train])

    X_test, y_test = [X[i] for i in test], [y[i] for i in test]
    print(f"\n{len(legit)} légitimes, {len(malicious)} malveillantes. Sur le jeu de test :")
    report("Actuel", joblib.load("phish_model.joblib"), X_test, y_test)
    report("Nouveau", model, X_test, y_test)
    joblib.dump(model, "phish_model_nouveau.joblib")
    print("\nEnregistré : phish_model_nouveau.joblib (le modèle actuel n'est pas remplacé).")


if __name__ == "__main__":
    main()
