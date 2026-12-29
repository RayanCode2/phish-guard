"""Explique les prédictions du modèle avec SHAP.

  python explain.py https://exemple.com/login   explique une URL
  python explain.py                             importance globale des caractéristiques
"""
import os
import random
import sys

import joblib
import numpy as np
import shap

from features import extract_features

MODEL_PATH = os.path.join(os.path.dirname(__file__), "phish_model.joblib")

# Même ordre que la liste retournée par extract_features
NOMS = [
    "longueur de l'adresse", "longueur du nom de domaine complet", "longueur du chemin",
    "longueur du domaine principal", "nombre de points", "nombre de tirets", "nombre de « / »",
    "chiffres dans le domaine", "chiffres dans le chemin", "majuscules dans le chemin",
    "adresse IP", "présence d'un @", "HTTPS", "caractères trompeurs (punycode)",
    "sous-domaine de type « login »", "paramètre de redirection", "désordre du domaine complet",
    "désordre du domaine principal", "désordre du chemin", "proportion de chiffres",
    "proportion de majuscules",
]


def shap_values(model, X):
    """Contributions en « log-odds » : positif = vers phishing, négatif = vers légitime."""
    return shap.TreeExplainer(model).shap_values(np.array(X))


def explain_url(model, url):
    features = extract_features(url)
    values = shap_values(model, [features])[0]
    proba = model.predict_proba([features])[0][1]
    print(f"\n{url}\nProbabilité de phishing selon le modèle : {proba:.1%}\n")
    print(f"{'Caractéristique':<36}{'valeur':>8}{'effet':>9}")
    for i in np.argsort(-np.abs(values))[:6]:
        sens = "vers phishing" if values[i] > 0 else "vers légitime"
        print(f"{NOMS[i]:<36}{features[i]:>8.2f}{values[i]:>+9.2f}  {sens}")


def global_importance(model, size=2000):
    random.seed(42)
    urls = []
    for name in ("legit_urls.txt", "phishing_urls.txt"):
        with open(name, encoding="utf-8") as f:
            all_urls = sorted(set(f.read().split()))
        random.shuffle(all_urls)
        count = 0
        for url in all_urls:
            if count == size // 2:
                break
            try:
                extract_features(url)
            except ValueError:
                continue
            urls.append(url)
            count += 1
    importance = np.abs(shap_values(model, [extract_features(u) for u in urls])).mean(axis=0)
    print(f"\nImportance moyenne sur {len(urls)} URLs :\n")
    for i in np.argsort(-importance)[:10]:
        print(f"  {NOMS[i]:<36}{importance[i]:.2f}")


def main():
    model = joblib.load(MODEL_PATH)
    if len(sys.argv) > 1:
        explain_url(model, sys.argv[1])
    else:
        global_importance(model)


if __name__ == "__main__":
    main()
