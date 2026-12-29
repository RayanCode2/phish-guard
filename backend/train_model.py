import io
import zipfile
import random
import string
import requests
import joblib
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.inspection import permutation_importance
from sklearn.metrics import accuracy_score, roc_auc_score, f1_score, classification_report, confusion_matrix
from features import extract_features, FEATURE_NAMES


def _random_slug(length=12) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))


def _realistic_legit_path() -> str:
    """Simule des URLs légitimes variées (courtes, e-commerce longues, articles, paramètres)."""
    choice = random.random()
    if choice < 0.35:
        return random.choice(["", "/", "/about", "/contact", "/pricing", "/docs", "/help"])
    elif choice < 0.70:
        return f"/products/{_random_slug(8)}-{_random_slug(6)}?ref=home&utm_source=web&id={random.randint(10000,999999)}"
    else:
        return f"/2026/11/article-{_random_slug(10)}-{_random_slug(10)}?page={random.randint(1,5)}&lang=en"


def fetch_malicious_urls(limit=10000) -> list[str]:
    sources = [
        ("Phishing.Database", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"),
        ("OpenPhish", "https://openphish.com/feed.txt"),
    ]
    for name, url in sources:
        try:
            print(f"Téléchargement des URLs malveillantes ({name})...")
            resp = requests.get(url, timeout=25)
            resp.raise_for_status()
            urls = [line.strip() for line in resp.text.splitlines() if line.strip().startswith("http")]
            if urls:
                random.shuffle(urls)
                return urls[:limit]
        except Exception as e:
            print(f"Échec {name} ({e}), tentative suivante...")
    raise RuntimeError("Impossible de télécharger les URLs malveillantes.")


def fetch_legit_urls(limit=10000, safelist_size=100000) -> list[str]:
    print("Téléchargement des domaines légitimes (Tranco Top 1M)...")
    resp = requests.get("https://tranco-list.eu/top-1m.csv.zip", timeout=30)
    resp.raise_for_status()
    urls = []
    top_domains = []
    with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
        with z.open(z.namelist()[0]) as f:
            for line in f:
                parts = line.decode("utf-8").strip().split(",")
                if len(parts) == 2:
                    domain = parts[1].lower()
                    if len(top_domains) < safelist_size:
                        top_domains.append(domain)
                    if len(urls) < limit:
                        prefix = random.choice(["https://www.", "https://"])
                        urls.append(f"{prefix}{domain}{_realistic_legit_path()}")
                if len(top_domains) >= safelist_size and len(urls) >= limit:
                    break

    with open("top_domains.txt", "w", encoding="utf-8") as out:
        out.write("\n".join(top_domains))
    print(f"Safelist sauvegardée : {len(top_domains)} domaines dans backend/top_domains.txt")
    return urls


def main():
    random.seed(42)

    malicious = fetch_malicious_urls(10000)
    legit = fetch_legit_urls(10000)
    print(f"Dataset prêt : {len(legit)} légitimes + {len(malicious)} malveillantes.\n")

    dataset = [(u, 0) for u in legit] + [(u, 1) for u in malicious]
    random.shuffle(dataset)

    print(f"Extraction des {len(FEATURE_NAMES)} caractéristiques...")
    X = [extract_features(url) for url, _ in dataset]
    y = [label for _, label in dataset]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    models = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
        "Random Forest": RandomForestClassifier(
            n_estimators=250, max_depth=22, min_samples_leaf=5, random_state=42, n_jobs=-1
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=250, max_depth=10, min_samples_leaf=20, l2_regularization=0.1, random_state=42
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    best_name, best_model, best_auc = None, None, -1.0

    print("\n================ BENCHMARK DES MODÈLES ================")
    for name, clf in models.items():
        cv_res = cross_validate(
            clf,
            X_train,
            y_train,
            cv=cv,
            scoring={"acc": "accuracy", "auc": "roc_auc", "f1": "f1"},
            n_jobs=-1,
        )
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        probas = clf.predict_proba(X_test)[:, 1]
        acc = accuracy_score(y_test, preds) * 100
        auc = roc_auc_score(y_test, probas) * 100
        f1 = f1_score(y_test, preds) * 100
        cv_auc = cv_res["test_auc"].mean() * 100
        print(
            f"  {name:<22} | Test Acc : {acc:5.2f}% | Test AUC : {auc:5.2f}% "
            f"| F1 : {f1:5.2f}% | CV AUC : {cv_auc:5.2f}%"
        )
        if auc > best_auc:
            best_auc = auc
            best_name = name
            best_model = clf

    print(f"\n🏆 Meilleur modèle sélectionné : {best_name} (ROC-AUC : {best_auc:.2f}%)\n")

    best_preds = best_model.predict(X_test)
    cm = confusion_matrix(y_test, best_preds)
    print("Rapport de classification (meilleur modèle) :")
    print(classification_report(y_test, best_preds, target_names=["Légitime (0)", "Malveillant (1)"]))
    print("Matrice de confusion :")
    print(f"  Vrais Négatifs (sûrs bien classés)      : {cm[0][0]}")
    print(f"  Faux Positifs (sûrs bloqués à tort)     : {cm[0][1]}")
    print(f"  Faux Négatifs (phishing ratés)          : {cm[1][0]}")
    print(f"  Vrais Positifs (phishing bien détectés) : {cm[1][1]}\n")

    if hasattr(best_model, "feature_importances_"):
        weights = best_model.feature_importances_
        print("Top 5 des caractéristiques les plus influentes :")
        for fname, imp in sorted(zip(FEATURE_NAMES, weights), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  - {fname:<22} : {imp * 100:.1f}%")
    else:
        perm = permutation_importance(best_model, X_test, y_test, n_repeats=5, random_state=42, n_jobs=-1)
        print("Top 5 des caractéristiques les plus influentes (permutation importance) :")
        for fname, imp in sorted(zip(FEATURE_NAMES, perm.importances_mean), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  - {fname:<22} : {imp:+.4f}")

    joblib.dump(best_model, "phish_model.joblib")
    print("\nNouveau modèle sauvegardé dans backend/phish_model.joblib !")


if __name__ == "__main__":
    main()