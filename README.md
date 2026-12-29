# PhishGuard

A Chrome extension that checks every page you open and blocks the ones that look like phishing. It combines security rules with a machine learning model, and always explains its verdict.

The analysis runs in a Python API on your own computer.

![A blocked site, with the reasons](docs/blocked.png)

| Dangerous | Suspicious | Safe |
|---|---|---|
| ![Dangerous link](docs/popup-danger.png) | ![Suspicious link](docs/popup-warning.png) | ![Safe link](docs/popup-safe.png) |

> The interface is in French.

## Features

- **Automatic protection:** each page is scored from 0 to 100 as it loads. The icon shows the verdict, and dangerous sites are replaced by a warning page.
- **Clear reasons:** every alert lists what was found, such as an imitated brand, a raw IP address or a missing HTTPS connection.
- **Check before you click:** paste a link in the popup, or right-click a link or selected text on any page.
- **Page inspection:** password fields, card fields and forms that send data to another domain raise the score.
- **User control:** you can trust a blocked site after a double confirmation, and review the last blocked sites.

## How it works

```mermaid
flowchart LR
    E[Chrome extension<br/>React, TypeScript] -->|URL and page signals| A[Local API<br/>FastAPI]
    A --> R[Resolve redirects]
    R --> U[URLhaus lookup]
    U --> S{Popular domain?}
    S -->|yes| OK[Safe]
    S -->|no| H[Rules + ML model]
    H --> V[Score, verdict, reasons]
```

1. **Redirects** from less common sites are followed for up to 5 hops, so a shortened link is judged by its real destination.
2. **URLhaus**, a public database of malicious URLs, is queried if you have set a key.
3. **Popular domains** from the [Tranco](https://tranco-list.eu) top 100,000 are considered safe over HTTPS. Hosts where anyone can publish, such as `github.io` or Google Sites, are excluded from this shortcut.
4. **Rules** look for typosquatting on 15 brands, suspicious domain extensions, excessive subdomains, sensitive keywords, random-looking names and more.
5. **The model** estimates the probability of phishing. On its own it can only raise a warning: blocking a site requires other evidence.

| Score | Verdict | Action |
|---|---|---|
| 0 to 29 | Safe | Green badge |
| 30 to 59 | Suspicious | Orange badge |
| 60 to 100 | Dangerous | Page blocked |

## Machine learning

The model is a scikit-learn `HistGradientBoostingClassifier`. It uses 21 features computed from the URL alone: lengths, character counts, entropy, HTTPS, punycode, redirect parameters and others.

- **Real data:** legitimate URLs are collected from the home pages of popular sites, and phishing URLs come from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), with OpenPhish as a fallback.
- **No domain leakage:** training and test sets never share a domain, and each domain is limited to 20 URLs.
- **Uncertainty zone:** `experiment.py` measures what is gained when the model can answer "to be checked" instead of always deciding.
- **External validation:** `experiment_phiusiil.py` trains and tests across this dataset and [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
- **Explainability:** `explain.py` uses SHAP to show which features drove a prediction.

### Results

These results are for the **model alone**, using only the URL, without the extension's rules or its list of popular sites. They come from `experiment.py`: 13,638 legitimate and 14,552 phishing URLs, averaged over 5 random splits, always tested on domains the model has never seen.

| | URLs decided | Errors among decided | Legitimate flagged as phishing | Phishing missed |
|---|---|---|---|---|
| Always decide | 100% | 14.1% ± 1.3 | 16.2% ± 2.4 | 12.1% ± 0.3 |
| Uncertainty zone, 5% error target | 66.8% ± 2.8 | 4.8% ± 1.2 | 3.4% ± 1.8 | 2.9% ± 0.9 |
| Uncertainty zone, 2% error target | 40.2% ± 5.9 | 2.1% ± 1.1 | 1.2% ± 1.3 | 0.6% ± 0.4 |

**Takeaway:** a URL alone is often not enough to decide. Letting the model say "to be checked" on a third of the URLs cuts its error rate from 14.1% to 4.8%. This is why the model on its own only raises a warning in the extension and never blocks a page.

**Dataset bias:** in this data, 99.2% of legitimate URLs use HTTPS, against 74.6% of phishing URLs, so part of the score comes from that difference. A more recent phishing list contains only 11.5% HTTPS URLs. Testing on it raised detection to 95.2% with 3.0% false positives, but this mostly reflects the missing HTTPS, so it is not reported as the model's performance.

## Security

- The API only accepts browser calls from Chrome extensions, and rejects unexpected host names to prevent DNS rebinding.
- Every redirect is checked before it is followed. Addresses on the local network are refused, which prevents server-side request forgery (SSRF).

## Installation

**Requirements:** Python 3.12 or later, Node.js 22 or later, and Chrome.

**1. Start the API**

```bash
git clone https://github.com/RayanCode2/phish-guard.git
cd phish-guard/backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app
```

It listens on `http://127.0.0.1:8000` and must stay running while you browse.

*Optional:* to enable the URLhaus lookup, create a free key on the [abuse.ch portal](https://auth.abuse.ch) and set it in the same terminal before starting the API. Never commit the key.

```bash
export URLHAUS_AUTH_KEY="your-key"        # PowerShell: $env:URLHAUS_AUTH_KEY = "your-key"
```

**2. Build the extension**, in a second terminal

```bash
cd phish-guard/extension
npm install
npm run build
```

**3. Load it in Chrome**

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select the `extension/dist` folder.

## Tests and experiments

Run these from the `backend` folder:

```bash
python -m unittest                          # tests

python collect_urls.py                      # collect legitimate URLs
python add_homepages.py                     # add home pages
python retrain.py                           # train and compare with the current model

pip install -r requirements-experiment.txt
python explain.py https://example.com/login # explain a prediction
```

## Project structure

| Path | Role |
|---|---|
| `backend/main.py` | API |
| `backend/analyzer.py` | Rules, score and verdict |
| `backend/features.py` | URL features for the model |
| `backend/retrain.py`, `experiment*.py`, `explain.py` | Training, evaluation and explanations |
| `extension/src/` | Popup |
| `extension/public/` | Background script, page inspection and blocking page |

## Privacy

There is no PhishGuard server and no account. However, the API visits less common sites to follow their redirects. If you set a URLhaus key, the address of each page checked is also sent to URLhaus.

## Known limitations

- If the local API is not running, pages are not checked.
- A page starts loading before the verdict arrives.
- Root domains are read as the last two labels, which is inaccurate for suffixes such as `.co.uk`.
- No detector is perfect. A "safe" verdict is not a guarantee.

## Author

Rayan Adan Ali
