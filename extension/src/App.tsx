import { useEffect, useState, type CSSProperties } from "react";

interface AnalysisResult {
  url: string;
  score: number;
  risk_level: "safe" | "warning" | "danger";
  ml_probability?: number | null;
  reasons: string[];
}

interface HistoryItem {
  url: string;
  score: number;
  date: string;
}

const VERDICTS = {
  safe: "Aucun danger détecté",
  warning: "Lien suspect",
  danger: "Lien dangereux",
};

async function analyze(url: string): Promise<AnalysisResult> {
  const response = await fetch("http://127.0.0.1:8000/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!response.ok) throw new Error("Erreur serveur");
  return response.json();
}

function Verdict({ data }: { data: AnalysisResult }) {
  return (
    <div className={`resultat ${data.risk_level}`}>
      <div className="verdict">
        <div className="jauge" style={{ "--score": data.score } as CSSProperties} title="Score de risque sur 100">
          <span>{data.score}</span>
        </div>
        <div>
          <strong>{VERDICTS[data.risk_level]}</strong>
          <div className="adresse">{data.url.length > 90 ? `${data.url.slice(0, 90)}…` : data.url}</div>
        </div>
      </div>
      {data.reasons.length > 0 && (
        <ul className="raisons">
          {data.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

// Lien reçu par le clic droit (null quand on ouvre l'extension normalement)
const fromMenu = new URLSearchParams(window.location.search).get("lien");

function LinkChecker() {
  const [link, setLink] = useState(fromMenu ?? "");
  const [answer, setAnswer] = useState<AnalysisResult | null>(null);
  const [message, setMessage] = useState(
    fromMenu === "" ? "Aucun lien trouvé dans le texte surligné." : ""
  );
  const [busy, setBusy] = useState(false);

  const check = async (event: { preventDefault: () => void }) => {
    event.preventDefault();
    setAnswer(null);
    await run(link);
  };

  const run = async (text: string) => {
    let url = text.trim();
    if (!url) return;
    if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
    try {
      new URL(url);
    } catch {
      setMessage("Ce lien n'est pas valide.");
      return;
    }

    setBusy(true);
    setMessage("");
    try {
      setAnswer(await analyze(url));
    } catch {
      setMessage("Impossible de joindre le backend (vérifie qu'Uvicorn tourne).");
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (fromMenu) run(fromMenu);
  }, []);

  return (
    <section className="carte">
      <h2>Vérifier un lien</h2>
      <form onSubmit={check} className="formulaire">
        <input
          value={link}
          onChange={(e) => {
            setLink(e.target.value);
            setAnswer(null);
            setMessage("");
          }}
          placeholder="Colle un lien ici"
          aria-label="Lien à vérifier"
        />
        <button type="submit" className="principal" disabled={busy || !link.trim()}>
          {busy ? "..." : "Vérifier"}
        </button>
      </form>
      {message && <p className="erreur">{message}</p>}
      {answer && <Verdict data={answer} />}
    </section>
  );
}

function App() {
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    chrome.storage.local.get("history", (data) => {
      if (Array.isArray(data.history)) setHistory(data.history);
    });

    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const currentUrl = tabs[0]?.url;

      if (!currentUrl || currentUrl.startsWith("chrome://") || currentUrl.startsWith("chrome-extension://")) {
        setError("Page interne Chrome non analysable.");
        setLoading(false);
        return;
      }

      try {
        setResult(await analyze(currentUrl));
      } catch {
        setError("Impossible de joindre le backend (vérifie qu'Uvicorn tourne).");
      } finally {
        setLoading(false);
      }
    });
  }, []);

  const clearHistory = () => {
    chrome.storage.local.set({ history: [], whitelist: [] }, () => setHistory([]));
  };

  return (
    <>
      <header className="entete">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
          <path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6l7-3z" />
          <path d="M8.8 12.2l2.2 2.2 4.2-4.4" />
        </svg>
        <div>
          <h1>PhishGuard</h1>
          <p>Protection contre l'hameçonnage</p>
        </div>
      </header>

      <main>
        <LinkChecker />

        {fromMenu === null && (
          <>
        <section className="carte">
          <h2>Page actuelle</h2>
          {loading && <p className="info">Analyse en cours...</p>}
          {error && <p className="info">{error}</p>}
          {result && <Verdict data={result} />}
        </section>

        {history.length > 0 && (
          <section className="carte">
            <div className="titre-ligne">
              <h2>Derniers sites bloqués</h2>
              <button className="lien" onClick={clearHistory}>
                Réinitialiser
              </button>
            </div>
            <ul className="historique">
              {history.slice(0, 4).map((item) => (
                <li key={item.url}>
                  <b>{item.score}</b>
                  <span title={item.url}>{item.url}</span>
                  <time>{item.date}</time>
                </li>
              ))}
            </ul>
          </section>
        )}
          </>
        )}
      </main>
    </>
  );
}

export default App;
