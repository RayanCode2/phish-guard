import { useEffect, useState } from "react";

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
  safe: "✅ PhishGuard ne voit pas de danger",
  warning: "⚠️ PhishGuard trouve ce lien suspect",
  danger: "🚨 PhishGuard pense que ce lien est dangereux",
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

function LinkChecker() {
  const [link, setLink] = useState("");
  const [answer, setAnswer] = useState<AnalysisResult | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const check = async (event: { preventDefault: () => void }) => {
    event.preventDefault();
    setAnswer(null);
    let url = link.trim();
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

  const color =
    answer?.risk_level === "danger" ? "#b91c1c" : answer?.risk_level === "warning" ? "#b45309" : "#15803d";

  return (
    <div style={{ marginBottom: 12, paddingBottom: 12, borderBottom: "1px solid #e5e7eb" }}>
      <form onSubmit={check} style={{ display: "flex", gap: 6 }}>
        <input
          value={link}
          onChange={(e) => {
            setLink(e.target.value);
            setAnswer(null);
            setMessage("");
          }}
          placeholder="Colle un lien à vérifier"
          aria-label="Lien à vérifier"
          style={{ flex: 1, minWidth: 0, padding: "6px 8px", border: "1px solid #d1d5db", borderRadius: 6 }}
        />
        <button type="submit" disabled={busy || !link.trim()} style={{ padding: "6px 10px", cursor: "pointer" }}>
          {busy ? "..." : "Vérifier"}
        </button>
      </form>

      {message && <p style={{ color: "#b91c1c", fontSize: 12, margin: "8px 0 0" }}>{message}</p>}

      {answer && (
        <div style={{ fontSize: 12, marginTop: 8, color }}>
          <strong>
            {VERDICTS[answer.risk_level]} ({answer.score}/100)
          </strong>
          {answer.reasons.length > 0 && (
            <ul style={{ paddingLeft: 18, margin: "4px 0 0" }}>
              {answer.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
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

  const badgeColor =
    result?.risk_level === "danger"
      ? "#ef4444"
      : result?.risk_level === "warning"
      ? "#f59e0b"
      : "#22c55e";

  return (
    <div style={{ width: 340, padding: 16, fontFamily: "system-ui, sans-serif", color: "#111827" }}>
      <h2 style={{ margin: "0 0 12px 0", fontSize: 18 }}>🛡️ PhishGuard</h2>

      <LinkChecker />

      <p style={{ fontSize: 12, fontWeight: "bold", margin: "0 0 8px 0" }}>Page actuelle</p>

      {loading && <p>Analyse en cours...</p>}
      {error && <p style={{ color: "#ef4444", fontSize: 13 }}>{error}</p>}

      {result && (
        <div>
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              backgroundColor: badgeColor,
              color: "white",
              fontWeight: "bold",
              marginBottom: 10,
              display: "flex",
              justifyContent: "space-between",
            }}
          >
            <span>Risque : {result.score}/100</span>
            <span>{result.risk_level.toUpperCase()}</span>
          </div>

          {result.ml_probability !== undefined && result.ml_probability !== null && (
            <div
              style={{
                fontSize: 12,
                background: "#f3f4f6",
                padding: "6px 10px",
                borderRadius: 6,
                marginBottom: 10,
              }}
            >
              🤖 <strong>Modèle IA (HistGradientBoosting) :</strong> {result.ml_probability}% de risque
            </div>
          )}

          <p style={{ fontSize: 12, wordBreak: "break-all", color: "#4b5563", margin: "0 0 8px 0" }}>
            <strong>URL :</strong> {result.url}
          </p>

          {result.reasons.length > 0 ? (
            <ul style={{ paddingLeft: 18, fontSize: 12, color: "#b91c1c", margin: "0 0 12px 0" }}>
              {result.reasons.map((reason, index) => (
                <li key={index}>{reason}</li>
              ))}
            </ul>
          ) : (
            <p style={{ fontSize: 13, color: "#15803d", margin: "0 0 12px 0" }}>
              Aucun signal suspect détecté sur cette URL.
            </p>
          )}
        </div>
      )}

      {history.length > 0 && (
        <div style={{ borderTop: "1px solid #e5e7eb", paddingTop: 10, marginTop: 8 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <strong style={{ fontSize: 12 }}>🚫 Derniers sites bloqués</strong>
            <button
              onClick={clearHistory}
              style={{
                fontSize: 11,
                background: "none",
                border: "none",
                color: "#6b7280",
                cursor: "pointer",
                textDecoration: "underline",
              }}
            >
              Réinitialiser
            </button>
          </div>
          <ul style={{ listStyle: "none", padding: 0, margin: 0, fontSize: 11, color: "#374151" }}>
            {history.slice(0, 4).map((item, idx) => (
              <li key={idx} style={{ marginBottom: 4, wordBreak: "break-all" }}>
                <span style={{ color: "#ef4444", fontWeight: "bold" }}>[{item.score}]</span>{" "}
                {item.url} <span style={{ color: "#9ca3af" }}>({item.date})</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export default App;