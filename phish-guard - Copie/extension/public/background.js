chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" || !tab.url) return;

  if (
    tab.url.startsWith("chrome://") ||
    tab.url.startsWith("chrome-extension://") ||
    tab.url.startsWith("http://127.0.0.1:8000")
  ) {
    return;
  }

  // 1. Vérifier si le domaine est dans la Whitelist
  const hostname = new URL(tab.url).hostname;
  const { whitelist = [] } = await chrome.storage.local.get("whitelist");
  if (whitelist.includes(hostname)) {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#3b82f6" });
    return;
  }

  try {
    const response = await fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url }),
    });

    if (!response.ok) return;
    const data = await response.json();

    if (data.risk_level === "danger") {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });

      // 2. Sauvegarder dans l'historique des sites bloqués (max 10)
      const { history = [] } = await chrome.storage.local.get("history");
      const entry = {
        url: tab.url,
        score: data.score,
        date: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      };
      const updatedHistory = [entry, ...history.filter((h) => h.url !== tab.url)].slice(0, 10);
      await chrome.storage.local.set({ history: updatedHistory });

      const blockedUrl =
        chrome.runtime.getURL("blocked.html") +
        `?url=${encodeURIComponent(tab.url)}&score=${data.score}`;
      chrome.tabs.update(tabId, { url: blockedUrl });
    } else if (data.risk_level === "warning") {
      chrome.action.setBadgeText({ tabId, text: "?" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
    } else {
      chrome.action.setBadgeText({ tabId, text: "OK" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#22c55e" });
    }
  } catch (err) {
    console.error("PhishGuard backend injoignable :", err);
  }
});

chrome.runtime.onMessage.addListener(async (message, sender) => {
  if (message.type !== "DOM_SIGNALS" || !sender.tab?.id) return;

  const tabId = sender.tab.id;
  const hostname = new URL(message.url).hostname;
  const { whitelist = [] } = await chrome.storage.local.get("whitelist");
  if (whitelist.includes(hostname)) return;

  try {
    const response = await fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: message.url,
        dom_signals: message.dom_signals,
      }),
    });

    if (!response.ok) return;
    const data = await response.json();

    if (data.risk_level === "danger") {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });

      const blockedUrl =
        chrome.runtime.getURL("blocked.html") +
        `?url=${encodeURIComponent(message.url)}&score=${data.score}`;
      chrome.tabs.update(tabId, { url: blockedUrl });
    }
  } catch (err) {
    console.error("Erreur analyse DOM :", err);
  }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "phishguard-analyze-link",
    title: "🛡️ Analyser ce lien avec PhishGuard",
    contexts: ["link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "phishguard-analyze-link" || !info.linkUrl) return;

  try {
    const response = await fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: info.linkUrl }),
    });

    if (!response.ok) return;
    const data = await response.json();

    const statusEmoji =
      data.risk_level === "danger"
        ? "🚨 DANGER"
        : data.risk_level === "warning"
        ? "⚠️ ATTENTION"
        : "✅ SÛR";

    const badgeColor =
      data.risk_level === "danger"
        ? "#ef4444"
        : data.risk_level === "warning"
        ? "#f59e0b"
        : "#22c55e";

    if (tab?.id) {
      chrome.action.setBadgeText({ tabId: tab.id, text: `${data.score}` });
      chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: badgeColor });
    }

    const destInfo =
      data.final_url && data.final_url !== info.linkUrl
        ? `\nDestination finale : ${data.final_url}`
        : "";

    const fallbackPngIcon =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    try {
      chrome.notifications.create({
        type: "basic",
        iconUrl: fallbackPngIcon,
        title: `PhishGuard : ${statusEmoji} (${data.score}/100)`,
        message: `${data.reasons?.[0] || "Aucun signal suspect détecté."}${destInfo}`,
      });
    } catch (notifErr) {
      console.warn("Notification ignorée :", notifErr);
    }
  } catch {
    console.error("PhishGuard backend injoignable pour le clic droit.");
  }
});