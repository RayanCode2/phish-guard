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
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "phishguard-analyze-link",
      title: "🛡️ Vérifier avec PhishGuard",
      contexts: ["link", "selection"],
    });
  });
});

// Trouve la première adresse web dans un texte surligné
function findLink(text) {
  return text
    .split(/\s+/)
    .map((word) => word.replace(/^[<("'«[]+|[>)"'»\].,;:!?]+$/g, ""))
    .find(
      (word) =>
        /^https?:\/\/\S+$/i.test(word) ||
        /^([\p{L}\p{N}-]+\.)+\p{L}{2,}([/:?#]\S*)?$/u.test(word) ||
        /^(\d{1,3}\.){3}\d{1,3}([/:?#]\S*)?$/.test(word)
    );
}

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== "phishguard-analyze-link") return;

  // La vraie destination du lien passe avant le texte affiché, qui peut mentir
  const link = info.linkUrl || findLink(info.selectionText || "") || "";

  chrome.windows.create({
    url: chrome.runtime.getURL(`index.html?lien=${encodeURIComponent(link)}`),
    type: "popup",
    width: 420,
    height: 640,
  });
});
