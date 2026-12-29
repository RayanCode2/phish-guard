const params = new URLSearchParams(window.location.search);
const blockedUrl = params.get("url") || "";
document.getElementById("blocked-url").textContent = blockedUrl || "Adresse inconnue";
document.getElementById("score").textContent = params.get("score") || "100";

// Demande au serveur les raisons du blocage ; la page reste utilisable sans lui
async function showReasons() {
  if (!blockedUrl) return;
  try {
    const response = await fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: blockedUrl }),
    });
    if (!response.ok) return;
    const data = await response.json();
    // Si l'adresse seule n'est pas dangereuse, le blocage vient du contenu de la page
    const reasons =
      data.risk_level === "danger" ? data.reasons : ["Le contenu de la page a augmenté le risque."];
    for (const reason of reasons) {
      const item = document.createElement("li");
      item.textContent = reason;
      document.getElementById("raisons").appendChild(item);
    }
    document.getElementById("pourquoi").hidden = reasons.length === 0;
  } catch {
    // Serveur injoignable : on n'affiche pas les raisons
  }
}
showReasons();

// Revenir en arrière rouvrirait le site bloqué : on va sur un nouvel onglet
document.getElementById("back-btn").addEventListener("click", () => {
  chrome.tabs.update({ url: "chrome://newtab" });
});

// Deux clics sont nécessaires pour ignorer le blocage
let confirmed = false;
const trustButton = document.getElementById("trust-btn");
trustButton.addEventListener("click", async () => {
  if (!/^https?:\/\//i.test(blockedUrl)) return;
  if (!confirmed) {
    confirmed = true;
    trustButton.textContent = "Cliquez encore pour faire confiance à ce site";
    return;
  }
  const hostname = new URL(blockedUrl).hostname;
  const { whitelist = [] } = await chrome.storage.local.get("whitelist");
  if (!whitelist.includes(hostname)) {
    whitelist.push(hostname);
    await chrome.storage.local.set({ whitelist });
  }
  window.location.href = blockedUrl;
});
