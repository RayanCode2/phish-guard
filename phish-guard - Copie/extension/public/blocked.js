const params = new URLSearchParams(window.location.search);
const blockedUrl = params.get("url") || "";
document.getElementById("blocked-url").textContent = blockedUrl || "Inconnue";
document.getElementById("score").textContent = params.get("score") || "100";

document.getElementById("back-btn").addEventListener("click", () => {
  history.back();
});

document.getElementById("trust-btn").addEventListener("click", async () => {
  if (!blockedUrl) return;
  const hostname = new URL(blockedUrl).hostname;
  const { whitelist = [] } = await chrome.storage.local.get("whitelist");
  if (!whitelist.includes(hostname)) {
    whitelist.push(hostname);
    await chrome.storage.local.set({ whitelist });
  }
  window.location.href = blockedUrl;
});