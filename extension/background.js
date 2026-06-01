const API_URL = "http://127.0.0.1:8000/predict";

async function scanUrl(url) {
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  });

  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`API error ${response.status}: ${detail}`);
  }

  return response.json();
}

function notifyThreat(result, url) {
  if (result.risk_level !== "malicious") return;

  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon.svg",
    title: "ZeroPhish: Malicious Website",
    message: `${new URL(url).hostname} looks like a phishing threat.`
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type !== "SCAN_URL") return false;

  scanUrl(message.url)
    .then((result) => {
      notifyThreat(result, message.url);
      if (sender.tab?.id && result.risk_level === "malicious") {
        chrome.tabs.sendMessage(sender.tab.id, { type: "SHOW_WARNING", result });
      }
      sendResponse({ ok: true, result });
    })
    .catch((error) => sendResponse({ ok: false, error: error.message }));

  return true;
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url?.startsWith("http")) return;

  scanUrl(tab.url)
    .then((result) => {
      chrome.storage.local.set({ lastScan: { url: tab.url, result, scannedAt: Date.now() } });
      notifyThreat(result, tab.url);
      if (result.risk_level === "malicious") {
        chrome.tabs.sendMessage(tabId, { type: "SHOW_WARNING", result }).catch(() => {});
      }
    })
    .catch(() => {});
});
