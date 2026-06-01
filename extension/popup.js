const state = document.getElementById("state");
const confidence = document.getElementById("confidence");
const urlEl = document.getElementById("url");
const reasons = document.getElementById("reasons");
const refresh = document.getElementById("refresh");

const LABELS = {
  safe: { title: "Safe", shield: "✓", body: "This website appears to be safe." },
  suspicious: { title: "Suspicious", shield: "!", body: "This website has suspicious indicators." },
  malicious: { title: "Malicious", shield: "×", body: "This website is likely a phishing threat." }
};

function setLoading(url = "Detecting...") {
  state.className = "result loading";
  state.querySelector(".shield").textContent = "...";
  state.querySelector("h1").textContent = "Scanning URL";
  state.querySelector("p").textContent = "Checking the current tab against the ZeroPhish ML engine.";
  confidence.textContent = "--";
  urlEl.textContent = url;
  reasons.innerHTML = "";
}

function setError(message) {
  state.className = "result error";
  state.querySelector(".shield").textContent = "!";
  state.querySelector("h1").textContent = "Scan Error";
  state.querySelector("p").textContent = message;
  confidence.textContent = "--";
  reasons.innerHTML = "<li>Make sure the FastAPI backend is running on port 8000.</li>";
}

function renderResult(currentUrl, result) {
  const risk = LABELS[result.risk_level] ? result.risk_level : "suspicious";
  const copy = LABELS[risk];

  state.className = `result ${risk}`;
  state.querySelector(".shield").textContent = copy.shield;
  state.querySelector("h1").textContent = copy.title;
  state.querySelector("p").textContent = copy.body;
  confidence.textContent = `${Math.round(result.confidence * 100)}%`;
  urlEl.textContent = currentUrl;
  reasons.innerHTML = result.reasons.map((reason) => `<li>${reason}</li>`).join("");
}

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function scanCurrentTab() {
  const tab = await getCurrentTab();
  if (!tab?.url?.startsWith("http")) {
    setError("ZeroPhish can scan HTTP and HTTPS pages only.");
    return;
  }

  setLoading(tab.url);
  chrome.runtime.sendMessage({ type: "SCAN_URL", url: tab.url }, (response) => {
    if (chrome.runtime.lastError) {
      setError(chrome.runtime.lastError.message);
      return;
    }
    if (!response?.ok) {
      setError(response?.error || "Unable to scan this URL.");
      return;
    }
    renderResult(tab.url, response.result);
  });
}

refresh.addEventListener("click", scanCurrentTab);
scanCurrentTab();
