function removeExistingWarning() {
  document.getElementById("zerophish-warning-overlay")?.remove();
}

function showWarning(result) {
  removeExistingWarning();

  const overlay = document.createElement("div");
  overlay.id = "zerophish-warning-overlay";
  overlay.innerHTML = `
    <div class="zerophish-warning-card">
      <div class="zerophish-shield">!</div>
      <div>
        <h1>Malicious Website Blocked</h1>
        <p>This page matches phishing indicators detected by ZeroPhish.</p>
        <p class="zerophish-confidence">Confidence: ${Math.round(result.confidence * 100)}%</p>
        <ul>${result.reasons.map((reason) => `<li>${reason}</li>`).join("")}</ul>
        <div class="zerophish-actions">
          <button id="zerophish-back">Go Back</button>
          <button id="zerophish-dismiss">Continue Anyway</button>
        </div>
      </div>
    </div>
  `;

  const style = document.createElement("style");
  style.textContent = `
    #zerophish-warning-overlay {
      position: fixed;
      inset: 0;
      z-index: 2147483647;
      display: grid;
      place-items: center;
      background: rgba(3, 7, 18, 0.88);
      color: #f8fafc;
      font-family: Inter, Arial, sans-serif;
    }
    .zerophish-warning-card {
      display: grid;
      grid-template-columns: 88px 1fr;
      gap: 24px;
      width: min(640px, calc(100vw - 32px));
      padding: 28px;
      border: 1px solid rgba(248, 113, 113, 0.45);
      border-radius: 8px;
      background: linear-gradient(145deg, #111827, #450a0a);
      box-shadow: 0 24px 80px rgba(0, 0, 0, 0.45);
    }
    .zerophish-shield {
      display: grid;
      place-items: center;
      width: 72px;
      height: 72px;
      border-radius: 8px;
      background: #dc2626;
      font-size: 44px;
      font-weight: 900;
    }
    .zerophish-warning-card h1 { margin: 0 0 8px; font-size: 24px; }
    .zerophish-warning-card p { margin: 0 0 10px; color: #fecaca; }
    .zerophish-confidence { font-weight: 700; color: #fff !important; }
    .zerophish-warning-card ul { margin: 12px 0 20px; padding-left: 18px; color: #fee2e2; }
    .zerophish-actions { display: flex; gap: 12px; flex-wrap: wrap; }
    .zerophish-actions button {
      border: 0;
      border-radius: 6px;
      padding: 10px 14px;
      font-weight: 800;
      cursor: pointer;
    }
    #zerophish-back { background: #ef4444; color: white; }
    #zerophish-dismiss { background: #1f2937; color: #e5e7eb; }
  `;
  overlay.appendChild(style);
  document.documentElement.appendChild(overlay);

  document.getElementById("zerophish-back").addEventListener("click", () => history.back());
  document.getElementById("zerophish-dismiss").addEventListener("click", removeExistingWarning);
}

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === "SHOW_WARNING") showWarning(message.result);
});
