/**
 * WEB-VIGILANTE AI — Popup Dashboard Script
 */

const ext = globalThis.browser || globalThis.chrome;

const statusCard = document.getElementById("status-card");
const statusBadge = document.getElementById("status-badge");
const riskPill = document.getElementById("risk-pill");
const domainName = document.getElementById("domain-name");
const confidenceText = document.getElementById("confidence-text");
const lastScanText = document.getElementById("last-scan-text");
const reasonsList = document.getElementById("reasons-list");
const recommendationText = document.getElementById("recommendation-text");
const toggleProtection = document.getElementById("toggle-protection");
const historyList = document.getElementById("history-list");
const backendStatusText = document.getElementById("backend-status-text");

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(iso) {
  if (!iso) return "--";
  try {
    return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "--";
  }
}

function renderTabState(state) {
  const cls = state?.classification || "UNSUPPORTED";
  statusCard.className = "status-card";

  if (cls === "SAFE") statusCard.classList.add("state-safe");
  else if (cls === "SUSPICIOUS") statusCard.classList.add("state-suspicious");
  else if (cls === "MALICIOUS") statusCard.classList.add("state-malicious");
  else if (cls === "OFFLINE") statusCard.classList.add("state-offline");

  if (cls === "UNSUPPORTED") {
    statusBadge.textContent = "INTERNAL PAGE";
    riskPill.textContent = "Risk: N/A";
    domainName.textContent = "Browser internal or unsupported page";
    confidenceText.textContent = "Confidence: N/A";
    lastScanText.textContent = "Not scanned";
    reasonsList.innerHTML = "<li>Browser internal URLs are intentionally excluded for safety.</li>";
    recommendationText.textContent = "Open any http:// or https:// website to activate protection.";
    return;
  }

  statusBadge.textContent = cls;
  riskPill.textContent =
    typeof state?.risk_score === "number" ? `Risk: ${state.risk_score}/100` : "Risk: --/100";
  domainName.textContent = state?.domain || "Unknown domain";
  confidenceText.textContent =
    typeof state?.confidence === "number" ? `Confidence: ${state.confidence}%` : "Confidence: --";
  lastScanText.textContent = `Last scan: ${formatTime(state?.analyzed_at)}`;

  const reasons = Array.isArray(state?.reasons) && state.reasons.length
    ? state.reasons
    : ["No indicators available yet."];
  reasonsList.innerHTML = reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
  recommendationText.textContent =
    state?.recommendation || "Normal browsing precautions are recommended.";
}

async function loadHistory() {
  const resp = await ext.runtime.sendMessage({ type: "GET_HISTORY" });
  const items = Array.isArray(resp?.history) ? resp.history : [];
  if (!items.length) {
    historyList.innerHTML = '<div class="empty-state">No scans recorded yet.</div>';
    return;
  }

  historyList.innerHTML = items
    .slice(0, 20)
    .map(
      (item) => `
      <div class="history-item">
        <div>
          <div class="history-domain">${escapeHtml(item.domain)}</div>
          <div class="history-time">${escapeHtml(new Date(item.timestamp).toLocaleString())}</div>
        </div>
        <span class="history-tag tag-${escapeHtml(item.classification)}">
          ${escapeHtml(item.classification)} (${Number(item.risk_score ?? 0)})
        </span>
      </div>
    `
    )
    .join("");
}

async function refreshBackendStatus() {
  const health = await ext.runtime.sendMessage({ type: "CHECK_BACKEND_HEALTH" });
  if (health?.online) {
    backendStatusText.textContent = health.model_loaded ? "Online (ML Ready)" : "Online (Model Missing)";
    backendStatusText.style.color = health.model_loaded ? "#34d399" : "#fbbf24";
  } else {
    backendStatusText.textContent = "Offline / Disconnected";
    backendStatusText.style.color = "#fda4af";
  }
}

async function initPopup() {
  // Tab switching
  document.querySelectorAll(".tab").forEach((tabBtn) => {
    tabBtn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tabBtn.classList.add("active");
      document.getElementById(`panel-${tabBtn.dataset.tab}`)?.classList.add("active");
    });
  });

  const resp = await ext.runtime.sendMessage({ type: "GET_TAB_STATE" });
  if (resp?.settings) {
    toggleProtection.checked = Boolean(resp.settings.protectionEnabled);
  }
  renderTabState(resp?.state);

  await Promise.all([loadHistory(), refreshBackendStatus()]);

  toggleProtection.addEventListener("change", async () => {
    await ext.runtime.sendMessage({
      type: "UPDATE_SETTINGS",
      settings: { protectionEnabled: toggleProtection.checked },
    });
    const updated = await ext.runtime.sendMessage({ type: "GET_TAB_STATE" });
    renderTabState(updated?.state);
  });

  document.getElementById("btn-rescan").addEventListener("click", async () => {
    statusBadge.textContent = "SCANNING";
    const res = await ext.runtime.sendMessage({ type: "MANUAL_RESCAN" });
    if (res?.state) {
      renderTabState(res.state);
      await loadHistory();
    }
  });

  document.getElementById("btn-show-overlay").addEventListener("click", async () => {
    await ext.runtime.sendMessage({ type: "SHOW_OVERLAY_ON_ACTIVE_TAB" });
  });

  document.getElementById("btn-open-settings").addEventListener("click", () => {
    ext.runtime.sendMessage({ type: "OPEN_SETTINGS" });
  });

  document.getElementById("btn-open-full-settings").addEventListener("click", () => {
    ext.runtime.sendMessage({ type: "OPEN_SETTINGS" });
  });

  document.getElementById("btn-clear-history").addEventListener("click", async () => {
    await ext.runtime.sendMessage({ type: "CLEAR_HISTORY" });
    await loadHistory();
  });
}

initPopup();
