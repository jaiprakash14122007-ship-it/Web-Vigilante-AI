/**
 * WEB-VIGILANTE AI — Settings & History Script
 */

const ext = globalThis.browser || globalThis.chrome;

const optProtection = document.getElementById("opt-protection");
const optOverlay = document.getElementById("opt-overlay");
const optAnimation = document.getElementById("opt-animation");
const optAutoAnalyze = document.getElementById("opt-auto-analyze");
const optBackendUrl = document.getElementById("opt-backend-url");
const healthBadge = document.getElementById("health-badge");
const backendFeedback = document.getElementById("backend-feedback");
const modelSummary = document.getElementById("model-summary");
const historyTbody = document.getElementById("history-tbody");

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function checkBackend(backendUrl) {
  const health = await ext.runtime.sendMessage({ type: "CHECK_BACKEND_HEALTH" });
  if (health?.online) {
    healthBadge.textContent = health.model_loaded
      ? "Backend Connected • ML Ready"
      : "Backend Connected • Model Not Loaded";
    healthBadge.className = "health-badge online";
    backendFeedback.textContent = `Connected to ${backendUrl} (${health.status})`;
    backendFeedback.style.color = "#34d399";

    try {
      const resp = await fetch(`${backendUrl}/model-info`);
      if (resp.ok) {
        const info = await resp.json();
        const metrics = info?.training_metadata?.evaluation_metrics;
        const accText = metrics ? ` | Test Accuracy: ${(metrics.accuracy * 100).toFixed(1)}%` : "";
        modelSummary.textContent = `${info.model_name} (${info.num_features} lexical/structural URL features${accText}).`;
      }
    } catch {
      modelSummary.textContent = "Backend is online, unable to read /model-info.";
    }
  } else {
    healthBadge.textContent = "Backend Offline";
    healthBadge.className = "health-badge offline";
    backendFeedback.textContent = `Unable to reach ${backendUrl}. Start FastAPI with uvicorn backend.main:app.`;
    backendFeedback.style.color = "#fca5a5";
    modelSummary.textContent = "Start the Python FastAPI backend to inspect live ML model metadata.";
  }
}

async function renderHistory() {
  const resp = await ext.runtime.sendMessage({ type: "GET_HISTORY" });
  const history = Array.isArray(resp?.history) ? resp.history : [];
  if (!history.length) {
    historyTbody.innerHTML =
      '<tr><td colspan="4" class="empty-cell">No scan history recorded yet.</td></tr>';
    return;
  }

  historyTbody.innerHTML = history
    .map(
      (item) => `
      <tr>
        <td>${escapeHtml(item.domain)}</td>
        <td><span class="badge badge-${escapeHtml(item.classification)}">${escapeHtml(item.classification)}</span></td>
        <td>${Number(item.risk_score ?? 0)} / 100</td>
        <td>${escapeHtml(new Date(item.timestamp).toLocaleString())}</td>
      </tr>
    `
    )
    .join("");
}

async function saveToggleSettings() {
  await ext.runtime.sendMessage({
    type: "UPDATE_SETTINGS",
    settings: {
      protectionEnabled: optProtection.checked,
      showOverlay: optOverlay.checked,
      warningAnimation: optAnimation.checked,
      autoAnalyze: optAutoAnalyze.checked,
    },
  });
}

async function initSettings() {
  const { settings } = await ext.runtime.sendMessage({ type: "GET_SETTINGS" });
  optProtection.checked = Boolean(settings.protectionEnabled);
  optOverlay.checked = Boolean(settings.showOverlay);
  optAnimation.checked = Boolean(settings.warningAnimation);
  optAutoAnalyze.checked = Boolean(settings.autoAnalyze);
  optBackendUrl.value = settings.backendUrl || "http://127.0.0.1:8000";

  await Promise.all([checkBackend(optBackendUrl.value), renderHistory()]);

  [optProtection, optOverlay, optAnimation, optAutoAnalyze].forEach((input) => {
    input.addEventListener("change", saveToggleSettings);
  });

  document.getElementById("btn-save-backend").addEventListener("click", async () => {
    const cleanedUrl = optBackendUrl.value.trim().replace(/\/+$/, "") || "http://127.0.0.1:8000";
    optBackendUrl.value = cleanedUrl;
    await ext.runtime.sendMessage({
      type: "UPDATE_SETTINGS",
      settings: { backendUrl: cleanedUrl },
    });
    await checkBackend(cleanedUrl);
  });

  document.getElementById("btn-clear-history").addEventListener("click", async () => {
    await ext.runtime.sendMessage({ type: "CLEAR_HISTORY" });
    await renderHistory();
  });
}

initSettings();
