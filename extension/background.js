/**
 * WEB-VIGILANTE AI — Background Service Worker / Event Page
 * Compatible with Chromium Manifest V3 (Chrome, Edge, Brave, Opera) and Firefox MV3.
 */

const ext = globalThis.browser || globalThis.chrome;

const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  showOverlay: true,
  warningAnimation: true,
  autoAnalyze: true,
  backendUrl: "http://127.0.0.1:8000",
};

const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const ANALYZE_TIMEOUT_MS = 6000;
const DEBOUNCE_DELAY_MS = 160;
const MAX_HISTORY_ITEMS = 100;

const RESTRICTED_HOSTS = new Set([
  "chromewebstore.google.com",
  "chrome.google.com",
  "addons.mozilla.org",
  "microsoftedge.microsoft.com",
]);

const analysisCache = new Map(); // normalizedUrl -> { data, cachedAt }
const inFlightScans = new Map(); // normalizedUrl -> Promise<object>
const tabStates = new Map(); // tabId -> state object
const debounceTimers = new Map(); // tabId -> timeoutId

function isSupportedWebUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (!parsed.hostname) return false;
    if (RESTRICTED_HOSTS.has(parsed.hostname.toLowerCase())) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function getSettings() {
  try {
    const stored = await ext.storage.local.get("wvSettings");
    return { ...DEFAULT_SETTINGS, ...(stored?.wvSettings || {}) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  // Sanitize backendUrl
  if (typeof next.backendUrl === "string") {
    next.backendUrl = next.backendUrl.trim().replace(/\/+$/, "") || DEFAULT_SETTINGS.backendUrl;
  }
  await ext.storage.local.set({ wvSettings: next });
  return next;
}

async function appendHistory(result) {
  if (!result || !result.domain || !result.classification) return;
  try {
    const stored = await ext.storage.local.get("wvHistory");
    const history = Array.isArray(stored?.wvHistory) ? stored.wvHistory : [];
    const nowIso = result.analyzed_at || new Date().toISOString();

    // Privacy: store ONLY domain (no query parameters or full paths), classification, risk_score, timestamp.
    const entry = {
      domain: result.domain,
      classification: result.classification,
      risk_score: Number(result.risk_score ?? 0),
      confidence: Number(result.confidence ?? 0),
      timestamp: nowIso,
    };

    const last = history[0];
    if (
      last &&
      last.domain === entry.domain &&
      last.classification === entry.classification &&
      Math.abs(new Date(entry.timestamp).getTime() - new Date(last.timestamp).getTime()) < 30000
    ) {
      return;
    }

    const updated = [entry, ...history].slice(0, MAX_HISTORY_ITEMS);
    await ext.storage.local.set({ wvHistory: updated });
  } catch {
    // Non-fatal if storage write fails
  }
}

function getBadgeStyle(state) {
  if (!state) return { text: "", color: "#475569" };
  switch (state.classification) {
    case "SAFE":
      return { text: "OK", color: "#059669" };
    case "SUSPICIOUS":
      return { text: "!", color: "#d97706" };
    case "MALICIOUS":
      return { text: "!!", color: "#dc2626" };
    case "OFFLINE":
      return { text: "ERR", color: "#be123c" };
    case "PAUSED":
      return { text: "OFF", color: "#475569" };
    default:
      return { text: "...", color: "#0284c7" };
  }
}

async function updateBadge(tabId, state) {
  if (!ext.action || typeof tabId !== "number" || tabId < 0) return;
  const { text, color } = getBadgeStyle(state);
  try {
    await ext.action.setBadgeText({ tabId, text });
    await ext.action.setBadgeBackgroundColor({ tabId, color });
  } catch {
    // Ignore errors when tab has already closed
  }
}

async function notifyTab(tabId, payload) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    await ext.tabs.sendMessage(tabId, payload);
  } catch {
    // Content script may not be ready or page does not allow injection
  }
}

async function analyzeWithBackend(url, settings) {
  const endpoint = `${settings.backendUrl}/analyze`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), ANALYZE_TIMEOUT_MS);

  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url }),
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = `Server returned HTTP ${response.status}`;
      try {
        const errBody = await response.json();
        if (errBody?.message) detail = errBody.message;
      } catch {
        // Ignore JSON parse failure
      }
      return {
        status: "OFFLINE",
        classification: "OFFLINE",
        backendOnline: false,
        url,
        domain: new URL(url).hostname,
        risk_score: null,
        confidence: null,
        reasons: [detail],
        recommendation:
          "The analysis server could not classify this page. Verify the FastAPI backend is running.",
        analyzed_at: new Date().toISOString(),
        error: detail,
      };
    }

    const data = await response.json();
    return {
      status: "READY",
      backendOnline: true,
      ...data,
    };
  } catch (err) {
    const isTimeout = err?.name === "AbortError";
    const message = isTimeout
      ? "Backend request timed out before returning an analysis."
      : "Cannot connect to WEB-VIGILANTE AI backend server.";

    return {
      status: "OFFLINE",
      classification: "OFFLINE",
      backendOnline: false,
      url,
      domain: new URL(url).hostname,
      risk_score: null,
      confidence: null,
      reasons: [
        message,
        "Ensure the local FastAPI backend is running on " + settings.backendUrl,
      ],
      recommendation:
        "Safety status cannot be determined while the backend is disconnected. Do not assume this site is safe.",
      analyzed_at: new Date().toISOString(),
      error: message,
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

async function scanTabUrl(tabId, rawUrl, { forceRefresh = false, recordHistory = true } = {}) {
  const settings = await getSettings();

  if (!isSupportedWebUrl(rawUrl)) {
    const unsupported = {
      status: "UNSUPPORTED",
      classification: "UNSUPPORTED",
      url: rawUrl || "",
      domain: "",
      backendOnline: null,
    };
    tabStates.set(tabId, unsupported);
    await updateBadge(tabId, null);
    return unsupported;
  }

  if (!settings.protectionEnabled) {
    const pausedState = {
      status: "PAUSED",
      classification: "PAUSED",
      url: rawUrl,
      domain: new URL(rawUrl).hostname,
      reasons: ["Real-time protection is currently paused in Web-Vigilante settings."],
      recommendation: "Re-enable protection to resume automated ML URL scanning.",
      analyzed_at: new Date().toISOString(),
    };
    tabStates.set(tabId, pausedState);
    await updateBadge(tabId, pausedState);
    await notifyTab(tabId, { type: "ANALYSIS_UPDATE", state: pausedState, settings });
    return pausedState;
  }

  if (!settings.autoAnalyze && !forceRefresh) {
    const existing = tabStates.get(tabId);
    if (existing && existing.url === rawUrl && existing.status === "READY") {
      return existing;
    }
    const manualPending = {
      status: "MANUAL",
      classification: "MANUAL",
      url: rawUrl,
      domain: new URL(rawUrl).hostname,
      reasons: ["Automatic URL analysis is disabled in settings."],
      recommendation: "Click Rescan to analyze this website on demand.",
      analyzed_at: new Date().toISOString(),
    };
    tabStates.set(tabId, manualPending);
    await notifyTab(tabId, { type: "ANALYSIS_UPDATE", state: manualPending, settings });
    return manualPending;
  }

  // Check cache (never serve cached OFFLINE states)
  if (!forceRefresh && analysisCache.has(rawUrl)) {
    const cached = analysisCache.get(rawUrl);
    if (Date.now() - cached.cachedAt < CACHE_TTL_MS) {
      const state = { ...cached.data, fromCache: true };
      tabStates.set(tabId, state);
      await updateBadge(tabId, state);
      await notifyTab(tabId, { type: "ANALYSIS_UPDATE", state, settings });
      return state;
    }
    analysisCache.delete(rawUrl);
  }

  // Notify overlay that scan has started
  const scanningState = {
    status: "SCANNING",
    classification: "SCANNING",
    url: rawUrl,
    domain: new URL(rawUrl).hostname,
  };
  tabStates.set(tabId, scanningState);
  await updateBadge(tabId, scanningState);
  await notifyTab(tabId, { type: "ANALYSIS_UPDATE", state: scanningState, settings });

  // Deduplicate concurrent scans for the same URL
  let scanPromise = inFlightScans.get(rawUrl);
  if (!scanPromise || forceRefresh) {
    scanPromise = analyzeWithBackend(rawUrl, settings).finally(() => {
      inFlightScans.delete(rawUrl);
    });
    inFlightScans.set(rawUrl, scanPromise);
  }

  const result = await scanPromise;

  if (result.backendOnline && result.status === "READY") {
    analysisCache.set(rawUrl, { data: result, cachedAt: Date.now() });
    if (recordHistory) {
      await appendHistory(result);
    }
  }

  tabStates.set(tabId, result);
  await updateBadge(tabId, result);
  await notifyTab(tabId, { type: "ANALYSIS_UPDATE", state: result, settings });
  return result;
}

function scheduleTabScan(tabId, url) {
  if (!isSupportedWebUrl(url)) return;
  if (debounceTimers.has(tabId)) {
    clearTimeout(debounceTimers.get(tabId));
  }
  const timerId = setTimeout(() => {
    debounceTimers.delete(tabId);
    scanTabUrl(tabId, url).catch(() => {});
  }, DEBOUNCE_DELAY_MS);
  debounceTimers.set(tabId, timerId);
}

// --- Browser Navigation Listeners ---

ext.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  scheduleTabScan(details.tabId, details.url);
});

ext.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  scheduleTabScan(details.tabId, details.url);
});

ext.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    scheduleTabScan(tabId, changeInfo.url);
  } else if (changeInfo.status === "complete" && tab?.url) {
    const current = tabStates.get(tabId);
    if (!current || current.url !== tab.url || current.status === "OFFLINE") {
      scheduleTabScan(tabId, tab.url);
    }
  }
});

ext.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await ext.tabs.get(activeInfo.tabId);
    if (tab?.url && isSupportedWebUrl(tab.url)) {
      const existing = tabStates.get(tab.id);
      if (existing && existing.url === tab.url && existing.status === "READY") {
        const settings = await getSettings();
        await updateBadge(tab.id, existing);
        await notifyTab(tab.id, { type: "ANALYSIS_UPDATE", state: existing, settings });
      } else {
        scheduleTabScan(tab.id, tab.url);
      }
    }
  } catch {
    // Tab might not exist
  }
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  if (debounceTimers.has(tabId)) {
    clearTimeout(debounceTimers.get(tabId));
    debounceTimers.delete(tabId);
  }
});

ext.runtime.onInstalled.addListener(async () => {
  const existing = await ext.storage.local.get("wvSettings");
  if (!existing?.wvSettings) {
    await ext.storage.local.set({ wvSettings: DEFAULT_SETTINGS });
  }
});

// --- Runtime Message Bus ---

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const handle = async () => {
    switch (message?.type) {
      case "CONTENT_READY": {
        const settings = await getSettings();
        const tabId = sender?.tab?.id;
        const url = message.url || sender?.tab?.url;
        if (typeof tabId !== "number" || !isSupportedWebUrl(url)) {
          return { state: null, settings };
        }
        const existing = tabStates.get(tabId);
        if (existing && existing.url === url && existing.status === "READY") {
          return { state: existing, settings };
        }
        const state = await scanTabUrl(tabId, url);
        return { state, settings };
      }

      case "URL_CHANGED_SPA": {
        const tabId = sender?.tab?.id;
        const url = message.url || sender?.tab?.url;
        if (typeof tabId === "number" && isSupportedWebUrl(url)) {
          const state = await scanTabUrl(tabId, url);
          return { state };
        }
        return { state: null };
      }

      case "GET_TAB_STATE": {
        const settings = await getSettings();
        let tabId = message.tabId;
        let url = message.url;
        if (typeof tabId !== "number") {
          const [activeTab] = await ext.tabs.query({ active: true, currentWindow: true });
          tabId = activeTab?.id;
          url = activeTab?.url;
        }
        if (typeof tabId !== "number" || !isSupportedWebUrl(url)) {
          return {
            state: { status: "UNSUPPORTED", classification: "UNSUPPORTED", url: url || "" },
            settings,
          };
        }
        let state = tabStates.get(tabId);
        if (!state || state.url !== url) {
          state = await scanTabUrl(tabId, url);
        }
        return { state, settings };
      }

      case "MANUAL_RESCAN": {
        let tabId = message.tabId ?? sender?.tab?.id;
        let url = message.url ?? sender?.tab?.url;
        if (typeof tabId !== "number" || !url) {
          const [activeTab] = await ext.tabs.query({ active: true, currentWindow: true });
          tabId = activeTab?.id;
          url = activeTab?.url;
        }
        if (typeof tabId !== "number" || !isSupportedWebUrl(url)) {
          return { ok: false, error: "Current page cannot be scanned." };
        }
        const state = await scanTabUrl(tabId, url, { forceRefresh: true });
        return { ok: true, state };
      }

      case "CHECK_BACKEND_HEALTH": {
        const settings = await getSettings();
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 3500);
        try {
          const resp = await fetch(`${settings.backendUrl}/health`, {
            signal: controller.signal,
          });
          if (!resp.ok) {
            return { online: false, status: "error", code: resp.status };
          }
          const data = await resp.json();
          return { online: true, ...data };
        } catch {
          return { online: false, status: "unreachable" };
        } finally {
          clearTimeout(timeoutId);
        }
      }

      case "GET_SETTINGS": {
        return { settings: await getSettings() };
      }

      case "UPDATE_SETTINGS": {
        const updated = await saveSettings(message.settings || {});
        const tabs = await ext.tabs.query({});
        for (const tab of tabs) {
          if (tab.id && isSupportedWebUrl(tab.url)) {
            await notifyTab(tab.id, { type: "SETTINGS_UPDATED", settings: updated });
            if (
              message.settings &&
              Object.prototype.hasOwnProperty.call(message.settings, "protectionEnabled")
            ) {
              await scanTabUrl(tab.id, tab.url, { forceRefresh: false, recordHistory: false });
            }
          }
        }
        return { settings: updated };
      }

      case "SHOW_OVERLAY_ON_ACTIVE_TAB": {
        const [activeTab] = await ext.tabs.query({ active: true, currentWindow: true });
        if (activeTab?.id && isSupportedWebUrl(activeTab.url)) {
          await saveSettings({ showOverlay: true });
          const settings = await getSettings();
          await notifyTab(activeTab.id, { type: "SHOW_OVERLAY", settings });
        }
        return { ok: true };
      }

      case "GET_HISTORY": {
        const stored = await ext.storage.local.get("wvHistory");
        return { history: Array.isArray(stored?.wvHistory) ? stored.wvHistory : [] };
      }

      case "CLEAR_HISTORY": {
        await ext.storage.local.set({ wvHistory: [] });
        return { ok: true };
      }

      case "OPEN_SETTINGS": {
        await ext.runtime.openOptionsPage();
        return { ok: true };
      }

      default:
        return { ok: false };
    }
  };

  handle()
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ ok: false, error: err?.message || "Unexpected error" }));

  return true; // Keep message channel open for async response
});
