/**
 * WEB-VIGILANTE AI — Floating Security Overlay Content Script
 * Injects an isolated Shadow DOM security overlay onto supported web pages.
 */

(() => {
  if (globalThis.__webVigilanteInjected) return;
  globalThis.__webVigilanteInjected = true;

  const ext = globalThis.browser || globalThis.chrome;
  const HOST_ID = "web-vigilante-overlay-host";

  let currentState = {
    status: "SCANNING",
    classification: "SCANNING",
    url: window.location.href,
    domain: window.location.hostname,
  };
  let currentSettings = {
    protectionEnabled: true,
    showOverlay: true,
    warningAnimation: true,
    autoAnalyze: true,
  };

  let isMinimized = false;
  let isExpanded = false;
  let isHiddenForPage = false;

  // Drag position state (top-right default)
  let position = { top: 18, left: null, right: 18 };
  let isDragging = false;
  let dragMoved = false;
  let dragStart = { x: 0, y: 0, left: 0, top: 0 };

  let hostEl = null;
  let shadowRoot = null;
  let containerEl = null;

  const SHADOW_STYLES = `
    :host {
      all: initial;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    .wv-wrapper {
      position: fixed;
      top: 18px;
      right: 18px;
      z-index: 2147483647;
      pointer-events: auto;
      user-select: none;
      color: #f1f5f9;
      font-size: 13px;
      line-height: 1.4;
      transition: opacity 0.2s ease, transform 0.2s ease;
    }

    .wv-wrapper.wv-hidden {
      display: none !important;
    }

    .wv-card {
      width: 316px;
      background: linear-gradient(155deg, rgba(13, 21, 38, 0.94), rgba(17, 24, 39, 0.96));
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border-radius: 14px;
      border: 1px solid rgba(148, 163, 184, 0.22);
      box-shadow: 0 14px 36px rgba(2, 6, 23, 0.55), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
      overflow: hidden;
      transition: width 0.24s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.25s ease, box-shadow 0.25s ease;
    }

    .wv-card.wv-expanded {
      width: 368px;
    }

    .wv-card.wv-minimized {
      width: auto;
      border-radius: 999px;
    }

    /* State accent borders */
    .wv-theme-safe .wv-card {
      border-color: rgba(16, 185, 129, 0.45);
      box-shadow: 0 14px 34px rgba(2, 6, 23, 0.55), 0 0 18px rgba(16, 185, 129, 0.12);
    }

    .wv-theme-suspicious .wv-card {
      border-color: rgba(245, 158, 11, 0.58);
      box-shadow: 0 14px 34px rgba(2, 6, 23, 0.58), 0 0 22px rgba(245, 158, 11, 0.18);
    }

    .wv-theme-malicious .wv-card {
      border-color: rgba(239, 68, 68, 0.72);
      box-shadow: 0 16px 38px rgba(2, 6, 23, 0.65), 0 0 24px rgba(239, 68, 68, 0.28);
    }

    .wv-theme-malicious.wv-animate .wv-card {
      animation: wv-malicious-pulse 2.4s ease-in-out infinite;
    }

    .wv-theme-offline .wv-card {
      border-color: rgba(251, 113, 133, 0.48);
    }

    @keyframes wv-malicious-pulse {
      0%, 100% {
        box-shadow: 0 16px 38px rgba(2, 6, 23, 0.65), 0 0 16px rgba(239, 68, 68, 0.25);
      }
      50% {
        box-shadow: 0 16px 40px rgba(2, 6, 23, 0.72), 0 0 28px rgba(239, 68, 68, 0.52);
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .wv-theme-malicious.wv-animate .wv-card {
        animation: none;
      }
    }

    /* Header / Drag bar */
    .wv-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 11px;
      background: rgba(15, 23, 42, 0.72);
      border-bottom: 1px solid rgba(148, 163, 184, 0.14);
      cursor: grab;
    }

    .wv-header:active {
      cursor: grabbing;
    }

    .wv-brand {
      display: flex;
      align-items: center;
      gap: 7px;
      min-width: 0;
    }

    .wv-logo {
      width: 18px;
      height: 18px;
      flex-shrink: 0;
    }

    .wv-brand-title {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      color: #e2e8f0;
      white-space: nowrap;
    }

    .wv-prot-pill {
      font-size: 10px;
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.15);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.35);
      letter-spacing: 0.03em;
    }

    .wv-prot-pill.wv-pill-paused {
      background: rgba(100, 116, 139, 0.22);
      color: #cbd5e1;
      border-color: rgba(148, 163, 184, 0.3);
    }

    .wv-prot-pill.wv-pill-offline {
      background: rgba(251, 113, 133, 0.18);
      color: #fda4af;
      border-color: rgba(251, 113, 133, 0.4);
    }

    .wv-controls {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-shrink: 0;
    }

    .wv-icon-btn {
      width: 22px;
      height: 22px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 6px;
      border: 1px solid transparent;
      background: rgba(30, 41, 59, 0.65);
      color: #94a3b8;
      cursor: pointer;
      font-size: 13px;
      line-height: 1;
      transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
    }

    .wv-icon-btn:hover {
      background: rgba(51, 65, 85, 0.85);
      color: #f8fafc;
      border-color: rgba(148, 163, 184, 0.28);
    }

    /* Compact body */
    .wv-summary {
      display: flex;
      align-items: center;
      gap: 11px;
      padding: 11px 12px;
      cursor: pointer;
      transition: background 0.15s ease;
    }

    .wv-summary:hover {
      background: rgba(30, 41, 59, 0.38);
    }

    .wv-status-icon-wrap {
      width: 36px;
      height: 36px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .wv-theme-safe .wv-status-icon-wrap {
      background: rgba(16, 185, 129, 0.16);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.32);
    }

    .wv-theme-suspicious .wv-status-icon-wrap {
      background: rgba(245, 158, 11, 0.16);
      color: #fbbf24;
      border: 1px solid rgba(245, 158, 11, 0.35);
    }

    .wv-theme-malicious .wv-status-icon-wrap {
      background: rgba(239, 68, 68, 0.18);
      color: #f87171;
      border: 1px solid rgba(239, 68, 68, 0.42);
    }

    .wv-theme-offline .wv-status-icon-wrap,
    .wv-theme-paused .wv-status-icon-wrap {
      background: rgba(100, 116, 139, 0.18);
      color: #fda4af;
      border: 1px solid rgba(148, 163, 184, 0.25);
    }

    .wv-theme-scanning .wv-status-icon-wrap {
      background: rgba(56, 189, 248, 0.14);
      color: #38bdf8;
      border: 1px solid rgba(56, 189, 248, 0.32);
    }

    .wv-summary-text {
      flex: 1;
      min-width: 0;
    }

    .wv-status-heading {
      font-size: 13.5px;
      font-weight: 700;
      color: #f8fafc;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .wv-theme-safe .wv-status-heading { color: #6ee7b7; }
    .wv-theme-suspicious .wv-status-heading { color: #fcd34d; }
    .wv-theme-malicious .wv-status-heading { color: #fca5a5; }
    .wv-theme-offline .wv-status-heading { color: #fda4af; }

    .wv-status-sub {
      font-size: 11.5px;
      color: #94a3b8;
      margin-top: 2px;
      line-height: 1.3;
    }

    .wv-risk-badge {
      text-align: right;
      flex-shrink: 0;
    }

    .wv-risk-num {
      font-size: 13px;
      font-weight: 700;
      color: #f8fafc;
      font-variant-numeric: tabular-nums;
    }

    .wv-risk-label {
      font-size: 10px;
      color: #64748b;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    /* Minimized pill */
    .wv-mini-pill {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 7px 11px;
      cursor: grab;
    }

    .wv-mini-pill:active {
      cursor: grabbing;
    }

    .wv-mini-label {
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.02em;
    }

    .wv-theme-safe .wv-mini-label { color: #6ee7b7; }
    .wv-theme-suspicious .wv-mini-label { color: #fcd34d; }
    .wv-theme-malicious .wv-mini-label { color: #fca5a5; }
    .wv-theme-offline .wv-mini-label { color: #fda4af; }

    /* Expanded security panel */
    .wv-details {
      border-top: 1px solid rgba(148, 163, 184, 0.14);
      padding: 12px;
      background: rgba(11, 18, 32, 0.65);
      max-height: 440px;
      overflow-y: auto;
      user-select: text;
    }

    .wv-details::-webkit-scrollbar {
      width: 5px;
    }

    .wv-details::-webkit-scrollbar-thumb {
      background: rgba(148, 163, 184, 0.25);
      border-radius: 999px;
    }

    .wv-meta-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin-bottom: 10px;
    }

    .wv-meta-box {
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid rgba(148, 163, 184, 0.14);
      border-radius: 9px;
      padding: 7px 9px;
    }

    .wv-meta-box.wv-full {
      grid-column: 1 / -1;
    }

    .wv-meta-key {
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #64748b;
      margin-bottom: 2px;
    }

    .wv-meta-val {
      font-size: 12px;
      font-weight: 600;
      color: #e2e8f0;
      word-break: break-all;
    }

    .wv-url-val {
      font-size: 11px;
      font-weight: 400;
      color: #cbd5e1;
      max-height: 42px;
      overflow: hidden;
      text-overflow: ellipsis;
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
    }

    .wv-bar-track {
      width: 100%;
      height: 6px;
      border-radius: 999px;
      background: rgba(51, 65, 85, 0.75);
      overflow: hidden;
      margin-top: 5px;
    }

    .wv-bar-fill {
      height: 100%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }

    .wv-theme-safe .wv-bar-fill { background: linear-gradient(90deg, #10b981, #34d399); }
    .wv-theme-suspicious .wv-bar-fill { background: linear-gradient(90deg, #d97706, #fbbf24); }
    .wv-theme-malicious .wv-bar-fill { background: linear-gradient(90deg, #dc2626, #f87171); }

    .wv-section-title {
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #94a3b8;
      margin: 10px 0 6px;
    }

    .wv-reasons {
      list-style: none;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .wv-reasons li {
      font-size: 11.5px;
      color: #cbd5e1;
      padding-left: 14px;
      position: relative;
      line-height: 1.35;
    }

    .wv-reasons li::before {
      content: "•";
      position: absolute;
      left: 3px;
      color: #38bdf8;
      font-weight: 700;
    }

    .wv-feature-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
    }

    .wv-chip {
      font-size: 10.5px;
      padding: 3px 7px;
      border-radius: 6px;
      background: rgba(30, 41, 59, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.16);
      color: #cbd5e1;
    }

    .wv-chip.wv-chip-warn {
      background: rgba(245, 158, 11, 0.14);
      border-color: rgba(245, 158, 11, 0.35);
      color: #fde68a;
    }

    .wv-recommendation {
      margin-top: 10px;
      padding: 8px 10px;
      border-radius: 9px;
      background: rgba(30, 41, 59, 0.72);
      border-left: 3px solid #38bdf8;
      font-size: 11.5px;
      color: #e2e8f0;
      line-height: 1.4;
    }

    .wv-theme-safe .wv-recommendation { border-left-color: #10b981; }
    .wv-theme-suspicious .wv-recommendation { border-left-color: #f59e0b; }
    .wv-theme-malicious .wv-recommendation { border-left-color: #ef4444; }
    .wv-theme-offline .wv-recommendation { border-left-color: #fb7185; }

    .wv-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-top: 11px;
      padding-top: 9px;
      border-top: 1px solid rgba(148, 163, 184, 0.12);
    }

    .wv-timestamp {
      font-size: 10.5px;
      color: #64748b;
    }

    .wv-actions {
      display: flex;
      gap: 6px;
    }

    .wv-btn {
      padding: 5px 10px;
      border-radius: 7px;
      border: 1px solid rgba(148, 163, 184, 0.24);
      background: rgba(30, 41, 59, 0.9);
      color: #e2e8f0;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
    }

    .wv-btn:hover {
      background: rgba(51, 65, 85, 0.95);
      border-color: rgba(56, 189, 248, 0.45);
    }

    .wv-btn-primary {
      background: rgba(14, 165, 233, 0.22);
      border-color: rgba(56, 189, 248, 0.45);
      color: #7dd3fc;
    }
  `;

  function getLogoSvg() {
    return `
      <svg class="wv-logo" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <rect width="64" height="64" rx="14" fill="#0d1526"/>
        <path d="M32 10L51 19V33.5C51 44.2 42.9 52.3 32 55C21.1 52.3 13 44.2 13 33.5V19L32 10Z" fill="#10b981"/>
        <path d="M32 17L44 23V33C44 40 38.8 45.6 32 47.6C25.2 45.6 20 40 20 33V23L32 17Z" fill="#0b1220"/>
        <circle cx="32" cy="32" r="4.5" fill="#38bdf8"/>
      </svg>
    `;
  }

  function getStatusIconSvg(classification) {
    if (classification === "SAFE") {
      return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;
    }
    if (classification === "SUSPICIOUS") {
      return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`;
    }
    if (classification === "MALICIOUS") {
      return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>`;
    }
    return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>`;
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getThemePresentation(state) {
    const cls = state?.classification || "SCANNING";
    if (cls === "SAFE") {
      return {
        themeClass: "wv-theme-safe",
        heading: "Website is Safe",
        subtitle: "No major threats detected • Low-risk classification",
        pillText: "ACTIVE",
        pillClass: "",
        miniLabel: "SAFE",
      };
    }
    if (cls === "SUSPICIOUS") {
      return {
        themeClass: "wv-theme-suspicious",
        heading: "Suspicious Website",
        subtitle: "Potentially unsafe URL patterns detected • Exercise caution",
        pillText: "ACTIVE",
        pillClass: "",
        miniLabel: "SUSPICIOUS",
      };
    }
    if (cls === "MALICIOUS") {
      return {
        themeClass: "wv-theme-malicious",
        heading: "Malicious Website Detected",
        subtitle: "Potential phishing or security threat",
        pillText: "ALERT",
        pillClass: "",
        miniLabel: "MALICIOUS",
      };
    }
    if (cls === "OFFLINE") {
      return {
        themeClass: "wv-theme-offline",
        heading: "Backend Disconnected",
        subtitle: "Analysis server unreachable — status unknown",
        pillText: "OFFLINE",
        pillClass: "wv-pill-offline",
        miniLabel: "OFFLINE",
      };
    }
    if (cls === "PAUSED") {
      return {
        themeClass: "wv-theme-paused",
        heading: "Protection Paused",
        subtitle: "Enable protection to analyze websites",
        pillText: "PAUSED",
        pillClass: "wv-pill-paused",
        miniLabel: "PAUSED",
      };
    }
    if (cls === "MANUAL") {
      return {
        themeClass: "wv-theme-paused",
        heading: "Ready to Scan",
        subtitle: "Auto-analysis disabled • Click to inspect",
        pillText: "MANUAL",
        pillClass: "wv-pill-paused",
        miniLabel: "SCAN",
      };
    }
    return {
      themeClass: "wv-theme-scanning",
      heading: "Analyzing Website...",
      subtitle: "Running ML URL feature inspection",
      pillText: "SCANNING",
      pillClass: "",
      miniLabel: "SCAN",
    };
  }

  function ensureMounted() {
    if (hostEl && document.documentElement.contains(hostEl)) return;
    hostEl = document.getElementById(HOST_ID);
    if (!hostEl) {
      hostEl = document.createElement("div");
      hostEl.id = HOST_ID;
      (document.body || document.documentElement).appendChild(hostEl);
    }
    shadowRoot = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
    shadowRoot.innerHTML = `<style>${SHADOW_STYLES}</style><div class="wv-wrapper" id="wv-wrapper"></div>`;
    containerEl = shadowRoot.getElementById("wv-wrapper");
    applyPosition();
  }

  function applyPosition() {
    if (!containerEl) return;
    containerEl.style.top = `${position.top}px`;
    if (position.left !== null) {
      containerEl.style.left = `${position.left}px`;
      containerEl.style.right = "auto";
    } else {
      containerEl.style.left = "auto";
      containerEl.style.right = `${position.right}px`;
    }
  }

  function clampPositionToViewport() {
    if (!containerEl) return;
    const rect = containerEl.getBoundingClientRect();
    const maxLeft = Math.max(8, window.innerWidth - rect.width - 8);
    const maxTop = Math.max(8, window.innerHeight - rect.height - 8);
    if (position.left !== null) {
      position.left = Math.min(Math.max(8, position.left), maxLeft);
    }
    position.top = Math.min(Math.max(8, position.top), maxTop);
    applyPosition();
  }

  function formatTime(iso) {
    if (!iso) return "Just now";
    try {
      return new Date(iso).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return "Just now";
    }
  }

  function renderFeatureChips(features) {
    if (!features || typeof features !== "object") return "";
    const chips = [];
    chips.push({ label: `Length: ${features.url_length ?? "-"}`, warn: (features.url_length ?? 0) > 90 });
    chips.push({ label: `Subdomains: ${features.num_subdomains ?? 0}`, warn: (features.num_subdomains ?? 0) >= 2 });
    chips.push({ label: `Hyphens: ${features.domain_hyphens ?? 0}`, warn: (features.domain_hyphens ?? 0) >= 2 });
    chips.push({
      label: `Keywords: ${features.suspicious_keyword_count ?? 0}`,
      warn: (features.suspicious_keyword_count ?? 0) >= 2,
    });
    chips.push({ label: features.is_https ? "HTTPS" : "HTTP (No TLS)", warn: !features.is_https });
    if (features.has_ip_address) chips.push({ label: "IP Host", warn: true });
    if (features.is_shortener) chips.push({ label: "URL Shortener", warn: true });
    if (features.has_suspicious_tld) chips.push({ label: "High-Risk TLD", warn: true });
    if (features.brand_impersonation_hint) chips.push({ label: "Brand Pattern", warn: true });

    return chips
      .map((c) => `<span class="wv-chip ${c.warn ? "wv-chip-warn" : ""}">${escapeHtml(c.label)}</span>`)
      .join("");
  }

  function render() {
    ensureMounted();
    if (!containerEl) return;

    const shouldHide =
      isHiddenForPage ||
      !currentSettings.showOverlay ||
      currentState?.classification === "UNSUPPORTED";

    if (shouldHide) {
      containerEl.classList.add("wv-hidden");
      return;
    }
    containerEl.classList.remove("wv-hidden");

    const pres = getThemePresentation(currentState);
    const animateClass = currentSettings.warningAnimation ? "wv-animate" : "";
    containerEl.className = `wv-wrapper ${pres.themeClass} ${animateClass}`;

    const riskScore =
      typeof currentState?.risk_score === "number" ? `${currentState.risk_score}/100` : "--";
    const riskPercent =
      typeof currentState?.risk_score === "number" ? currentState.risk_score : 0;
    const confidenceText =
      typeof currentState?.confidence === "number" ? `${currentState.confidence}%` : "--";
    const domainText = currentState?.domain || window.location.hostname || "Unknown";
    const urlText = currentState?.url || window.location.href;
    const reasons = Array.isArray(currentState?.reasons) && currentState.reasons.length
      ? currentState.reasons
      : ["Analyzing URL patterns..."];
    const recommendation =
      currentState?.recommendation || "Evaluating website security posture.";

    if (isMinimized) {
      containerEl.innerHTML = `
        <div class="wv-card wv-minimized">
          <div class="wv-mini-pill" id="wv-drag-target" title="Drag to move • Click to restore">
            ${getLogoSvg()}
            <span class="wv-mini-label">${escapeHtml(pres.miniLabel)}</span>
            <span class="wv-risk-num">${escapeHtml(riskScore)}</span>
            <button class="wv-icon-btn" id="wv-btn-restore" title="Expand overlay" aria-label="Expand overlay">+</button>
            <button class="wv-icon-btn" id="wv-btn-close" title="Hide overlay" aria-label="Hide overlay">&times;</button>
          </div>
        </div>
      `;
      bindEvents();
      clampPositionToViewport();
      return;
    }

    containerEl.innerHTML = `
      <div class="wv-card ${isExpanded ? "wv-expanded" : ""}">
        <div class="wv-header" id="wv-drag-target" title="Drag to move overlay">
          <div class="wv-brand">
            ${getLogoSvg()}
            <span class="wv-brand-title">WEB-VIGILANTE AI</span>
            <span class="wv-prot-pill ${pres.pillClass}">${escapeHtml(pres.pillText)}</span>
          </div>
          <div class="wv-controls">
            <button class="wv-icon-btn" id="wv-btn-details" title="${isExpanded ? "Collapse details" : "Show security details"}" aria-label="Toggle details">${isExpanded ? "▴" : "▾"}</button>
            <button class="wv-icon-btn" id="wv-btn-minimize" title="Minimize overlay" aria-label="Minimize overlay">–</button>
            <button class="wv-icon-btn" id="wv-btn-close" title="Hide overlay on this page" aria-label="Close overlay">&times;</button>
          </div>
        </div>

        <div class="wv-summary" id="wv-summary-toggle" title="Click for detailed security panel">
          <div class="wv-status-icon-wrap">
            ${getStatusIconSvg(currentState?.classification)}
          </div>
          <div class="wv-summary-text">
            <div class="wv-status-heading">${escapeHtml(pres.heading)}</div>
            <div class="wv-status-sub">${escapeHtml(pres.subtitle)}</div>
          </div>
          <div class="wv-risk-badge">
            <div class="wv-risk-num">${escapeHtml(riskScore)}</div>
            <div class="wv-risk-label">Risk</div>
          </div>
        </div>

        ${
          isExpanded
            ? `
          <div class="wv-details">
            <div class="wv-meta-grid">
              <div class="wv-meta-box">
                <div class="wv-meta-key">Website Domain</div>
                <div class="wv-meta-val">${escapeHtml(domainText)}</div>
              </div>
              <div class="wv-meta-box">
                <div class="wv-meta-key">Classification</div>
                <div class="wv-meta-val">${escapeHtml(currentState?.classification || "PENDING")}</div>
              </div>
              <div class="wv-meta-box">
                <div class="wv-meta-key">Risk Score</div>
                <div class="wv-meta-val">${escapeHtml(riskScore)}</div>
                <div class="wv-bar-track"><div class="wv-bar-fill" style="width:${riskPercent}%"></div></div>
              </div>
              <div class="wv-meta-box">
                <div class="wv-meta-key">Model Confidence</div>
                <div class="wv-meta-val">${escapeHtml(confidenceText)}</div>
              </div>
              <div class="wv-meta-box wv-full">
                <div class="wv-meta-key">Analyzed URL</div>
                <div class="wv-meta-val wv-url-val" title="${escapeHtml(urlText)}">${escapeHtml(urlText)}</div>
              </div>
            </div>

            ${
              currentState?.suspicious_features
                ? `
              <div class="wv-section-title">Extracted URL Signals</div>
              <div class="wv-feature-chips">${renderFeatureChips(currentState.suspicious_features)}</div>
            `
                : ""
            }

            <div class="wv-section-title">Detected Indicators</div>
            <ul class="wv-reasons">
              ${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
            </ul>

            <div class="wv-recommendation">
              <strong>Recommendation:</strong> ${escapeHtml(recommendation)}
            </div>

            <div class="wv-footer">
              <span class="wv-timestamp">Last scan: ${escapeHtml(formatTime(currentState?.analyzed_at))}</span>
              <div class="wv-actions">
                <button class="wv-btn wv-btn-primary" id="wv-btn-rescan">Rescan</button>
                <button class="wv-btn" id="wv-btn-settings">Settings</button>
              </div>
            </div>
          </div>
        `
            : ""
        }
      </div>
    `;

    bindEvents();
    clampPositionToViewport();
  }

  function bindEvents() {
    if (!shadowRoot) return;

    const dragTarget = shadowRoot.getElementById("wv-drag-target");
    if (dragTarget) {
      dragTarget.addEventListener("pointerdown", onDragStart);
    }

    const summaryEl = shadowRoot.getElementById("wv-summary-toggle");
    if (summaryEl) {
      summaryEl.addEventListener("click", () => {
        isExpanded = !isExpanded;
        render();
      });
    }

    const detailsBtn = shadowRoot.getElementById("wv-btn-details");
    if (detailsBtn) {
      detailsBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        isExpanded = !isExpanded;
        render();
      });
    }

    const minBtn = shadowRoot.getElementById("wv-btn-minimize");
    if (minBtn) {
      minBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        isMinimized = true;
        isExpanded = false;
        render();
      });
    }

    const restoreBtn = shadowRoot.getElementById("wv-btn-restore");
    if (restoreBtn) {
      restoreBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        isMinimized = false;
        render();
      });
    }

    const closeBtn = shadowRoot.getElementById("wv-btn-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        isHiddenForPage = true;
        render();
      });
    }

    const rescanBtn = shadowRoot.getElementById("wv-btn-rescan");
    if (rescanBtn) {
      rescanBtn.addEventListener("click", async (e) => {
        e.stopPropagation();
        currentState = {
          ...currentState,
          status: "SCANNING",
          classification: "SCANNING",
        };
        render();
        try {
          const resp = await ext.runtime.sendMessage({
            type: "MANUAL_RESCAN",
            url: window.location.href,
          });
          if (resp?.state) {
            currentState = resp.state;
            render();
          }
        } catch {
          // Ignore if background reloads
        }
      });
    }

    const settingsBtn = shadowRoot.getElementById("wv-btn-settings");
    if (settingsBtn) {
      settingsBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        ext.runtime.sendMessage({ type: "OPEN_SETTINGS" }).catch(() => {});
      });
    }
  }

  function onDragStart(e) {
    if (e.button !== 0) return;
    if (e.target && e.target.closest("button")) return;

    const rect = containerEl.getBoundingClientRect();
    isDragging = true;
    dragMoved = false;
    position.left = rect.left;
    position.top = rect.top;
    dragStart = {
      x: e.clientX,
      y: e.clientY,
      left: rect.left,
      top: rect.top,
    };

    window.addEventListener("pointermove", onDragMove, true);
    window.addEventListener("pointerup", onDragEnd, true);
    e.preventDefault();
  }

  function onDragMove(e) {
    if (!isDragging || !containerEl) return;
    const dx = e.clientX - dragStart.x;
    const dy = e.clientY - dragStart.y;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragMoved = true;
    }

    const rect = containerEl.getBoundingClientRect();
    const maxLeft = Math.max(8, window.innerWidth - rect.width - 8);
    const maxTop = Math.max(8, window.innerHeight - rect.height - 8);

    position.left = Math.min(Math.max(8, dragStart.left + dx), maxLeft);
    position.top = Math.min(Math.max(8, dragStart.top + dy), maxTop);
    applyPosition();
  }

  function onDragEnd() {
    if (!isDragging) return;
    isDragging = false;
    window.removeEventListener("pointermove", onDragMove, true);
    window.removeEventListener("pointerup", onDragEnd, true);

    // Clicking minimized pill without dragging restores the full overlay
    if (isMinimized && !dragMoved) {
      isMinimized = false;
      render();
    }
  }

  window.addEventListener("resize", clampPositionToViewport);

  // Listen for updates from background worker
  ext.runtime.onMessage.addListener((message) => {
    if (message?.type === "ANALYSIS_UPDATE") {
      if (message.state) currentState = message.state;
      if (message.settings) currentSettings = { ...currentSettings, ...message.settings };
      render();
    } else if (message?.type === "SETTINGS_UPDATED") {
      if (message.settings) currentSettings = { ...currentSettings, ...message.settings };
      render();
    } else if (message?.type === "SHOW_OVERLAY") {
      if (message.settings) currentSettings = { ...currentSettings, ...message.settings };
      isHiddenForPage = false;
      isMinimized = false;
      render();
    }
  });

  // Watch for SPA URL changes
  let lastObservedUrl = window.location.href;
  function checkUrlChange() {
    if (window.location.href !== lastObservedUrl) {
      lastObservedUrl = window.location.href;
      ext.runtime
        .sendMessage({ type: "URL_CHANGED_SPA", url: lastObservedUrl })
        .catch(() => {});
    }
  }
  window.addEventListener("popstate", checkUrlChange);
  window.addEventListener("hashchange", checkUrlChange);

  // Initialize state from background worker
  async function init() {
    render();
    try {
      const resp = await ext.runtime.sendMessage({
        type: "CONTENT_READY",
        url: window.location.href,
      });
      if (resp?.settings) currentSettings = { ...currentSettings, ...resp.settings };
      if (resp?.state) currentState = resp.state;
      render();
    } catch {
      // Background worker may be waking up
    }
  }

  init();
})();
