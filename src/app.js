/* ==========================================================================
   CleanPulse Frontend Controller (Vanilla JS + Tauri v2 Global API)
   4-Level Smart File Advisor, Focus-Trapped Modals & 60fps Animations
   ========================================================================== */

(function () {
  'use strict';

  const tauriCore = window.__TAURI__ && window.__TAURI__.core;
  const tauriEvent = window.__TAURI__ && window.__TAURI__.event;

  async function invoke(cmd, args) {
    if (!tauriCore || typeof tauriCore.invoke !== 'function') {
      throw new Error('ไม่พบ Tauri Runtime (กรุณาเปิดผ่านแอป CleanPulse)');
    }
    return tauriCore.invoke(cmd, args || {});
  }

  /* ------------------------------------------------------------------------
     Application State
     ------------------------------------------------------------------------ */
  const state = {
    activeView: 'dashboard',
    drives: [],
    folderPresets: [],
    config: {
      whitelist: [],
      devProjectRoots: [],
      downloadsOlderDays: 30,
      defaultCleanMode: 'recycle_bin',
      theme: 'dark',
      minimizeToTray: false,
      firstRunGuideSeen: false,
    },
    history: [],
    scanSummary: null,
    isScanning: false,
    isCleaning: false,
    cleanMode: 'recycle_bin',
    reviewFilterCat: 'all',
    reviewFilterVerdict: 'all',
    reviewSearch: '',
    reviewSort: 'size-desc',
    reviewPageSize: 500,
    largeTarget: 'C:\\',
    largeTab: 'files',
    largeVerdictFilter: 'all',
    largeResult: null,
    isAnalyzingLarge: false,
    displayedReclaimBytes: 0,
    lastFocusedElement: null,
    activeModal: null,
    advisorContext: null,
    cleanWatchdog: {
      startedAt: 0,
      lastProgressAt: 0,
      lastProcessed: -1,
      lastReclaimed: -1,
      lastPath: '',
      timerInterval: null,
      abortRequested: false,
    },
    analyzeWatchdog: {
      startedAt: 0,
      lastProgressAt: 0,
      lastFiles: -1,
      lastFolders: -1,
      lastDir: '',
      timerInterval: null,
      abortRequested: false,
    },
    exportState: {
      source: 'scan', // 'scan' | 'large'
      format: 'markdown', // 'markdown' | 'csv' | 'json'
      limit: '30', // '30' | '100' | 'all'
      includeAiPrompt: true,
    },
    searchDebounceTimer: null,
  };

  /* ------------------------------------------------------------------------
     DOM References
     ------------------------------------------------------------------------ */
  const $ = (id) => document.getElementById(id);

  const dom = {
    // Nav & Views
    navItems: Array.from(document.querySelectorAll('[data-nav]')),
    views: {
      dashboard: $('view-dashboard'),
      review: $('view-review'),
      'large-files': $('view-large-files'),
      settings: $('view-settings'),
    },
    navReviewBadge: $('nav-review-badge'),
    sidebarSafetyCard: $('sidebar-safety-card'),
    sidebarModeLabel: $('sidebar-mode-label'),
    sidebarWhitelistCount: $('sidebar-whitelist-count'),
    btnThemeToggle: $('btn-theme-toggle'),
    themeIconSun: $('theme-icon-sun'),
    themeIconMoon: $('theme-icon-moon'),
    themeToggleText: $('theme-toggle-text'),
    btnOpenGuide: $('btn-open-guide'),

    // Dashboard
    btnRefreshDrives: $('btn-refresh-drives'),
    drivesGrid: $('drives-grid'),
    dashboardAdvisorPanel: $('dashboard-advisor-panel'),
    dashboardAdvisorList: $('dashboard-advisor-list'),
    btnAdvisorOpenCheatsheet: $('btn-advisor-open-cheatsheet'),
    heroReclaimable: $('hero-reclaimable'),
    heroScanMeta: $('hero-scan-meta'),
    heroSelectedSize: $('hero-selected-size'),
    heroSelectedCount: $('hero-selected-count'),
    heroSkippedLocked: $('hero-skipped-locked'),
    btnScanNow: $('btn-scan-now'),
    btnExportScanDash: $('btn-export-scan-dash'),
    scanBtnIcon: $('scan-btn-icon'),
    scanBtnLabel: $('scan-btn-label'),
    scanProgressWrap: $('scan-progress-wrap'),
    scanProgressMsg: $('scan-progress-msg'),
    scanProgressPct: $('scan-progress-pct'),
    scanProgressBarRole: $('scan-progress-bar-role'),
    scanProgressFill: $('scan-progress-fill'),
    dashboardQuickSelect: $('dashboard-quick-select'),
    btnSelectSafeOnly: $('btn-select-safe-only'),
    btnUnselectAllDash: $('btn-unselect-all-dash'),
    categoriesGrid: $('categories-grid'),
    dashboardEmptyState: $('dashboard-empty-state'),

    // Review
    btnExportScanReview: $('btn-export-scan-review'),
    btnReviewRescan: $('btn-review-rescan'),
    reviewVerdictChips: $('review-verdict-chips'),
    reviewCategoryChips: $('review-category-chips'),
    reviewSearchInput: $('review-search-input'),
    reviewSortSelect: $('review-sort-select'),
    btnReviewSelectVisible: $('btn-review-select-visible'),
    btnReviewUnselectVisible: $('btn-review-unselect-visible'),
    reviewTableCount: $('review-table-count'),
    reviewTableSize: $('review-table-size'),
    btnReviewLoadMore: $('btn-review-load-more'),
    reviewTableBody: $('review-table-body'),

    // Large Files
    btnExportLarge: $('btn-export-large'),
    largeDriveTargets: $('large-drive-targets'),
    btnLargePickCustom: $('btn-large-pick-custom'),
    largeTargetPath: $('large-target-path'),
    btnAnalyzeLarge: $('btn-analyze-large'),
    btnAnalyzeLargeText: $('btn-analyze-large-text'),
    largeTabs: Array.from(document.querySelectorAll('[data-large-tab]')),
    largeVerdictChips: $('large-verdict-chips'),
    largeScanMeta: $('large-scan-meta'),
    largeProgressPanel: $('large-progress-panel'),
    analyzeHeartbeatPill: $('analyze-heartbeat-pill'),
    analyzeHeartbeatLabel: $('analyze-heartbeat-label'),
    analyzeLiveSpeed: $('analyze-live-speed'),
    analyzeLiveTimer: $('analyze-live-timer'),
    analyzeProgressFill: $('analyze-progress-fill'),
    analyzeLiveFiles: $('analyze-live-files'),
    analyzeLiveFolders: $('analyze-live-folders'),
    analyzeLiveBytes: $('analyze-live-bytes'),
    analyzeLiveDir: $('analyze-live-dir'),
    analyzeStallBanner: $('analyze-stall-banner'),
    analyzeStallTitle: $('analyze-stall-title'),
    analyzeStallDetail: $('analyze-stall-detail'),
    btnAnalyzeAbort: $('btn-analyze-abort'),
    largeResultsContainer: $('large-results-container'),

    // Settings & History
    inputWhitelistPath: $('input-whitelist-path'),
    btnWhitelistBrowse: $('btn-whitelist-browse'),
    btnWhitelistAdd: $('btn-whitelist-add'),
    settingsWhitelistPresets: $('settings-whitelist-presets'),
    whitelistList: $('whitelist-list'),
    inputDevrootPath: $('input-devroot-path'),
    btnDevrootBrowse: $('btn-devroot-browse'),
    btnDevrootAdd: $('btn-devroot-add'),
    devrootList: $('devroot-list'),
    prefCleanMode: $('pref-clean-mode'),
    prefDownloadsDays: $('pref-downloads-days'),
    prefMinimizeTray: $('pref-minimize-tray'),
    prefThemeSelect: $('pref-theme-select'),
    btnClearHistory: $('btn-clear-history'),
    historyList: $('history-list'),

    // Action Dock
    actionDock: $('action-dock'),
    dockSelectedCount: $('dock-selected-count'),
    dockSelectedSize: $('dock-selected-size'),
    modeButtons: Array.from(document.querySelectorAll('[data-clean-mode]')),
    btnCleanExecute: $('btn-clean-execute'),
    btnCleanLabel: $('btn-clean-label'),

    // Modals
    modalGuide: $('modal-guide'),
    btnGuideSkip: $('btn-guide-skip'),
    btnGuideConfirm: $('btn-guide-confirm'),

    modalAdvisor: $('modal-advisor'),
    advisorModalBadge: $('advisor-modal-badge'),
    advisorModalSize: $('advisor-modal-size'),
    advisorModalTitle: $('advisor-modal-title'),
    advisorModalPath: $('advisor-modal-path'),
    advisorDetailRec: $('advisor-detail-rec'),
    advisorDetailReason: $('advisor-detail-reason'),
    advisorDetailImpact: $('advisor-detail-impact'),
    advisorDetailRecoverable: $('advisor-detail-recoverable'),
    btnAdvisorWhitelist: $('btn-advisor-whitelist'),
    btnAdvisorExplorer: $('btn-advisor-explorer'),
    btnAdvisorClose: $('btn-advisor-close'),

    modalConfirmClean: $('modal-confirm-clean'),
    modalCleanDialog: $('modal-clean-dialog'),
    modalCleanBadge: $('modal-clean-badge'),
    modalCleanTitle: $('modal-clean-title'),
    modalCleanDesc: $('modal-clean-desc'),
    confirmItemCount: $('confirm-item-count'),
    confirmTotalSize: $('confirm-total-size'),
    confirmModeText: $('confirm-mode-text'),
    permanentDangerBox: $('permanent-danger-box'),
    checkboxPermanentAck: $('checkbox-permanent-ack'),
    btnCleanCancel: $('btn-clean-cancel'),
    btnCleanConfirm: $('btn-clean-confirm'),

    modalCleanProgress: $('modal-clean-progress'),
    cleanHeartbeatPill: $('clean-heartbeat-pill'),
    cleanHeartbeatLabel: $('clean-heartbeat-label'),
    cleanLiveSpeed: $('clean-live-speed'),
    cleanLiveTimer: $('clean-live-timer'),
    cleanProgressTitle: $('clean-progress-title'),
    cleanProgressSubtitle: $('clean-progress-subtitle'),
    cleanLiveFraction: $('clean-live-fraction'),
    cleanLivePct: $('clean-live-pct'),
    cleanProgressBarRole: $('clean-progress-bar-role'),
    cleanProgressFill: $('clean-progress-fill'),
    cleanLiveCleaned: $('clean-live-cleaned'),
    cleanLiveSkipped: $('clean-live-skipped'),
    cleanLiveReclaimed: $('clean-live-reclaimed'),
    cleanLivePath: $('clean-live-path'),
    cleanStallBanner: $('clean-stall-banner'),
    cleanStallTitle: $('clean-stall-title'),
    cleanStallDetail: $('clean-stall-detail'),
    cleanProgressHint: $('clean-progress-hint'),
    btnCleanAbort: $('btn-clean-abort'),

    modalCleanResult: $('modal-clean-result'),
    modalResultBadge: $('modal-result-badge'),
    modalResultTitle: $('modal-result-title'),
    modalResultSub: $('modal-result-sub'),
    resultReclaimedBytes: $('result-reclaimed-bytes'),
    resultCleanedCount: $('result-cleaned-count'),
    resultSkippedCount: $('result-skipped-count'),
    resultBlockedCount: $('result-blocked-count'),
    resultRemainingRow: $('result-remaining-row'),
    resultRemainingCount: $('result-remaining-count'),
    resultElapsedTime: $('result-elapsed-time'),
    resultSkippedListWrap: $('result-skipped-list-wrap'),
    resultSkippedSummary: $('result-skipped-summary'),
    resultSkippedList: $('result-skipped-list'),
    btnResultClose: $('btn-result-close'),

    modalClearHistory: $('modal-clear-history'),
    btnClearHistCancel: $('btn-clear-hist-cancel'),
    btnClearHistConfirm: $('btn-clear-hist-confirm'),

    modalExportReport: $('modal-export-report'),
    exportSourceBadge: $('export-source-badge'),
    exportMetaStats: $('export-meta-stats'),
    exportFormatTabs: $('export-format-tabs'),
    selectExportLimit: $('select-export-limit'),
    exportAiPromptWrap: $('export-ai-prompt-wrap'),
    checkboxExportAiPrompt: $('checkbox-export-ai-prompt'),
    exportPreviewTextarea: $('export-preview-textarea'),
    btnExportSave: $('btn-export-save'),
    btnExportClose: $('btn-export-close'),
    btnExportCopy: $('btn-export-copy'),

    toastStack: $('toast-stack'),
  };

  /* ------------------------------------------------------------------------
     Utilities & 4-Level Safety Helpers
     ------------------------------------------------------------------------ */
  function formatBytes(bytes) {
    const val = Number(bytes) || 0;
    if (val <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(val) / Math.log(1024)));
    const num = val / Math.pow(1024, i);
    const decimals = i === 0 ? 0 : num >= 100 ? 1 : 2;
    return `${num.toFixed(decimals)} ${units[i]}`;
  }

  function formatGB(bytes) {
    const gb = (Number(bytes) || 0) / (1024 * 1024 * 1024);
    return `${gb.toFixed(gb >= 100 ? 1 : 2)} GB`;
  }

  function formatClock(ms) {
    const totalSecs = Math.max(0, Math.floor(ms / 1000));
    const mins = String(Math.floor(totalSecs / 60)).padStart(2, '0');
    const secs = String(totalSecs % 60).padStart(2, '0');
    return `${mins}:${secs}`;
  }

  function formatDurationThai(ms) {
    const secs = (Number(ms) || 0) / 1000;
    if (secs < 60) return `${secs.toFixed(2)} วินาที`;
    const m = Math.floor(secs / 60);
    const rem = (secs % 60).toFixed(1);
    return `${m} นาที ${rem} วินาที`;
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function normalizePathKey(raw) {
    let s = String(raw || '').trim().replace(/\//g, '\\').toLowerCase();
    while (s.endsWith('\\') && s.length > 3) s = s.slice(0, -1);
    if (s.length === 3 && s.endsWith(':\\')) s = s.slice(0, 2);
    return s;
  }

  function isPathCoveredByWhitelist(candidatePath, whitelist) {
    const cand = normalizePathKey(candidatePath);
    if (!cand) return null;
    for (const w of whitelist || []) {
      const prot = normalizePathKey(w);
      if (!prot) continue;
      if (cand === prot || cand.startsWith(prot + '\\')) return w;
    }
    return null;
  }

  function getVerdictMeta(level) {
    switch (level) {
      case 'safe':
        return { cls: 'level-safe', label: 'ลบได้ทันที', dot: 'dot-safe' };
      case 'rebuildable':
        return { cls: 'level-rebuildable', label: 'ต้องโหลด/บิลด์ใหม่', dot: 'dot-rebuildable' };
      case 'protected':
        return { cls: 'level-protected', label: 'ห้ามลบ / คุ้มครอง', dot: 'dot-protected' };
      case 'review':
      default:
        return { cls: 'level-review', label: 'ตรวจดูเองก่อนลบ', dot: 'dot-review' };
    }
  }

  function renderVerdictBadge(adviceOrLevel) {
    const level = typeof adviceOrLevel === 'string' ? adviceOrLevel : (adviceOrLevel && adviceOrLevel.level) || 'review';
    const meta = getVerdictMeta(level);
    const label = (typeof adviceOrLevel === 'object' && adviceOrLevel && adviceOrLevel.badgeLabel) || meta.label;
    return `<span class="verdict-badge ${meta.cls}"><span class="legend-dot ${meta.dot}"></span>${escapeHtml(label)}</span>`;
  }

  function showToast(message, variant = 'success') {
    const el = document.createElement('div');
    el.className = `toast${variant === 'warn' ? ' is-warn' : variant === 'error' ? ' is-error' : ''}`;
    el.textContent = message;
    dom.toastStack.appendChild(el);
    window.setTimeout(() => {
      el.style.transition = 'opacity 0.2s ease, transform 0.2s ease';
      el.style.opacity = '0';
      el.style.transform = 'translateX(14px)';
      window.setTimeout(() => el.remove(), 220);
    }, 3600);
  }

  function animateBytesCounter(el, fromBytes, toBytes, durationMs = 450) {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce || fromBytes === toBytes) {
      el.textContent = formatBytes(toBytes);
      return;
    }
    const start = performance.now();
    const diff = toBytes - fromBytes;

    function tick(now) {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = formatBytes(Math.max(0, Math.round(fromBytes + diff * eased)));
      if (t < 1) {
        requestAnimationFrame(tick);
      } else {
        el.textContent = formatBytes(toBytes);
      }
    }
    requestAnimationFrame(tick);
  }

  /* ------------------------------------------------------------------------
     Modal Focus Trap & Escape Management
     ------------------------------------------------------------------------ */
  function openModal(backdropEl, initialFocusEl) {
    state.lastFocusedElement = document.activeElement;
    state.activeModal = backdropEl;
    backdropEl.hidden = false;
    window.requestAnimationFrame(() => {
      if (initialFocusEl && !initialFocusEl.disabled) {
        initialFocusEl.focus();
      }
    });
  }

  function closeModal(backdropEl) {
    backdropEl.hidden = true;
    if (state.activeModal === backdropEl) {
      state.activeModal = null;
    }
    if (state.lastFocusedElement && typeof state.lastFocusedElement.focus === 'function') {
      state.lastFocusedElement.focus();
    }
    state.lastFocusedElement = null;
  }

  function handleGlobalModalKeydown(e) {
    if (e.key === 'Escape') {
      if (!dom.modalCleanProgress.hidden) {
        return;
      } else if (!dom.modalExportReport.hidden) {
        closeModal(dom.modalExportReport);
      } else if (!dom.modalAdvisor.hidden) {
        closeModal(dom.modalAdvisor);
      } else if (!dom.modalConfirmClean.hidden) {
        if (!state.isCleaning) closeModal(dom.modalConfirmClean);
      } else if (!dom.modalCleanResult.hidden) {
        closeModal(dom.modalCleanResult);
      } else if (!dom.modalClearHistory.hidden) {
        closeModal(dom.modalClearHistory);
      } else if (!dom.modalGuide.hidden) {
        dismissGuideModal();
      }
      return;
    }

    if (e.key === 'Tab' && state.activeModal && !state.activeModal.hidden) {
      if (typeof state.activeModal.querySelectorAll !== 'function') return;
      const focusables = Array.from(
        state.activeModal.querySelectorAll(
          'button:not([disabled]):not([hidden]), input:not([disabled]):not([hidden]), select:not([disabled]):not([hidden]), [tabindex]:not([tabindex="-1"])'
        )
      );
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  /* ------------------------------------------------------------------------
     Theme & View Navigation
     ------------------------------------------------------------------------ */
  function applyTheme(theme) {
    const resolved = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', resolved);
    state.config.theme = resolved;
    dom.prefThemeSelect.value = resolved;

    if (resolved === 'dark') {
      dom.themeIconSun.hidden = false;
      dom.themeIconMoon.hidden = true;
      dom.themeToggleText.textContent = 'โหมดสว่าง';
    } else {
      dom.themeIconSun.hidden = true;
      dom.themeIconMoon.hidden = false;
      dom.themeToggleText.textContent = 'โหมดมืด';
    }
  }

  function switchView(viewName) {
    if (!dom.views[viewName]) return;
    state.activeView = viewName;

    dom.navItems.forEach((btn) => {
      const isActive = btn.dataset.nav === viewName;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-selected', String(isActive));
    });

    Object.entries(dom.views).forEach(([key, section]) => {
      section.hidden = key !== viewName;
    });

    syncSelectionUI();
    $('main-scroll').scrollTop = 0;
  }

  function updateActionDockVisibility() {
    const showDock =
      Boolean(state.scanSummary) &&
      (state.activeView === 'dashboard' || state.activeView === 'review');
    dom.actionDock.hidden = !showDock;
  }

  /* ------------------------------------------------------------------------
     Drive Telemetry Rendering (SVG Gauges)
     ------------------------------------------------------------------------ */
  async function loadDrives() {
    try {
      const drives = await invoke('get_drives');
      state.drives = Array.isArray(drives) ? drives : [];
      renderDrives();
      renderLargeDriveButtons();
      renderDashboardRecommendations();
    } catch (err) {
      showToast(`ไม่สามารถอ่านข้อมูลไดรฟ์ได้: ${err}`, 'error');
    }
  }

  async function loadUserFolderPresets() {
    try {
      const presets = await invoke('get_user_folder_presets');
      state.folderPresets = Array.isArray(presets) ? presets : [];
      renderWhitelistPresetChips();
      renderDashboardRecommendations();
    } catch {
      state.folderPresets = [];
    }
  }

  function renderLargeDriveButtons() {
    if (!dom.largeDriveTargets) return;
    const drives = state.drives.length
      ? state.drives
      : [{ letter: 'C:', mountPoint: 'C:\\' }];

    // If current target doesn't exist in drives (e.g. single-drive PC) and isn't a custom subfolder, default to first drive
    const availableRoots = drives.map((d) =>
      d.mountPoint && d.mountPoint.endsWith('\\') ? d.mountPoint : `${d.letter}\\`
    );
    if (!state.largeTarget || (state.largeTarget.length <= 3 && !availableRoots.includes(state.largeTarget))) {
      state.largeTarget = availableRoots[0] || 'C:\\';
      dom.largeTargetPath.textContent = state.largeTarget;
    }

    const pillsHtml = availableRoots
      .map(
        (root) =>
          `<button class="target-pill ${state.largeTarget === root ? 'is-active' : ''}" data-large-target="${escapeHtml(root)}" type="button">ไดรฟ์ ${escapeHtml(root)}</button>`
      )
      .join('');

    const isCustom = !availableRoots.includes(state.largeTarget);
    dom.largeDriveTargets.innerHTML = `${pillsHtml}<button class="target-pill ${isCustom ? 'is-active' : ''}" id="btn-large-pick-custom" type="button">เลือกโฟลเดอร์อื่น...</button>`;
    dom.btnLargePickCustom = $('btn-large-pick-custom');
  }

  function renderWhitelistPresetChips() {
    if (!dom.settingsWhitelistPresets) return;
    if (!state.folderPresets.length) {
      dom.settingsWhitelistPresets.hidden = true;
      return;
    }
    dom.settingsWhitelistPresets.hidden = false;
    const chipsHtml = state.folderPresets
      .map((preset) => {
        const added = state.config.whitelist.some(
          (w) => normalizePathKey(w) === normalizePathKey(preset.path)
        );
        return `<button class="preset-chip ${added ? 'is-added' : ''}" data-whitelist-preset="${escapeHtml(preset.path)}" type="button" title="${escapeHtml(preset.path)}">${added ? '✓ ' : '+ '}${escapeHtml(preset.label)}</button>`;
      })
      .join('');
    dom.settingsWhitelistPresets.innerHTML = `<span class="preset-label">เพิ่มโฟลเดอร์มาตรฐานด่วน:</span>${chipsHtml}`;
  }

  function renderDrives() {
    if (!state.drives.length) {
      dom.drivesGrid.innerHTML = '<div class="panel-card">ไม่พบไดรฟ์ในระบบ</div>';
      return;
    }

    const radius = 35;
    const circumference = 2 * Math.PI * radius;

    dom.drivesGrid.innerHTML = state.drives
      .map((d) => {
        const pct = Math.max(0, Math.min(100, Number(d.usedPercent) || 0));
        const offset = circumference * (1 - pct / 100);
        const statusClass = d.criticalSpaceWarning
          ? 'is-critical'
          : d.lowSpaceWarning
          ? 'is-warning'
          : '';
        const alertText = d.criticalSpaceWarning
          ? 'พื้นที่ว่างวิกฤต (เหลือน้อยกว่า 10 GB)'
          : d.lowSpaceWarning
          ? `เตือน: ไดรฟ์ ${d.letter} เหลือพื้นที่ว่างน้อยกว่า 30 GB`
          : '';

        return `
          <article class="drive-card ${statusClass}" aria-label="ไดรฟ์ ${escapeHtml(d.letter)}">
            <div class="gauge-wrap">
              <svg class="gauge-svg" viewBox="0 0 86 86" aria-hidden="true">
                <circle class="gauge-track" cx="43" cy="43" r="${radius}"></circle>
                <circle
                  class="gauge-progress"
                  cx="43"
                  cy="43"
                  r="${radius}"
                  stroke-dasharray="${circumference.toFixed(2)}"
                  stroke-dashoffset="${circumference.toFixed(2)}"
                  data-target-offset="${offset.toFixed(2)}"
                ></circle>
              </svg>
              <div class="gauge-center">
                <span class="gauge-pct tabular-nums">${pct.toFixed(0)}%</span>
                <span class="gauge-sub">ใช้งาน</span>
              </div>
            </div>

            <div class="drive-info">
              <div class="drive-title-row">
                <span class="drive-letter">ไดรฟ์ ${escapeHtml(d.letter)}</span>
                <span class="drive-label">${escapeHtml(d.label)}</span>
                <span class="drive-fs">${escapeHtml(d.fileSystem || 'NTFS')}</span>
              </div>

              <div class="drive-metrics-row">
                <span class="drive-free tabular-nums">ว่าง ${formatGB(d.freeBytes)}</span>
                <span class="drive-total tabular-nums">ใช้ไป ${formatGB(d.usedBytes)} / ${formatGB(d.totalBytes)}</span>
              </div>

              <div class="drive-bar-track" aria-hidden="true">
                <div class="drive-bar-fill" style="transform: scaleX(${(pct / 100).toFixed(4)})"></div>
              </div>

              ${
                alertText
                  ? `<div class="drive-alert-pill">
                      <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                        <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
                        <path d="M12 9v4" /><path d="M12 17h.01" />
                      </svg>
                      <span>${escapeHtml(alertText)}</span>
                    </div>`
                  : ''
              }
            </div>
          </article>
        `;
      })
      .join('');

    window.requestAnimationFrame(() => {
      dom.drivesGrid.querySelectorAll('.gauge-progress').forEach((circle) => {
        circle.style.strokeDashoffset = circle.getAttribute('data-target-offset');
      });
    });
  }

  /* ------------------------------------------------------------------------
     Dynamic Smart Recommendations on Dashboard ("คำแนะนำสำหรับเครื่องของคุณ")
     ------------------------------------------------------------------------ */
  function renderDashboardRecommendations() {
    const cards = [];

    // 1. Safe instant reclaimable recommendation (after scan)
    if (state.scanSummary) {
      const safeBytes = Number(state.scanSummary.safeReclaimableBytes) || 0;
      if (safeBytes > 0) {
        cards.push(`
          <article class="advisor-rec-card rec-safe">
            <div>
              <h3 class="advisor-rec-title">คืนพื้นที่ปลอดภัยได้ทันที ${formatBytes(safeBytes)}</h3>
              <p class="advisor-rec-desc">เป็นไฟล์ชั่วคราว Windows, แคชเบราว์เซอร์, แคช Dev และ Adobe Media Cache ลบแล้วระบบสร้างใหม่เองได้ ไม่กระทบงานหรือรหัสผ่าน</p>
            </div>
            <div class="advisor-rec-actions">
              <button class="btn-primary btn-sm" data-rec-action="select-safe" type="button">เลือกเฉพาะรายการที่ลบได้ทันที</button>
              <button class="btn-ghost btn-sm" data-rec-action="review-safe" type="button">ดูรายการทั้งหมด</button>
            </div>
          </article>
        `);
      } else {
        cards.push(`
          <article class="advisor-rec-card rec-safe">
            <div>
              <h3 class="advisor-rec-title">ไฟล์ขยะและแคชปลอดภัยสะอาดดีมาก</h3>
              <p class="advisor-rec-desc">ไม่พบไฟล์ขยะก้อนใหญ่ในหมวดลบได้ทันที สามารถตรวจไฟล์ใหญ่บนไดรฟ์ C: หรือ Downloads เพิ่มเติมได้</p>
            </div>
            <div class="advisor-rec-actions">
              <button class="btn-secondary btn-sm" data-rec-action="analyze-c" type="button">วิเคราะห์ไฟล์ใหญ่บน C:</button>
            </div>
          </article>
        `);
      }

      // 2. Forgotten installers in Downloads
      const dlCat = state.scanSummary.categories.find((c) => c.id === 'downloads_old');
      if (dlCat && dlCat.items.length > 0) {
        cards.push(`
          <article class="advisor-rec-card rec-review">
            <div>
              <h3 class="advisor-rec-title">พบตัวติดตั้งเก่าใน Downloads ${dlCat.items.length} ไฟล์ (${formatBytes(dlCat.totalBytes)})</h3>
              <p class="advisor-rec-desc">ไฟล์ .exe / .msi / .zip / .iso ที่เก่ากว่า ${state.config.downloadsOlderDays} วัน ถูกปิดเลือกไว้ให้คุณตรวจสอบเองก่อน</p>
            </div>
            <div class="advisor-rec-actions">
              <button class="btn-secondary btn-sm" data-rec-action="inspect-downloads" type="button">ตรวจดูไฟล์ใน Downloads</button>
            </div>
          </article>
        `);
      }

      // 3. Rebuildable project build folders
      const devCat = state.scanSummary.categories.find((c) => c.id === 'dev_project_artifacts');
      if (devCat && devCat.items.length > 0) {
        cards.push(`
          <article class="advisor-rec-card rec-rebuildable">
            <div>
              <h3 class="advisor-rec-title">พบโฟลเดอร์ Build โปรเจกต์ ${formatBytes(devCat.totalBytes)}</h3>
              <p class="advisor-rec-desc">โฟลเดอร์ target / node_modules / .venv ของโปรเจกต์ที่พักไว้ สามารถลบคืนพื้นที่ก้อนใหญ่และบิลด์ใหม่ทีหลังได้</p>
            </div>
            <div class="advisor-rec-actions">
              <button class="btn-secondary btn-sm" data-rec-action="inspect-rebuildable" type="button">ตรวจสอบโฟลเดอร์ Build</button>
            </div>
          </article>
        `);
      }
    } else {
      cards.push(`
        <article class="advisor-rec-card rec-safe">
          <div>
            <h3 class="advisor-rec-title">เริ่มต้นด้วยการสแกนแบบอ่านอย่างเดียว</h3>
            <p class="advisor-rec-desc">ระบบจะจำแนกทุกไฟล์ออกเป็น 4 ระดับสี พร้อมอธิบายเหตุผลก่อนที่คุณจะตัดสินใจลบ</p>
          </div>
          <div class="advisor-rec-actions">
            <button class="btn-primary btn-sm" data-rec-action="start-scan" type="button">สแกนทั้งเครื่องตอนนี้</button>
          </div>
        </article>
      `);
    }

    // 4. Drive C: space guidance — adapts gracefully to single-drive (C: only) or multi-drive PCs (D:, E:, etc.)
    const driveC = state.drives.find((d) => d.isSystemDrive || d.letter.toUpperCase() === 'C:');
    const otherDrives = state.drives
      .filter((d) => !d.isSystemDrive && d.letter.toUpperCase() !== 'C:')
      .sort((a, b) => b.freeBytes - a.freeBytes);
    const bestOtherDrive = otherDrives[0] || null;
    const sixtyGB = 60 * 1024 * 1024 * 1024;
    if (driveC && driveC.freeBytes < sixtyGB) {
      const isUrgent = driveC.lowSpaceWarning || driveC.criticalSpaceWarning;
      const moveTargetHint =
        bestOtherDrive && bestOtherDrive.freeBytes > driveC.freeBytes
          ? `ไปเก็บที่ไดรฟ์ ${bestOtherDrive.letter} (ยังว่างอีก ${formatGB(bestOtherDrive.freeBytes)})`
          : 'ไปเก็บที่ฮาร์ดดิสก์ภายนอกหรือคลาวด์ หรือลบไฟล์ขนาดใหญ่ที่ไม่ใช้งานแล้ว';
      cards.push(`
        <article class="advisor-rec-card ${isUrgent ? 'rec-protected' : 'rec-review'}">
          <div>
            <h3 class="advisor-rec-title">${isUrgent ? 'ไดรฟ์ C: ใกล้เต็ม' : 'พื้นที่ไดรฟ์ C: ควรดูแลเพิ่มเติม'} — เหลือ ${formatGB(driveC.freeBytes)}</h3>
            <p class="advisor-rec-desc">แนะนำใช้ตัวค้นหาไฟล์ขนาดใหญ่บน C: เพื่อย้ายไฟล์วิดีโอหรือไฟล์งานที่ไม่ใช่ระบบ${moveTargetHint}</p>
          </div>
          <div class="advisor-rec-actions">
            <button class="btn-secondary btn-sm" data-rec-action="analyze-c" type="button">วิเคราะห์ไฟล์ใหญ่บน C:</button>
          </div>
        </article>
      `);
    }

    // 5. Universal Whitelist protection reminder if still empty (auto-detected user folders + folder picker)
    if (!state.config.whitelist.length) {
      const presetBtns = state.folderPresets
        .slice(0, 3)
        .map(
          (p) =>
            `<button class="preset-chip" data-rec-whitelist="${escapeHtml(p.path)}" type="button" title="${escapeHtml(p.path)}">+ ล็อก ${escapeHtml(p.label)}</button>`
        )
        .join('');
      cards.push(`
        <article class="advisor-rec-card rec-protected">
          <div>
            <h3 class="advisor-rec-title">แนะนำ: ล็อกโฟลเดอร์งานสำคัญไว้ใน Whitelist</h3>
            <p class="advisor-rec-desc">ไฟล์ระบบ Windows และรหัสผ่านเบราว์เซอร์ถูกป้องกันแล้ว — คุณสามารถล็อกโฟลเดอร์เอกสารหรือโฟลเดอร์งานส่วนตัวเพิ่มเติมได้ทันที</p>
          </div>
          <div class="advisor-rec-actions">
            ${presetBtns}
            <button class="btn-secondary btn-sm" data-rec-action="pick-whitelist" type="button">เลือกโฟลเดอร์สำคัญ...</button>
            <button class="btn-ghost btn-sm" data-rec-action="open-settings" type="button">ตั้งค่า Whitelist</button>
          </div>
        </article>
      `);
    }

    dom.dashboardAdvisorList.innerHTML = cards.join('');
  }

  /* ------------------------------------------------------------------------
     Per-Item Advisor Detail Drawer ("ทำไมถึงลบได้/ไม่ได้?")
     ------------------------------------------------------------------------ */
  function openAdvisorModal(ctx) {
    state.advisorContext = ctx;
    const advice = ctx.advice || {};
    const meta = getVerdictMeta(advice.level);

    dom.advisorModalBadge.className = `verdict-badge ${meta.cls}`;
    dom.advisorModalBadge.innerHTML = `<span class="legend-dot ${meta.dot}"></span>${escapeHtml(advice.badgeLabel || meta.label)}`;
    dom.advisorModalSize.textContent = ctx.sizeBytes != null ? formatBytes(ctx.sizeBytes) : '';
    dom.advisorModalTitle.textContent = ctx.title || 'รายละเอียดคำแนะนำไฟล์';
    dom.advisorModalPath.textContent = ctx.path || '-';
    dom.advisorDetailRec.textContent = advice.recommendation || '-';
    dom.advisorDetailReason.textContent = advice.reason || '-';
    dom.advisorDetailImpact.textContent = advice.impact || '-';
    dom.advisorDetailRecoverable.textContent = advice.recoverable || '-';

    const canWhitelist = Boolean(advice.canWhitelist && ctx.realPath);
    const alreadyWhitelisted = canWhitelist && Boolean(isPathCoveredByWhitelist(ctx.realPath, state.config.whitelist));
    dom.btnAdvisorWhitelist.hidden = !canWhitelist;
    dom.btnAdvisorWhitelist.disabled = alreadyWhitelisted;
    dom.btnAdvisorWhitelist.querySelector('span').textContent = alreadyWhitelisted
      ? 'อยู่ใน Whitelist แล้ว'
      : 'เพิ่มเข้า Whitelist';

    dom.btnAdvisorExplorer.hidden = !ctx.canOpenExplorer;

    openModal(dom.modalAdvisor, dom.btnAdvisorClose);
  }

  /**
   * Immediately apply newly added Whitelist rules to any currently loaded scan results
   * and large-files results so protected items are unchecked and marked Protected right away.
   */
  function applyWhitelistToLoadedResults() {
    if (state.scanSummary) {
      for (const cat of state.scanSummary.categories) {
        if (cat.isRecycleBin) continue;
        for (const item of cat.items) {
          const matched = isPathCoveredByWhitelist(item.path, state.config.whitelist);
          if (matched) {
            item.selected = false;
            item.advice = {
              level: 'protected',
              badgeLabel: 'ห้ามลบ / คุ้มครอง',
              recommendation: 'ห้ามลบ — รายการนี้ถูกล็อกคุ้มครองใน Whitelist ของคุณ',
              reason: `เส้นทางนี้อยู่ภายใต้กฎ Whitelist (${matched}) ระบบจึงบล็อกการลบโดยเด็ดขาด`,
              impact: 'ระบบจะไม่อนุญาตให้ลบไฟล์หรือโฟลเดอร์นี้ไม่ว่ากรณีใดๆ',
              recoverable: 'ไฟล์ปลอดภัย 100% ไม่ถูกแตะต้อง',
              canWhitelist: false,
            };
          }
        }
      }

      // Refresh protectedSummary list in scanSummary
      const builtinOnly = (state.scanSummary.protectedItems || []).filter((p) =>
        p.id.startsWith('protected:builtin:')
      );
      const wlItems = state.config.whitelist.map((w, idx) => ({
        id: `protected:whitelist:${idx}`,
        name: w.split('\\').filter(Boolean).pop() || w,
        path: w,
        source: 'Whitelist ของคุณ',
        advice: {
          level: 'protected',
          badgeLabel: 'ห้ามลบ / คุ้มครอง',
          recommendation: 'ถูกล็อกคุ้มครองโดย Whitelist ของคุณ — ไม่มีการสแกนหรือลบเด็ดขาด',
          reason: `คุณได้เพิ่มเส้นทาง ${w} ไว้ในรายการ Whitelist ถาวร`,
          impact: 'ทั้งโฟลเดอร์นี้และไฟล์ย่อยทั้งหมดภายในจะถูกข้ามในทุกขั้นตอน',
          recoverable: 'ปลอดภัย 100% สามารถจัดการรายการนี้ได้ที่หน้า ประวัติและ Whitelist',
          canWhitelist: false,
        },
      }));
      state.scanSummary.protectedItems = [...wlItems, ...builtinOnly];

      renderCategories();
      renderReviewTable();
      syncSelectionUI();
    }

    if (state.largeResult) {
      for (const list of [state.largeResult.largestFiles, state.largeResult.largestFolders]) {
        for (const entry of list || []) {
          const matched = isPathCoveredByWhitelist(entry.path, state.config.whitelist);
          if (matched) {
            entry.advice = {
              level: 'protected',
              badgeLabel: 'ห้ามลบ / คุ้มครอง',
              recommendation: 'ห้ามลบ — รายการนี้ถูกล็อกคุ้มครองใน Whitelist ของคุณ',
              reason: `เส้นทางนี้อยู่ภายใต้กฎ Whitelist (${matched}) ระบบจึงบล็อกการลบโดยเด็ดขาด`,
              impact: 'ระบบจะไม่อนุญาตให้ลบไฟล์หรือโฟลเดอร์นี้ไม่ว่ากรณีใดๆ',
              recoverable: 'ไฟล์ปลอดภัย 100% ไม่ถูกแตะต้อง',
              canWhitelist: false,
            };
          }
        }
      }
      renderLargeResults();
    }
  }

  /* ------------------------------------------------------------------------
     Scan Workflow & Selection Helpers
     ------------------------------------------------------------------------ */
  function getSelectionStats() {
    if (!state.scanSummary) {
      return {
        selectedCount: 0,
        selectedBytes: 0,
        selectedPaths: [],
        emptyRecycleBin: false,
        categoriesTouched: [],
      };
    }

    let selectedCount = 0;
    let selectedBytes = 0;
    const selectedPaths = [];
    const seenPathKeys = new Set();
    let emptyRecycleBin = false;
    const catSet = new Set();

    for (const cat of state.scanSummary.categories) {
      for (const item of cat.items) {
        if (!item.selected) continue;
        if (item.advice && item.advice.level === 'protected') continue;
        catSet.add(cat.title);
        if (cat.isRecycleBin) {
          emptyRecycleBin = true;
          selectedBytes += Number(item.sizeBytes) || 0;
          selectedCount += Math.max(1, Number(item.fileCount) || 1);
        } else {
          const key = normalizePathKey(item.path);
          if (seenPathKeys.has(key)) continue;
          seenPathKeys.add(key);
          selectedPaths.push(item.path);
          selectedBytes += Number(item.sizeBytes) || 0;
          selectedCount += 1;
        }
      }
    }

    return {
      selectedCount,
      selectedBytes,
      selectedPaths,
      emptyRecycleBin,
      categoriesTouched: Array.from(catSet),
    };
  }

  function syncSelectionUI() {
    const stats = getSelectionStats();
    dom.heroSelectedSize.textContent = formatBytes(stats.selectedBytes);
    dom.heroSelectedCount.textContent = `${stats.selectedCount.toLocaleString()} รายการ`;
    dom.dockSelectedCount.textContent = `${stats.selectedCount.toLocaleString()} รายการ`;
    dom.dockSelectedSize.textContent = formatBytes(stats.selectedBytes);

    if (stats.selectedCount > 0) {
      dom.navReviewBadge.hidden = false;
      dom.navReviewBadge.textContent = stats.selectedCount > 999 ? '999+' : String(stats.selectedCount);
    } else {
      dom.navReviewBadge.hidden = true;
    }

    dom.btnCleanExecute.disabled = state.isCleaning || state.isScanning || stats.selectedCount === 0;
    updateActionDockVisibility();
  }

  function selectSafeOnlyItems() {
    if (!state.scanSummary) return;
    for (const cat of state.scanSummary.categories) {
      for (const item of cat.items) {
        const level = (item.advice && item.advice.level) || cat.safetyLevel;
        item.selected = level === 'safe';
      }
    }
    renderCategories();
    renderReviewTable();
    syncSelectionUI();
    showToast('เลือกเฉพาะรายการระดับ "ลบได้ทันที (ปลอดภัยมาก)" เรียบร้อยแล้ว');
  }

  function applyCleanMode(mode) {
    const resolved = mode === 'permanent' ? 'permanent' : 'recycle_bin';
    state.cleanMode = resolved;

    dom.modeButtons.forEach((btn) => {
      const active = btn.dataset.cleanMode === resolved;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-checked', String(active));
    });

    if (resolved === 'permanent') {
      dom.sidebarSafetyCard.classList.add('is-danger');
      dom.sidebarModeLabel.textContent = 'โหมดลบถาวร (ระวัง)';
      dom.btnCleanLabel.textContent = 'ลบถาวรรายการที่เลือก';
      dom.btnCleanExecute.classList.remove('btn-primary');
      dom.btnCleanExecute.classList.add('btn-danger');
    } else {
      dom.sidebarSafetyCard.classList.remove('is-danger');
      dom.sidebarModeLabel.textContent = 'โหมดปลอดภัย: ถังขยะ';
      dom.btnCleanLabel.textContent = 'ย้ายลงถังขยะที่เลือก';
      dom.btnCleanExecute.classList.remove('btn-danger');
      dom.btnCleanExecute.classList.add('btn-primary');
    }
    syncSelectionUI();
  }

  async function runSystemScan() {
    if (state.isScanning) return;
    state.isScanning = true;
    state.reviewPageSize = 500;
    syncSelectionUI();

    dom.btnScanNow.disabled = true;
    dom.btnReviewRescan.disabled = true;
    dom.scanBtnIcon.classList.add('is-spinning');
    dom.scanBtnLabel.textContent = 'กำลังสแกน...';
    dom.scanProgressWrap.hidden = false;
    dom.scanProgressMsg.textContent = 'กำลังเริ่มต้นการสแกนแบบขนาน...';
    dom.scanProgressPct.textContent = '5%';
    dom.scanProgressFill.style.transform = 'scaleX(0.05)';
    dom.scanProgressBarRole.setAttribute('aria-valuenow', '5');

    try {
      const summary = await invoke('scan_system');
      state.scanSummary = summary;

      animateBytesCounter(dom.heroReclaimable, state.displayedReclaimBytes, summary.totalReclaimableBytes, 520);
      state.displayedReclaimBytes = summary.totalReclaimableBytes;

      const sec = (summary.durationMs / 1000).toFixed(2);
      dom.heroScanMeta.textContent = `สแกนล่าสุด ${summary.scannedAt} (${sec} วินาที)`;
      dom.heroSkippedLocked.textContent = `${summary.totalSkippedLocked.toLocaleString()} ไฟล์`;
      dom.dashboardQuickSelect.hidden = false;
      dom.btnExportScanDash.hidden = false;
      dom.btnExportScanReview.hidden = false;

      renderDashboardRecommendations();
      renderCategories();
      renderReviewChips();
      renderReviewTable();

      showToast(`สแกนเสร็จสิ้น พบพื้นที่เรียกคืนได้ ${formatBytes(summary.totalReclaimableBytes)}`);
    } catch (err) {
      showToast(`การสแกนล้มเหลว: ${err}`, 'error');
    } finally {
      state.isScanning = false;
      dom.btnScanNow.disabled = false;
      dom.btnReviewRescan.disabled = false;
      dom.scanBtnIcon.classList.remove('is-spinning');
      dom.scanBtnLabel.textContent = 'สแกนทั้งเครื่อง';
      syncSelectionUI();
      window.setTimeout(() => {
        if (!state.isScanning) {
          dom.scanProgressWrap.hidden = true;
        }
      }, 900);
    }
  }

  function renderCategories() {
    if (!state.scanSummary) return;

    dom.categoriesGrid.innerHTML = state.scanSummary.categories
      .map((cat) => {
        const selectableItems = cat.items.filter((i) => !i.advice || i.advice.level !== 'protected');
        const selectedItems = selectableItems.filter((i) => i.selected);
        const allSelected = selectableItems.length > 0 && selectedItems.length === selectableItems.length;
        const someSelected = selectedItems.length > 0 && selectedItems.length < selectableItems.length;
        const selectedBytes = selectedItems.reduce((acc, i) => acc + (Number(i.sizeBytes) || 0), 0);

        const countText = cat.isRecycleBin
          ? `${cat.itemCount.toLocaleString()} รายการในถังขยะ`
          : `${cat.items.length.toLocaleString()} รายการ`;
        const lockedText = cat.skippedLocked > 0 ? ` · ข้ามที่ใช้งาน ${cat.skippedLocked}` : '';

        return `
          <article class="category-card ${selectedItems.length > 0 ? 'is-selected' : ''}" data-cat-card="${escapeHtml(cat.id)}">
            <div class="cat-top">
              <input
                type="checkbox"
                class="cat-checkbox"
                data-cat-toggle="${escapeHtml(cat.id)}"
                aria-label="เลือกหมวด ${escapeHtml(cat.title)}"
                ${allSelected ? 'checked' : ''}
                ${selectableItems.length === 0 ? 'disabled' : ''}
                data-indeterminate="${someSelected ? '1' : '0'}"
              />
              <div class="cat-title-wrap">
                <div class="cat-title-line">
                  <span class="cat-title">${escapeHtml(cat.title)}</span>
                  ${renderVerdictBadge(cat.advice || cat.safetyLevel)}
                </div>
                <p class="cat-subtitle">${escapeHtml(cat.subtitle)}</p>
              </div>
            </div>

            <div class="cat-bottom">
              <div class="cat-stats">
                <span class="cat-size tabular-nums">${formatBytes(cat.totalBytes)}</span>
                <span class="cat-meta tabular-nums">${countText}${lockedText}</span>
                ${
                  selectedItems.length > 0 && selectedBytes !== cat.totalBytes
                    ? `<span class="cat-meta text-emerald tabular-nums">เลือก ${formatBytes(selectedBytes)}</span>`
                    : ''
                }
              </div>

              <div class="cat-actions">
                <button class="btn-why" data-why-cat="${escapeHtml(cat.id)}" type="button" title="ดูคำอธิบายเหตุผลและผลกระทบหลังลบ">
                  ทำไมถึงลบได้?
                </button>
                <button class="btn-ghost btn-sm" data-inspect-cat="${escapeHtml(cat.id)}" type="button" ${cat.items.length === 0 ? 'disabled' : ''}>
                  ดูรายการ
                </button>
              </div>
            </div>
          </article>
        `;
      })
      .join('');

    dom.categoriesGrid.querySelectorAll('.cat-checkbox[data-indeterminate="1"]').forEach((cb) => {
      cb.indeterminate = true;
    });
  }

  /* ------------------------------------------------------------------------
     Detailed Review / Dry-Run Table
     ------------------------------------------------------------------------ */
  function setReviewVerdictFilter(verdict) {
    state.reviewFilterVerdict = verdict;
    state.reviewPageSize = 500;
    dom.reviewVerdictChips.querySelectorAll('[data-verdict-filter]').forEach((chip) => {
      chip.classList.toggle('is-active', chip.dataset.verdictFilter === verdict);
    });
    renderReviewTable();
  }

  function renderReviewChips() {
    if (!state.scanSummary) {
      dom.reviewCategoryChips.innerHTML = '';
      return;
    }

    const totalCount = state.scanSummary.categories.reduce((acc, c) => acc + c.items.length, 0);
    const chips = [
      `<button class="filter-chip ${state.reviewFilterCat === 'all' ? 'is-active' : ''}" data-filter-cat="all" type="button">
        ทุกหมวดหมู่ <span class="tabular-nums">(${totalCount})</span>
      </button>`,
    ];

    for (const cat of state.scanSummary.categories) {
      chips.push(`
        <button class="filter-chip ${state.reviewFilterCat === cat.id ? 'is-active' : ''}" data-filter-cat="${escapeHtml(cat.id)}" type="button">
          ${escapeHtml(cat.title.split(' (')[0])}
          <span class="tabular-nums">(${cat.items.length})</span>
        </button>
      `);
    }

    dom.reviewCategoryChips.innerHTML = chips.join('');
  }

  function getFilteredReviewItems() {
    if (!state.scanSummary) return [];
    const query = state.reviewSearch.trim().toLowerCase();
    const out = [];

    // Include normal scanned items
    for (const cat of state.scanSummary.categories) {
      if (state.reviewFilterCat !== 'all' && cat.id !== state.reviewFilterCat) continue;
      for (const item of cat.items) {
        const level = (item.advice && item.advice.level) || cat.safetyLevel || 'review';
        if (state.reviewFilterVerdict !== 'all' && level !== state.reviewFilterVerdict) continue;
        if (query) {
          const hay = `${item.name} ${item.path} ${item.note || ''}`.toLowerCase();
          if (!hay.includes(query)) continue;
        }
        out.push({ item, cat, isProtectedSummary: false });
      }
    }

    // Include protected guard summary entries when viewing 'protected' (or 'all' with cat='all')
    if (
      state.reviewFilterCat === 'all' &&
      (state.reviewFilterVerdict === 'protected' || state.reviewFilterVerdict === 'all')
    ) {
      for (const prot of state.scanSummary.protectedItems || []) {
        if (query) {
          const hay = `${prot.name} ${prot.path} ${prot.source}`.toLowerCase();
          if (!hay.includes(query)) continue;
        }
        out.push({
          item: {
            id: prot.id,
            name: prot.name,
            path: prot.path,
            sizeBytes: 0,
            modifiedAt: 'คุ้มครองถาวร',
            modifiedTs: 0,
            selected: false,
            note: prot.source,
            advice: prot.advice,
          },
          cat: { id: 'protected', title: 'ได้รับการคุ้มครอง', isRecycleBin: true },
          isProtectedSummary: true,
        });
      }
    }

    out.sort((a, b) => {
      if (a.isProtectedSummary !== b.isProtectedSummary) {
        return a.isProtectedSummary ? 1 : -1;
      }
      switch (state.reviewSort) {
        case 'size-asc':
          return a.item.sizeBytes - b.item.sizeBytes;
        case 'date-desc':
          return b.item.modifiedTs - a.item.modifiedTs;
        case 'date-asc':
          return a.item.modifiedTs - b.item.modifiedTs;
        case 'name-asc':
          return a.item.name.localeCompare(b.item.name);
        case 'size-desc':
        default:
          return b.item.sizeBytes - a.item.sizeBytes;
      }
    });

    return out;
  }

  function renderReviewTable() {
    const rows = getFilteredReviewItems();
    const totalBytes = rows.reduce((acc, r) => acc + (Number(r.item.sizeBytes) || 0), 0);
    const showingCount = Math.min(rows.length, state.reviewPageSize);

    dom.reviewTableCount.textContent =
      rows.length > showingCount
        ? `แสดง ${showingCount.toLocaleString()} จาก ${rows.length.toLocaleString()} รายการ`
        : `แสดง ${rows.length.toLocaleString()} รายการ`;
    dom.reviewTableSize.textContent = `รวมขนาด ${formatBytes(totalBytes)}`;
    dom.btnReviewLoadMore.hidden = rows.length <= state.reviewPageSize;

    if (!rows.length) {
      dom.reviewTableBody.innerHTML = `
        <tr>
          <td colspan="6" class="table-empty">ไม่พบรายการที่ตรงกับเงื่อนไขที่กรอง</td>
        </tr>
      `;
      return;
    }

    const visibleSlice = rows.slice(0, state.reviewPageSize);
    const tbodyHtml = visibleSlice
      .map(({ item, cat, isProtectedSummary }) => {
        const level = (item.advice && item.advice.level) || cat.safetyLevel || 'review';
        const isProtected = level === 'protected' || isProtectedSummary;
        const canOpen = !cat.isRecycleBin && !isProtectedSummary;
        const whyLabel = isProtected ? 'ทำไมห้ามลบ?' : 'ทำไมถึงลบได้?';

        return `
          <tr>
            <td class="col-check">
              ${
                isProtected
                  ? `<span class="lock-indicator" title="รายการนี้ได้รับการคุ้มครองไม่สามารถเลือกเพื่อลบได้" aria-label="ได้รับการคุ้มครอง">
                      <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                      </svg>
                    </span>`
                  : `<input
                      type="checkbox"
                      class="cat-checkbox"
                      data-item-toggle="${escapeHtml(item.id)}"
                      aria-label="เลือก ${escapeHtml(item.name)}"
                      ${item.selected ? 'checked' : ''}
                    />`
              }
            </td>
            <td>
              <div class="file-name-cell">
                <div class="file-name-line">
                  <span>${escapeHtml(item.name)}</span>
                  ${item.note ? `<span class="note-tag">${escapeHtml(item.note)}</span>` : ''}
                </div>
                <span class="path-text" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</span>
              </div>
            </td>
            <td class="col-verdict">
              ${renderVerdictBadge(item.advice || level)}
            </td>
            <td class="col-date tabular-nums">${escapeHtml(item.modifiedAt)}</td>
            <td class="col-size tabular-nums">${isProtectedSummary ? '—' : formatBytes(item.sizeBytes)}</td>
            <td class="col-act">
              <div class="row-actions">
                <button class="btn-why" data-why-item="${escapeHtml(item.id)}" type="button">${whyLabel}</button>
                ${
                  canOpen
                    ? `<button class="icon-btn" data-open-path="${escapeHtml(item.path)}" type="button" title="เปิดตำแหน่งไฟล์ใน File Explorer" aria-label="เปิดตำแหน่งไฟล์ใน File Explorer">
                        <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                        </svg>
                      </button>`
                    : ''
                }
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    if (typeof document.createRange === 'function' && typeof dom.reviewTableBody.replaceChildren === 'function') {
      const tpl = document.createElement('tbody');
      tpl.innerHTML = tbodyHtml;
      const frag = document.createDocumentFragment();
      while (tpl.firstChild) frag.appendChild(tpl.firstChild);
      dom.reviewTableBody.replaceChildren(frag);
    } else {
      dom.reviewTableBody.innerHTML = tbodyHtml;
    }
  }

  /* ------------------------------------------------------------------------
     Clean Confirmation & Execution
     ------------------------------------------------------------------------ */
  function openCleanConfirmModal() {
    const stats = getSelectionStats();
    if (stats.selectedCount === 0) return;

    const isPerm = state.cleanMode === 'permanent';
    dom.confirmItemCount.textContent = `${stats.selectedCount.toLocaleString()} รายการ`;
    dom.confirmTotalSize.textContent = formatBytes(stats.selectedBytes);
    dom.confirmModeText.textContent = isPerm
      ? 'ลบถาวร (ไม่สามารถกู้คืนได้)'
      : 'ย้ายลงถังขยะ (กู้คืนได้)';

    dom.modalCleanDialog.classList.toggle('is-danger', isPerm);
    dom.modalCleanBadge.className = `modal-badge ${isPerm ? 'badge-danger' : 'badge-safe'}`;
    dom.modalCleanBadge.textContent = isPerm ? 'คำเตือน: โหมดลบถาวร' : 'โหมดปลอดภัย (แนะนำ)';
    dom.modalCleanTitle.textContent = isPerm
      ? 'ยืนยันการลบไฟล์อย่างถาวร?'
      : 'ยืนยันการย้ายไฟล์ลงถังขยะ';
    dom.modalCleanDesc.textContent = isPerm
      ? 'ไฟล์เหล่านี้จะถูกลบออกจากดิสก์ทันทีโดยไม่ผ่านถังขยะ กรุณาตรวจสอบให้แน่ใจก่อนดำเนินการ'
      : 'ไฟล์ที่เลือกจะถูกย้ายไปยัง Windows Recycle Bin คุณสามารถกู้คืนภายหลังได้';

    dom.permanentDangerBox.hidden = !isPerm;
    dom.checkboxPermanentAck.checked = false;

    if (isPerm) {
      dom.btnCleanConfirm.classList.remove('btn-primary');
      dom.btnCleanConfirm.classList.add('btn-danger');
      dom.btnCleanConfirm.textContent = 'ลบถาวรทันที';
      dom.btnCleanConfirm.disabled = true;
    } else {
      dom.btnCleanConfirm.classList.remove('btn-danger');
      dom.btnCleanConfirm.classList.add('btn-primary');
      dom.btnCleanConfirm.textContent = 'ย้ายลงถังขยะ';
      dom.btnCleanConfirm.disabled = false;
    }

    openModal(dom.modalConfirmClean, isPerm ? dom.checkboxPermanentAck : dom.btnCleanConfirm);
  }

  function setHeartbeatState(status, label) {
    dom.cleanHeartbeatPill.classList.remove('is-healthy', 'is-stalled', 'is-error');
    dom.cleanHeartbeatPill.classList.add(status);
    dom.cleanHeartbeatLabel.textContent = label;
  }

  function startCleanProgressModal(totalItems, mode) {
    const now = Date.now();
    state.cleanWatchdog.startedAt = now;
    state.cleanWatchdog.lastProgressAt = now;
    state.cleanWatchdog.lastProcessed = 0;
    state.cleanWatchdog.lastReclaimed = 0;
    state.cleanWatchdog.lastPath = 'กำลังเตรียมรายการ...';
    state.cleanWatchdog.abortRequested = false;

    const isPerm = mode === 'permanent';
    dom.cleanProgressTitle.textContent = isPerm
      ? 'กำลังลบไฟล์ถาวรที่เลือก...'
      : 'กำลังย้ายไฟล์ที่เลือกลงถังขยะ...';
    dom.cleanProgressSubtitle.textContent =
      'แสดงสถานะแบบเรียลไทม์ — กด "หยุด / ยกเลิก" ได้อย่างปลอดภัยตลอดเวลา';
    dom.cleanLiveFraction.textContent = `0 / ${totalItems.toLocaleString()} รายการ`;
    dom.cleanLivePct.textContent = '0%';
    dom.cleanProgressFill.style.transform = 'scaleX(0)';
    dom.cleanProgressBarRole.setAttribute('aria-valuenow', '0');
    dom.cleanLiveCleaned.textContent = '0';
    dom.cleanLiveSkipped.textContent = '0';
    dom.cleanLiveReclaimed.textContent = '0 B';
    dom.cleanLiveSpeed.textContent = '0 ไฟล์/วินาที';
    dom.cleanLiveTimer.textContent = '00:00';
    dom.cleanLivePath.textContent = 'กำลังเตรียมรายการและตรวจความปลอดภัย...';
    dom.cleanLivePath.title = '';
    dom.cleanStallBanner.hidden = true;
    dom.cleanProgressHint.textContent = 'กำลังประมวลผลบนเธรดเบื้องหลัง...';
    dom.btnCleanAbort.disabled = false;
    dom.btnCleanAbort.textContent = 'หยุด / ยกเลิก';
    setHeartbeatState('is-healthy', 'กำลังทำงานปกติ');

    openModal(dom.modalCleanProgress, dom.btnCleanAbort);

    // Live elapsed timer + 4-second freeze/slow-file watchdog
    stopCleanWatchdog();
    state.cleanWatchdog.timerInterval = window.setInterval(() => {
      if (!state.isCleaning) return;
      const elapsed = Date.now() - state.cleanWatchdog.startedAt;
      dom.cleanLiveTimer.textContent = formatClock(elapsed);

      const stallMs = Date.now() - state.cleanWatchdog.lastProgressAt;
      if (stallMs >= 4000) {
        const waitSec = Math.floor(stallMs / 1000);
        setHeartbeatState('is-stalled', `ไฟล์นี้ใช้เวลานาน (${waitSec} วิ)`);
        dom.cleanStallBanner.hidden = false;
        dom.cleanStallTitle.textContent = `กำลังรอไฟล์นี้ตอบสนอง (อาจถูกแอนติไวรัสหรือโปรแกรมอื่นล็อกอยู่) — รอมาแล้ว ${waitSec} วินาที`;
        dom.cleanStallDetail.textContent = state.cleanWatchdog.lastPath || '-';
      }
    }, 500);
  }

  function stopCleanWatchdog() {
    if (state.cleanWatchdog.timerInterval !== null) {
      window.clearInterval(state.cleanWatchdog.timerInterval);
      state.cleanWatchdog.timerInterval = null;
    }
  }

  function handleCleanProgressEvent(p) {
    if (!p || dom.modalCleanProgress.hidden) return;
    const processed = Number(p.processed) || 0;
    const total = Math.max(0, Number(p.total) || 0);
    const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
    const cleaned = Number(p.cleanedCount) || 0;
    const skipped = Number(p.skippedCount) || 0;
    const reclaimed = Number(p.reclaimedBytes) || 0;
    const currentPath = p.currentPath || '';
    const speed = Number(p.itemsPerSec) || 0;

    // Reset stall watchdog whenever progress advances
    if (
      processed !== state.cleanWatchdog.lastProcessed ||
      reclaimed !== state.cleanWatchdog.lastReclaimed ||
      currentPath !== state.cleanWatchdog.lastPath
    ) {
      state.cleanWatchdog.lastProgressAt = Date.now();
      state.cleanWatchdog.lastProcessed = processed;
      state.cleanWatchdog.lastReclaimed = reclaimed;
      state.cleanWatchdog.lastPath = currentPath;
      if (!state.cleanWatchdog.abortRequested) {
        setHeartbeatState('is-healthy', 'กำลังทำงานปกติ');
      }
      dom.cleanStallBanner.hidden = true;
    }

    dom.cleanLiveFraction.textContent = `${processed.toLocaleString()} / ${total.toLocaleString()} รายการ`;
    dom.cleanLivePct.textContent = `${pct}%`;
    dom.cleanProgressFill.style.transform = `scaleX(${(pct / 100).toFixed(4)})`;
    dom.cleanProgressBarRole.setAttribute('aria-valuenow', String(pct));
    dom.cleanLiveCleaned.textContent = cleaned.toLocaleString();
    dom.cleanLiveSkipped.textContent = skipped.toLocaleString();
    dom.cleanLiveReclaimed.textContent = formatBytes(reclaimed);
    dom.cleanLiveSpeed.textContent =
      speed >= 10
        ? `${Math.round(speed).toLocaleString()} ไฟล์/วินาที`
        : `${speed.toFixed(1)} ไฟล์/วินาที`;

    if (currentPath) {
      dom.cleanLivePath.textContent = currentPath;
      dom.cleanLivePath.title = currentPath;
    }
    if (p.phase === 'recycle_bin') {
      dom.cleanProgressHint.textContent = 'กำลังล้างถังขยะของระบบ Windows...';
    }
  }

  async function requestCancelClean() {
    if (!state.isCleaning || state.cleanWatchdog.abortRequested) return;
    state.cleanWatchdog.abortRequested = true;
    dom.btnCleanAbort.disabled = true;
    dom.btnCleanAbort.textContent = 'กำลังหยุดหลังไฟล์ปัจจุบัน...';
    dom.cleanProgressHint.textContent = 'ส่งคำสั่งหยุดอย่างปลอดภัยแล้ว กำลังรอให้ไฟล์ปัจจุบันจบ...';
    setHeartbeatState('is-stalled', 'กำลังหยุดตามคำขอ...');
    try {
      await invoke('cancel_clean');
    } catch (err) {
      showToast(`ไม่สามารถส่งคำสั่งยกเลิกได้: ${err}`, 'error');
    }
  }

  async function executeCleanAction() {
    const stats = getSelectionStats();
    if (stats.selectedCount === 0 || state.isCleaning) return;

    state.isCleaning = true;
    syncSelectionUI();

    // Immediately transition from confirm modal -> live progress modal
    closeModal(dom.modalConfirmClean);
    startCleanProgressModal(stats.selectedPaths.length || stats.selectedCount, state.cleanMode);

    let cleanResult = null;
    try {
      cleanResult = await invoke('clean_selected', {
        request: {
          paths: stats.selectedPaths,
          emptyRecycleBin: stats.emptyRecycleBin,
          mode: state.cleanMode,
        },
        categoriesTouched: stats.categoriesTouched,
      });
    } catch (err) {
      setHeartbeatState('is-error', 'เกิดข้อผิดพลาด');
      showToast(`ไม่สามารถทำความสะอาดได้: ${err}`, 'error');
    } finally {
      stopCleanWatchdog();
      state.isCleaning = false;
      closeModal(dom.modalCleanProgress);
      syncSelectionUI();
    }

    if (cleanResult) {
      showCleanResultModal(cleanResult);
      if (cleanResult.cancelled) {
        showToast(
          `หยุดการทำงานแล้ว — ลบไปแล้ว ${Number(cleanResult.cleanedCount || 0).toLocaleString()} รายการ (${formatBytes(cleanResult.reclaimedBytes)})`,
          'warn'
        );
      }
      await Promise.all([loadDrives(), loadHistory()]);
      await runSystemScan();
    }
  }

  function showCleanResultModal(res) {
    const wasCancelled = Boolean(res.cancelled);
    dom.modalResultBadge.className = `modal-badge ${wasCancelled ? 'badge-danger' : 'badge-safe'}`;
    dom.modalResultBadge.textContent = wasCancelled ? 'หยุดตามคำขอของผู้ใช้' : 'ดำเนินการเสร็จสิ้น';
    dom.modalResultTitle.textContent = wasCancelled
      ? 'หยุดการทำความสะอาดกลางคันเรียบร้อยแล้ว'
      : 'ทำความสะอาดเรียบร้อยแล้ว';
    dom.modalResultSub.textContent = wasCancelled
      ? `หยุดอย่างปลอดภัยแล้ว — เหลืออีก ${Number(res.remainingCount || 0).toLocaleString()} รายการที่ยังไม่ได้ลบ`
      : res.mode === 'permanent'
      ? 'ลบไฟล์ถาวรเรียบร้อยแล้ว และอัปเดตพื้นที่ว่างบนดิสก์แล้ว'
      : 'ย้ายไฟล์ลงถังขยะเรียบร้อยแล้ว (สามารถกู้คืนได้จาก Recycle Bin)';

    animateBytesCounter(dom.resultReclaimedBytes, 0, res.reclaimedBytes, 550);
    dom.resultCleanedCount.textContent = `${Number(res.cleanedCount || 0).toLocaleString()} รายการ`;
    dom.resultSkippedCount.textContent = `${(res.skippedLocked || []).length.toLocaleString()} รายการ`;
    dom.resultBlockedCount.textContent = `${(res.blockedProtected || []).length.toLocaleString()} รายการ`;
    dom.resultElapsedTime.textContent = formatDurationThai(res.elapsedMs);

    if (wasCancelled && Number(res.remainingCount) > 0) {
      dom.resultRemainingRow.hidden = false;
      dom.resultRemainingCount.textContent = `${Number(res.remainingCount).toLocaleString()} รายการ`;
    } else {
      dom.resultRemainingRow.hidden = true;
    }

    if (res.skippedLocked && res.skippedLocked.length > 0) {
      dom.resultSkippedListWrap.hidden = false;
      dom.resultSkippedListWrap.open = false;
      dom.resultSkippedSummary.textContent = `ดูรายการที่ถูกข้ามอย่างปลอดภัย (${res.skippedLocked.length.toLocaleString()} รายการ)`;
      dom.resultSkippedList.innerHTML = res.skippedLocked
        .slice(0, 100)
        .map((s) => `<li>${escapeHtml(s.path)} — ${escapeHtml(s.reason)}</li>`)
        .join('');
    } else {
      dom.resultSkippedListWrap.hidden = true;
      dom.resultSkippedList.innerHTML = '';
    }

    openModal(dom.modalCleanResult, dom.btnResultClose);
  }

  /* ------------------------------------------------------------------------
     Large Files Finder (NTFS Turbo + Live Progress + 4s Watchdog + Cancel)
     ------------------------------------------------------------------------ */
  function setAnalyzeHeartbeat(status, label) {
    dom.analyzeHeartbeatPill.classList.remove('is-healthy', 'is-stalled', 'is-error');
    dom.analyzeHeartbeatPill.classList.add(status);
    dom.analyzeHeartbeatLabel.textContent = label;
  }

  function startAnalyzeProgressPanel(targetPath) {
    const now = Date.now();
    state.analyzeWatchdog.startedAt = now;
    state.analyzeWatchdog.lastProgressAt = now;
    state.analyzeWatchdog.lastFiles = 0;
    state.analyzeWatchdog.lastFolders = 0;
    state.analyzeWatchdog.lastDir = targetPath;
    state.analyzeWatchdog.abortRequested = false;

    dom.largeProgressPanel.hidden = false;
    dom.largeResultsContainer.hidden = true;
    dom.analyzeLiveFiles.textContent = '0';
    dom.analyzeLiveFolders.textContent = '0';
    dom.analyzeLiveBytes.textContent = '0 B';
    dom.analyzeLiveSpeed.textContent = '0 ไฟล์/วินาที';
    dom.analyzeLiveTimer.textContent = '00:00';
    dom.analyzeLiveDir.textContent = targetPath;
    dom.analyzeLiveDir.title = targetPath;
    dom.analyzeStallBanner.hidden = true;
    dom.btnAnalyzeAbort.disabled = false;
    dom.btnAnalyzeAbort.textContent = 'หยุดวิเคราะห์';
    setAnalyzeHeartbeat('is-healthy', 'กำลังวิเคราะห์พื้นที่ด้วย NTFS Turbo');

    stopAnalyzeWatchdog();
    state.analyzeWatchdog.timerInterval = window.setInterval(() => {
      if (!state.isAnalyzingLarge) return;
      const elapsed = Date.now() - state.analyzeWatchdog.startedAt;
      dom.analyzeLiveTimer.textContent = formatClock(elapsed);

      const stallMs = Date.now() - state.analyzeWatchdog.lastProgressAt;
      if (stallMs >= 4000) {
        const waitSec = Math.floor(stallMs / 1000);
        setAnalyzeHeartbeat('is-stalled', `โฟลเดอร์นี้ใช้เวลานาน (${waitSec} วิ)`);
        dom.analyzeStallBanner.hidden = false;
        dom.analyzeStallTitle.textContent = `กำลังรอโฟลเดอร์นี้ตอบสนอง (อาจมีไฟล์จำนวนมากหรือแอนติไวรัสกำลังตรวจสอบ) — รอมาแล้ว ${waitSec} วินาที`;
        dom.analyzeStallDetail.textContent = state.analyzeWatchdog.lastDir || '-';
      }
    }, 500);
  }

  function stopAnalyzeWatchdog() {
    if (state.analyzeWatchdog.timerInterval !== null) {
      window.clearInterval(state.analyzeWatchdog.timerInterval);
      state.analyzeWatchdog.timerInterval = null;
    }
  }

  function handleAnalyzeProgressEvent(p) {
    if (!p || dom.largeProgressPanel.hidden) return;
    const files = Number(p.filesScanned) || 0;
    const folders = Number(p.foldersScanned) || 0;
    const bytes = Number(p.bytesScanned) || 0;
    const speed = Number(p.itemsPerSec) || 0;
    const dir = p.currentDir || '';

    if (
      files !== state.analyzeWatchdog.lastFiles ||
      folders !== state.analyzeWatchdog.lastFolders ||
      dir !== state.analyzeWatchdog.lastDir
    ) {
      state.analyzeWatchdog.lastProgressAt = Date.now();
      state.analyzeWatchdog.lastFiles = files;
      state.analyzeWatchdog.lastFolders = folders;
      state.analyzeWatchdog.lastDir = dir;
      if (!state.analyzeWatchdog.abortRequested) {
        setAnalyzeHeartbeat(
          'is-healthy',
          p.phase === 'sorting' ? 'กำลังจัดอันดับผลลัพธ์...' : 'กำลังวิเคราะห์พื้นที่ด้วย NTFS Turbo'
        );
      }
      dom.analyzeStallBanner.hidden = true;
    }

    dom.analyzeLiveFiles.textContent = files.toLocaleString();
    dom.analyzeLiveFolders.textContent = folders.toLocaleString();
    dom.analyzeLiveBytes.textContent = formatBytes(bytes);
    dom.analyzeLiveSpeed.textContent =
      speed >= 10
        ? `${Math.round(speed).toLocaleString()} ไฟล์/วินาที`
        : `${speed.toFixed(1)} ไฟล์/วินาที`;
    if (dir) {
      dom.analyzeLiveDir.textContent = dir;
      dom.analyzeLiveDir.title = dir;
    }
  }

  async function requestCancelAnalyze() {
    if (!state.isAnalyzingLarge || state.analyzeWatchdog.abortRequested) return;
    state.analyzeWatchdog.abortRequested = true;
    dom.btnAnalyzeAbort.disabled = true;
    dom.btnAnalyzeAbort.textContent = 'กำลังหยุดและสรุปผล...';
    setAnalyzeHeartbeat('is-stalled', 'กำลังหยุดและรวบรวมผลบางส่วน...');
    try {
      await invoke('cancel_analyze');
    } catch (err) {
      showToast(`ส่งคำสั่งหยุดไม่สำเร็จ: ${err}`, 'error');
    }
  }

  function setLargeTarget(path) {
    state.largeTarget = path;
    dom.largeTargetPath.textContent = path;
    let matchedStandard = false;
    if (dom.largeDriveTargets) {
      dom.largeDriveTargets.querySelectorAll('[data-large-target]').forEach((p) => {
        const active = p.dataset.largeTarget === path;
        if (active) matchedStandard = true;
        p.classList.toggle('is-active', active);
      });
    }
    const customBtn = $('btn-large-pick-custom');
    if (customBtn) {
      customBtn.classList.toggle('is-active', !matchedStandard);
    }
  }

  async function runLargeFilesAnalysis() {
    if (state.isAnalyzingLarge) return;
    state.isAnalyzingLarge = true;
    dom.btnAnalyzeLarge.disabled = true;
    dom.btnAnalyzeLargeText.textContent = 'กำลังวิเคราะห์...';
    dom.largeScanMeta.textContent = `กำลังสแกน ${state.largeTarget} แบบขนาน...`;
    startAnalyzeProgressPanel(state.largeTarget);

    try {
      const res = await invoke('analyze_large_files', {
        rootPath: state.largeTarget,
        topN: 35,
      });
      state.largeResult = res;
      const sec = Math.max(0.01, (Number(res.durationMs) || 0) / 1000);
      const speed = Math.round((Number(res.scannedFiles) || 0) / sec);
      dom.largeScanMeta.textContent = res.cancelled
        ? `หยุดกลางคัน — แสดงผลบางส่วนจาก ${res.scannedFiles.toLocaleString()} ไฟล์ (${formatBytes(res.totalBytesScanned)}) ใน ${sec.toFixed(2)} วินาที`
        : `วิเคราะห์ ${res.scannedFiles.toLocaleString()} ไฟล์ · ${res.scannedFolders.toLocaleString()} โฟลเดอร์ (${formatBytes(res.totalBytesScanned)}) เสร็จใน ${sec.toFixed(2)} วินาที (${speed.toLocaleString()} ไฟล์/วินาที)`;
      dom.btnExportLarge.hidden = false;
      renderLargeResults();
      if (res.cancelled) {
        showToast(`หยุดวิเคราะห์แล้ว — แสดงผลบางส่วนจาก ${res.scannedFiles.toLocaleString()} ไฟล์`, 'warn');
      }
    } catch (err) {
      setAnalyzeHeartbeat('is-error', 'เกิดข้อผิดพลาด');
      showToast(`ไม่สามารถวิเคราะห์พื้นที่ได้: ${err}`, 'error');
      dom.largeScanMeta.textContent = 'เกิดข้อผิดพลาดในการวิเคราะห์';
    } finally {
      stopAnalyzeWatchdog();
      state.isAnalyzingLarge = false;
      dom.largeProgressPanel.hidden = true;
      dom.largeResultsContainer.hidden = false;
      dom.btnAnalyzeLarge.disabled = false;
      dom.btnAnalyzeLargeText.textContent = 'เริ่มวิเคราะห์พื้นที่';
    }
  }

  /* ------------------------------------------------------------------------
     Copy / Export Report Generator (Markdown for AI / CSV / JSON)
     ------------------------------------------------------------------------ */
  const AI_REVIEW_PROMPT_TH =
    'ช่วยตรวจสอบรายการไฟล์ด้านล่างนี้ให้หน่อยว่าอันไหนลบได้อย่างปลอดภัย อันไหนไม่ควรลบ และควรจัดการอย่างไร';

  function csvEscape(val) {
    const s = String(val == null ? '' : val);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  function applyLimit(list, limitKey) {
    if (limitKey === 'all') return list;
    const n = parseInt(limitKey, 10) || 30;
    return list.slice(0, n);
  }

  function buildExportReportText() {
    const { source, format, limit, includeAiPrompt } = state.exportState;
    const nowStr = new Date().toLocaleString('th-TH');

    if (source === 'large' && state.largeResult) {
      const res = state.largeResult;
      const files = applyLimit(res.largestFiles || [], limit);
      const folders = applyLimit(res.largestFolders || [], limit);

      if (format === 'json') {
        return JSON.stringify(
          {
            generatedAt: nowStr,
            source: 'large_files_analyzer',
            drives: state.drives,
            rootPath: res.rootPath,
            scannedFiles: res.scannedFiles,
            scannedFolders: res.scannedFolders,
            totalBytesScanned: res.totalBytesScanned,
            cancelled: res.cancelled,
            largestFiles: files,
            largestFolders: folders,
          },
          null,
          2
        );
      }

      if (format === 'csv') {
        const lines = ['type,safety_level,name,size_bytes,size_human,modified_at,path'];
        for (const f of files) {
          lines.push(
            [
              'file',
              (f.advice && f.advice.level) || 'review',
              f.name,
              f.sizeBytes,
              formatBytes(f.sizeBytes),
              f.modifiedAt,
              f.path,
            ]
              .map(csvEscape)
              .join(',')
          );
        }
        for (const d of folders) {
          lines.push(
            [
              'folder',
              (d.advice && d.advice.level) || 'review',
              d.name,
              d.sizeBytes,
              formatBytes(d.sizeBytes),
              d.modifiedAt,
              d.path,
            ]
              .map(csvEscape)
              .join(',')
          );
        }
        return lines.join('\n');
      }

      // Markdown for AI
      const md = [];
      if (includeAiPrompt) {
        md.push(AI_REVIEW_PROMPT_TH, '');
      }
      md.push(`# รายงานวิเคราะห์ไฟล์และโฟลเดอร์ขนาดใหญ่ — CleanPulse`);
      md.push(`- **เวลาสร้างรายงาน:** ${nowStr}`);
      md.push(`- **เป้าหมายที่วิเคราะห์:** \`${res.rootPath}\`${res.cancelled ? ' (ผลบางส่วนจากการหยุดกลางคัน)' : ''}`);
      md.push(`- **จำนวนที่วิเคราะห์:** ${res.scannedFiles.toLocaleString()} ไฟล์ / ${res.scannedFolders.toLocaleString()} โฟลเดอร์ (รวม ${formatBytes(res.totalBytesScanned)})`);
      md.push('');
      md.push('## สถานะพื้นที่ดิสก์');
      for (const d of state.drives) {
        md.push(`- **ไดรฟ์ ${d.letter}** (${d.label}): ว่าง **${formatGB(d.freeBytes)}** / ทั้งหมด ${formatGB(d.totalBytes)} (ใช้งาน ${d.usedPercent}%)`);
      }
      md.push('');
      md.push(`## โฟลเดอร์ขนาดใหญ่ที่สุด (${folders.length} รายการ)`);
      if (!folders.length) {
        md.push('- ไม่พบโฟลเดอร์ขนาด ≥ 10 MB');
      } else {
        folders.forEach((f, i) => {
          const lvl = (f.advice && f.advice.level) || 'review';
          const lbl = (f.advice && f.advice.badgeLabel) || lvl;
          md.push(`${i + 1}. **[${lbl} / ${lvl}]** \`${f.path}\` — **${formatBytes(f.sizeBytes)}** (แก้ไข ${f.modifiedAt})`);
        });
      }
      md.push('');
      md.push(`## ไฟล์ขนาดใหญ่ที่สุด (${files.length} รายการ)`);
      if (!files.length) {
        md.push('- ไม่พบไฟล์ขนาด ≥ 5 MB');
      } else {
        files.forEach((f, i) => {
          const lvl = (f.advice && f.advice.level) || 'review';
          const lbl = (f.advice && f.advice.badgeLabel) || lvl;
          md.push(`${i + 1}. **[${lbl} / ${lvl}]** \`${f.path}\` — **${formatBytes(f.sizeBytes)}** (แก้ไข ${f.modifiedAt})`);
        });
      }
      return md.join('\n');
    }

    // System Scan Report
    const summary = state.scanSummary;
    if (!summary) return 'ยังไม่มีข้อมูลผลสแกน';

    const allItems = [];
    for (const cat of summary.categories) {
      for (const item of cat.items) {
        allItems.push({
          category: cat.title,
          categoryId: cat.id,
          safetyLevel: (item.advice && item.advice.level) || cat.safetyLevel || 'review',
          badgeLabel: (item.advice && item.advice.badgeLabel) || '',
          selected: Boolean(item.selected),
          name: item.name,
          sizeBytes: item.sizeBytes,
          modifiedAt: item.modifiedAt,
          path: item.path,
        });
      }
    }
    allItems.sort((a, b) => b.sizeBytes - a.sizeBytes);
    const slicedItems = applyLimit(allItems, limit);

    if (format === 'json') {
      return JSON.stringify(
        {
          generatedAt: nowStr,
          source: 'system_scan',
          drives: state.drives,
          scannedAt: summary.scannedAt,
          durationMs: summary.durationMs,
          totalReclaimableBytes: summary.totalReclaimableBytes,
          safeReclaimableBytes: summary.safeReclaimableBytes,
          rebuildableBytes: summary.rebuildableBytes,
          reviewBytes: summary.reviewBytes,
          whitelist: state.config.whitelist,
          categories: summary.categories.map((c) => ({
            id: c.id,
            title: c.title,
            safetyLevel: c.safetyLevel,
            totalBytes: c.totalBytes,
            itemCount: c.itemCount,
            skippedLocked: c.skippedLocked,
          })),
          items: slicedItems,
        },
        null,
        2
      );
    }

    if (format === 'csv') {
      const lines = ['selected,safety_level,category,name,size_bytes,size_human,modified_at,path'];
      for (const it of slicedItems) {
        lines.push(
          [
            it.selected ? 'yes' : 'no',
            it.safetyLevel,
            it.category,
            it.name,
            it.sizeBytes,
            formatBytes(it.sizeBytes),
            it.modifiedAt,
            it.path,
          ]
            .map(csvEscape)
            .join(',')
        );
      }
      return lines.join('\n');
    }

    // Markdown summary for AI
    const md = [];
    if (includeAiPrompt) {
      md.push(AI_REVIEW_PROMPT_TH, '');
    }
    md.push('# รายงานผลสแกนไฟล์ขยะและแคช — CleanPulse');
    md.push(`- **เวลาสแกน:** ${summary.scannedAt} (ใช้เวลา ${(summary.durationMs / 1000).toFixed(2)} วินาที)`);
    md.push(`- **พื้นที่เรียกคืนได้รวม:** **${formatBytes(summary.totalReclaimableBytes)}** (${summary.totalItems.toLocaleString()} รายการ · ข้ามที่ใช้งานอยู่ ${summary.totalSkippedLocked} ไฟล์)`);
    md.push(`  - ลบได้ทันที (Safe): ${formatBytes(summary.safeReclaimableBytes)}`);
    md.push(`  - ต้องโหลด/บิลด์ใหม่ (Rebuildable): ${formatBytes(summary.rebuildableBytes)}`);
    md.push(`  - ตรวจดูเองก่อนลบ (Review): ${formatBytes(summary.reviewBytes)}`);
    md.push('');
    md.push('## สถานะพื้นที่ดิสก์');
    for (const d of state.drives) {
      md.push(`- **ไดรฟ์ ${d.letter}** (${d.label}): ว่าง **${formatGB(d.freeBytes)}** / ทั้งหมด ${formatGB(d.totalBytes)} (ใช้งาน ${d.usedPercent}%)`);
    }
    md.push('');
    md.push('## สรุปตามหมวดหมู่');
    for (const cat of summary.categories) {
      const lbl = (cat.advice && cat.advice.badgeLabel) || cat.safetyLevel;
      md.push(`- **${cat.title}** [${lbl} / ${cat.safetyLevel}]: **${formatBytes(cat.totalBytes)}** (${cat.itemCount.toLocaleString()} รายการ)`);
    }
    md.push('');
    md.push(`## รายการขนาดใหญ่ที่สุด (${slicedItems.length} จาก ${allItems.length.toLocaleString()} รายการ)`);
    slicedItems.forEach((it, i) => {
      const mark = it.selected ? '☑' : '☐';
      md.push(`${i + 1}. ${mark} **[${it.badgeLabel || it.safetyLevel} / ${it.safetyLevel}]** \`${it.path}\` — **${formatBytes(it.sizeBytes)}** (แก้ไข ${it.modifiedAt})`);
    });
    if (state.config.whitelist.length > 0) {
      md.push('');
      md.push('## Whitelist ที่ได้รับการคุ้มครอง (Protected)');
      for (const w of state.config.whitelist) {
        md.push(`- \`${w}\``);
      }
    }
    return md.join('\n');
  }

  function refreshExportPreview() {
    const text = buildExportReportText();
    dom.exportPreviewTextarea.value = text;
    const lines = text ? text.split('\n').length : 0;
    dom.exportMetaStats.textContent = `${lines.toLocaleString()} บรรทัด · ${text.length.toLocaleString()} ตัวอักษร`;
    dom.exportAiPromptWrap.hidden = state.exportState.format !== 'markdown';

    const extLabel =
      state.exportState.format === 'markdown'
        ? '.md'
        : state.exportState.format === 'csv'
        ? '.csv'
        : '.json';
    dom.btnExportSave.textContent = `บันทึกเป็นไฟล์ (${extLabel})`;
  }

  function openExportModal(source) {
    state.exportState.source = source === 'large' ? 'large' : 'scan';
    dom.exportSourceBadge.textContent =
      state.exportState.source === 'large' ? 'รายงานวิเคราะห์ไฟล์ขนาดใหญ่' : 'รายงานผลสแกนระบบ';
    dom.selectExportLimit.value = state.exportState.limit;
    dom.checkboxExportAiPrompt.checked = state.exportState.includeAiPrompt;
    dom.exportFormatTabs.querySelectorAll('[data-export-format]').forEach((t) => {
      const active = t.dataset.exportFormat === state.exportState.format;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', String(active));
    });
    refreshExportPreview();
    openModal(dom.modalExportReport, dom.btnExportCopy);
  }

  async function copyExportToClipboard() {
    const text = dom.exportPreviewTextarea.value;
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
      } else {
        dom.exportPreviewTextarea.focus();
        dom.exportPreviewTextarea.select();
        document.execCommand('copy');
      }
      showToast('คัดลอกรายงานลงคลิปบอร์ดเรียบร้อยแล้ว — พร้อมวางส่งให้ AI ตรวจ!');
    } catch {
      try {
        dom.exportPreviewTextarea.focus();
        dom.exportPreviewTextarea.select();
        document.execCommand('copy');
        showToast('คัดลอกรายงานลงคลิปบอร์ดเรียบร้อยแล้ว');
      } catch (err) {
        showToast(`คัดลอกไม่สำเร็จ: ${err}`, 'error');
      }
    }
  }

  async function saveExportToFile() {
    const text = dom.exportPreviewTextarea.value;
    if (!text) return;
    const ext =
      state.exportState.format === 'markdown'
        ? 'md'
        : state.exportState.format === 'csv'
        ? 'csv'
        : 'json';
    const prefix = state.exportState.source === 'large' ? 'cleanpulse-large-files' : 'cleanpulse-scan-report';
    const stamp = new Date().toISOString().slice(0, 10);
    const defaultName = `${prefix}-${stamp}.${ext}`;
    try {
      const savedPath = await invoke('save_report_file', {
        defaultName,
        extension: ext,
        content: text,
      });
      if (savedPath) {
        showToast(`บันทึกรายงานเรียบร้อยแล้ว: ${savedPath}`);
      }
    } catch (err) {
      showToast(`บันทึกไฟล์ไม่สำเร็จ: ${err}`, 'error');
    }
  }

  function renderLargeResults() {
    if (!state.largeResult) return;
    const rawList =
      state.largeTab === 'folders'
        ? state.largeResult.largestFolders
        : state.largeResult.largestFiles;

    const list = (rawList || []).filter((entry) => {
      if (state.largeVerdictFilter === 'all') return true;
      return entry.advice && entry.advice.level === state.largeVerdictFilter;
    });

    if (!list.length) {
      dom.largeResultsContainer.innerHTML = `
        <div class="empty-state-compact">
          <p>ไม่พบ${state.largeTab === 'folders' ? 'โฟลเดอร์ขนาดใหญ่ (≥ 10 MB)' : 'ไฟล์ขนาดใหญ่ (≥ 5 MB)'} ตามเงื่อนไขที่กรองใน ${escapeHtml(state.largeResult.rootPath)}</p>
        </div>
      `;
      return;
    }

    const maxBytes = Math.max(1, list[0].sizeBytes);
    dom.largeResultsContainer.innerHTML = list
      .map((entry, idx) => {
        const ratio = Math.max(0.03, entry.sizeBytes / maxBytes);
        const level = (entry.advice && entry.advice.level) || 'review';
        const whyText = level === 'protected' ? 'ทำไมห้ามลบ?' : 'ทำไมถึงลบได้?';

        return `
          <div class="large-entry-row">
            <span class="large-rank tabular-nums">#${idx + 1}</span>
            <div class="large-entry-main">
              <div class="large-entry-head">
                <span class="large-entry-name" title="${escapeHtml(entry.name)}">${escapeHtml(entry.name)}</span>
                ${renderVerdictBadge(entry.advice || level)}
                <span class="note-tag">${escapeHtml(entry.extension)}</span>
                <span class="cat-meta tabular-nums">${escapeHtml(entry.modifiedAt)}</span>
              </div>
              <span class="path-text" title="${escapeHtml(entry.path)}">${escapeHtml(entry.path)}</span>
              <div class="large-bar-track" aria-hidden="true">
                <div class="large-bar-fill" style="transform: scaleX(${ratio.toFixed(4)})"></div>
              </div>
            </div>
            <div class="large-size-col tabular-nums">${formatBytes(entry.sizeBytes)}</div>
            <div class="large-entry-actions">
              <button class="btn-why" data-why-large="${idx}" type="button">${whyText}</button>
              <button class="btn-secondary btn-sm" data-open-path="${escapeHtml(entry.path)}" type="button">
                เปิดใน Explorer
              </button>
            </div>
          </div>
        `;
      })
      .join('');
  }

  /* ------------------------------------------------------------------------
     Settings, Whitelist & History
     ------------------------------------------------------------------------ */
  async function loadConfig() {
    try {
      const cfg = await invoke('get_config');
      state.config = Object.assign(state.config, cfg || {});
      applyTheme(state.config.theme);
      applyCleanMode(state.config.defaultCleanMode);
      renderSettingsUI();
      renderDashboardRecommendations();

      if (!state.config.firstRunGuideSeen) {
        openModal(dom.modalGuide, dom.btnGuideConfirm);
      }
    } catch (err) {
      showToast(`ไม่สามารถโหลดการตั้งค่าได้: ${err}`, 'error');
    }
  }

  async function persistConfig(silent = false) {
    try {
      const saved = await invoke('save_config', { cfg: state.config });
      state.config = saved;
      renderSettingsUI();
      renderDashboardRecommendations();
      applyWhitelistToLoadedResults();
      if (!silent) {
        showToast('บันทึกการตั้งค่าเรียบร้อยแล้ว');
      }
    } catch (err) {
      showToast(`บันทึกการตั้งค่าไม่สำเร็จ: ${err}`, 'error');
    }
  }

  function renderSettingsUI() {
    const wlCount = state.config.whitelist.length;
    dom.sidebarWhitelistCount.textContent = `Whitelist คุ้มครอง ${wlCount} เส้นทาง`;
    dom.prefCleanMode.value = state.config.defaultCleanMode || 'recycle_bin';
    dom.prefDownloadsDays.value = String(state.config.downloadsOlderDays || 30);
    dom.prefMinimizeTray.checked = Boolean(state.config.minimizeToTray);
    dom.prefThemeSelect.value = state.config.theme || 'dark';
    renderWhitelistPresetChips();

    if (!wlCount) {
      dom.whitelistList.innerHTML =
        '<li class="path-list-empty">ยังไม่มีรายการ Whitelist — เพิ่มโฟลเดอร์งานสำคัญเพื่อล็อกป้องกันการลบ</li>';
    } else {
      dom.whitelistList.innerHTML = state.config.whitelist
        .map(
          (p, idx) => `
          <li class="path-list-item">
            <span class="mono-path" title="${escapeHtml(p)}">${escapeHtml(p)}</span>
            <button class="btn-ghost btn-sm text-rose" data-remove-whitelist="${idx}" type="button">ลบออก</button>
          </li>`
        )
        .join('');
    }

    if (!state.config.devProjectRoots.length) {
      dom.devrootList.innerHTML =
        '<li class="path-list-empty">ยังไม่ได้กำหนดโฟลเดอร์โปรเจกต์ Dev (ไม่บังคับ)</li>';
    } else {
      dom.devrootList.innerHTML = state.config.devProjectRoots
        .map(
          (p, idx) => `
          <li class="path-list-item">
            <span class="mono-path" title="${escapeHtml(p)}">${escapeHtml(p)}</span>
            <button class="btn-ghost btn-sm text-rose" data-remove-devroot="${idx}" type="button">ลบออก</button>
          </li>`
        )
        .join('');
    }
  }

  async function addWhitelistPath(rawPath) {
    const clean = String(rawPath || '').trim();
    if (!clean) return false;
    const exists = state.config.whitelist.some((w) => w.toLowerCase() === clean.toLowerCase());
    if (exists) {
      showToast('เส้นทางนี้อยู่ใน Whitelist แล้ว', 'warn');
      return false;
    }
    state.config.whitelist.push(clean);
    dom.inputWhitelistPath.value = '';
    await persistConfig();
    return true;
  }

  function addDevRootPath(rawPath) {
    const clean = String(rawPath || '').trim();
    if (!clean) return;
    const exists = state.config.devProjectRoots.some((w) => w.toLowerCase() === clean.toLowerCase());
    if (exists) {
      showToast('โฟลเดอร์โปรเจกต์นี้ถูกเพิ่มไว้แล้ว', 'warn');
      return;
    }
    state.config.devProjectRoots.push(clean);
    dom.inputDevrootPath.value = '';
    persistConfig();
  }

  async function loadHistory() {
    try {
      const list = await invoke('get_history');
      state.history = Array.isArray(list) ? list : [];
      renderHistory();
    } catch (err) {
      showToast(`ไม่สามารถโหลดประวัติได้: ${err}`, 'error');
    }
  }

  function renderHistory() {
    if (!state.history.length) {
      dom.historyList.innerHTML =
        '<div class="empty-state-compact"><p>ยังไม่มีประวัติการทำความสะอาด</p></div>';
      dom.btnClearHistory.disabled = true;
      return;
    }

    dom.btnClearHistory.disabled = false;
    dom.historyList.innerHTML = state.history
      .map((entry) => {
        const modeLabel = entry.mode === 'permanent' ? 'ลบถาวร' : 'ย้ายลงถังขยะ';
        const modeClass = entry.mode === 'permanent' ? 'level-review' : 'level-safe';
        const skippedText =
          entry.skippedLockedCount > 0 ? ` · ข้ามที่ใช้งาน ${entry.skippedLockedCount}` : '';
        return `
          <div class="history-item">
            <div class="history-meta">
              <span class="history-date tabular-nums">${escapeHtml(entry.timestamp)}</span>
              <span class="history-sub">ทำความสะอาด ${Number(entry.cleanedCount || 0).toLocaleString()} รายการ${skippedText}</span>
            </div>
            <div class="history-right">
              <span class="history-size tabular-nums">+${formatBytes(entry.reclaimedBytes)}</span>
              <span class="verdict-badge ${modeClass}">${modeLabel}</span>
            </div>
          </div>
        `;
      })
      .join('');
  }

  async function dismissGuideModal() {
    closeModal(dom.modalGuide);
    if (!state.config.firstRunGuideSeen) {
      state.config.firstRunGuideSeen = true;
      await persistConfig(true);
    }
  }

  /* ------------------------------------------------------------------------
     Event Listeners Wiring
     ------------------------------------------------------------------------ */
  function bindEvents() {
    document.addEventListener('keydown', handleGlobalModalKeydown);

    // Navigation
    dom.navItems.forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.nav));
    });

    // Theme Toggle
    dom.btnThemeToggle.addEventListener('click', () => {
      applyTheme(state.config.theme === 'dark' ? 'light' : 'dark');
      persistConfig(true);
    });

    dom.btnOpenGuide.addEventListener('click', () => {
      openModal(dom.modalGuide, dom.btnGuideConfirm);
    });

    dom.btnAdvisorOpenCheatsheet.addEventListener('click', () => {
      openModal(dom.modalGuide, dom.btnGuideConfirm);
    });

    dom.sidebarSafetyCard.addEventListener('click', () => switchView('settings'));

    // Dashboard Smart Advisor action delegation
    dom.dashboardAdvisorList.addEventListener('click', (e) => {
      const wlBtn = e.target.closest('[data-rec-whitelist]');
      if (wlBtn) {
        addWhitelistPath(wlBtn.dataset.recWhitelist);
        return;
      }
      const actBtn = e.target.closest('[data-rec-action]');
      if (!actBtn) return;
      switch (actBtn.dataset.recAction) {
        case 'start-scan':
          runSystemScan();
          break;
        case 'select-safe':
          selectSafeOnlyItems();
          break;
        case 'review-safe':
          state.reviewFilterCat = 'all';
          renderReviewChips();
          setReviewVerdictFilter('safe');
          switchView('review');
          break;
        case 'inspect-downloads':
          state.reviewFilterCat = 'downloads_old';
          renderReviewChips();
          setReviewVerdictFilter('all');
          switchView('review');
          break;
        case 'inspect-rebuildable':
          state.reviewFilterCat = 'dev_project_artifacts';
          renderReviewChips();
          setReviewVerdictFilter('rebuildable');
          switchView('review');
          break;
        case 'analyze-c':
          setLargeTarget('C:\\');
          switchView('large-files');
          runLargeFilesAnalysis();
          break;
        case 'pick-whitelist':
          invoke('pick_folder', { title: 'เลือกโฟลเดอร์สำคัญเพื่อเพิ่มใน Whitelist (ห้ามลบ)' })
            .then((picked) => {
              if (picked) addWhitelistPath(picked);
            })
            .catch((err) => showToast(`เปิดหน้าต่างเลือกโฟลเดอร์ไม่สำเร็จ: ${err}`, 'error'));
          break;
        case 'open-settings':
          switchView('settings');
          break;
        default:
          break;
      }
    });

    // Dashboard actions
    dom.btnRefreshDrives.addEventListener('click', () => {
      loadDrives();
      showToast('อัปเดตข้อมูลพื้นที่ไดรฟ์แล้ว');
    });

    dom.btnScanNow.addEventListener('click', runSystemScan);
    dom.btnReviewRescan.addEventListener('click', runSystemScan);

    dom.btnSelectSafeOnly.addEventListener('click', selectSafeOnlyItems);

    dom.btnUnselectAllDash.addEventListener('click', () => {
      if (!state.scanSummary) return;
      for (const cat of state.scanSummary.categories) {
        for (const item of cat.items) {
          item.selected = false;
        }
      }
      renderCategories();
      renderReviewTable();
      syncSelectionUI();
    });

    // Category Grid delegation
    dom.categoriesGrid.addEventListener('change', (e) => {
      const toggle = e.target.closest('[data-cat-toggle]');
      if (!toggle || !state.scanSummary) return;
      const catId = toggle.dataset.catToggle;
      const checked = toggle.checked;
      const cat = state.scanSummary.categories.find((c) => c.id === catId);
      if (cat) {
        cat.items.forEach((i) => {
          if (!i.advice || i.advice.level !== 'protected') {
            i.selected = checked;
          }
        });
        renderCategories();
        renderReviewTable();
        syncSelectionUI();
      }
    });

    dom.categoriesGrid.addEventListener('click', (e) => {
      const whyBtn = e.target.closest('[data-why-cat]');
      if (whyBtn && state.scanSummary) {
        const cat = state.scanSummary.categories.find((c) => c.id === whyBtn.dataset.whyCat);
        if (cat) {
          openAdvisorModal({
            title: cat.title,
            path: cat.subtitle,
            realPath: null,
            sizeBytes: cat.totalBytes,
            advice: cat.advice,
            canOpenExplorer: false,
          });
        }
        return;
      }

      const inspectBtn = e.target.closest('[data-inspect-cat]');
      if (!inspectBtn) return;
      state.reviewFilterCat = inspectBtn.dataset.inspectCat;
      renderReviewChips();
      setReviewVerdictFilter('all');
      switchView('review');
    });

    // Review verdict chips
    dom.reviewVerdictChips.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-verdict-filter]');
      if (!chip) return;
      setReviewVerdictFilter(chip.dataset.verdictFilter);
    });

    // Review category chips
    dom.reviewCategoryChips.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-filter-cat]');
      if (!chip) return;
      state.reviewFilterCat = chip.dataset.filterCat;
      state.reviewPageSize = 500;
      renderReviewChips();
      renderReviewTable();
    });

    dom.reviewSearchInput.addEventListener('input', (e) => {
      const val = e.target.value;
      if (state.searchDebounceTimer !== null) {
        window.clearTimeout(state.searchDebounceTimer);
      }
      state.searchDebounceTimer = window.setTimeout(() => {
        state.reviewSearch = val;
        state.reviewPageSize = 500;
        renderReviewTable();
      }, 120);
    });

    dom.reviewSortSelect.addEventListener('change', (e) => {
      state.reviewSort = e.target.value;
      renderReviewTable();
    });

    dom.btnReviewLoadMore.addEventListener('click', () => {
      state.reviewPageSize += 500;
      renderReviewTable();
    });

    dom.btnReviewSelectVisible.addEventListener('click', () => {
      getFilteredReviewItems().forEach(({ item, isProtectedSummary }) => {
        if (isProtectedSummary) return;
        if (item.advice && item.advice.level === 'protected') return;
        item.selected = true;
      });
      renderCategories();
      renderReviewTable();
      syncSelectionUI();
    });

    dom.btnReviewUnselectVisible.addEventListener('click', () => {
      getFilteredReviewItems().forEach(({ item, isProtectedSummary }) => {
        if (isProtectedSummary) return;
        item.selected = false;
      });
      renderCategories();
      renderReviewTable();
      syncSelectionUI();
    });

    dom.reviewTableBody.addEventListener('change', (e) => {
      const cb = e.target.closest('[data-item-toggle]');
      if (!cb || !state.scanSummary) return;
      const itemId = cb.dataset.itemToggle;
      for (const cat of state.scanSummary.categories) {
        const found = cat.items.find((i) => i.id === itemId);
        if (found) {
          if (found.advice && found.advice.level === 'protected') {
            cb.checked = false;
            return;
          }
          found.selected = cb.checked;
          break;
        }
      }
      renderCategories();
      syncSelectionUI();
    });

    dom.reviewTableBody.addEventListener('click', (e) => {
      const whyBtn = e.target.closest('[data-why-item]');
      if (!whyBtn || !state.scanSummary) return;
      const id = whyBtn.dataset.whyItem;

      // Search scanned items first
      for (const cat of state.scanSummary.categories) {
        const found = cat.items.find((i) => i.id === id);
        if (found) {
          openAdvisorModal({
            title: found.name,
            path: found.path,
            realPath: cat.isRecycleBin ? null : found.path,
            sizeBytes: found.sizeBytes,
            advice: found.advice || cat.advice,
            canOpenExplorer: !cat.isRecycleBin,
          });
          return;
        }
      }

      // Search protected summary items
      const prot = (state.scanSummary.protectedItems || []).find((p) => p.id === id);
      if (prot) {
        openAdvisorModal({
          title: prot.name,
          path: prot.path,
          realPath: null,
          sizeBytes: null,
          advice: prot.advice,
          canOpenExplorer: false,
        });
      }
    });

    // Large Files Finder (delegated to support 1 or multiple drives dynamically)
    dom.largeDriveTargets.addEventListener('click', async (e) => {
      const targetPill = e.target.closest('[data-large-target]');
      if (targetPill) {
        setLargeTarget(targetPill.dataset.largeTarget);
        return;
      }
      if (e.target.closest('#btn-large-pick-custom')) {
        try {
          const picked = await invoke('pick_folder', { title: 'เลือกโฟลเดอร์สำหรับวิเคราะห์ขนาดไฟล์' });
          if (picked) setLargeTarget(picked);
        } catch (err) {
          showToast(`เลือกโฟลเดอร์ไม่สำเร็จ: ${err}`, 'error');
        }
      }
    });

    dom.btnAnalyzeLarge.addEventListener('click', runLargeFilesAnalysis);
    dom.btnAnalyzeAbort.addEventListener('click', requestCancelAnalyze);

    // Export / Copy Report triggers & modal events
    dom.btnExportScanDash.addEventListener('click', () => openExportModal('scan'));
    dom.btnExportScanReview.addEventListener('click', () => openExportModal('scan'));
    dom.btnExportLarge.addEventListener('click', () => openExportModal('large'));

    dom.exportFormatTabs.addEventListener('click', (e) => {
      const tab = e.target.closest('[data-export-format]');
      if (!tab) return;
      state.exportState.format = tab.dataset.exportFormat;
      dom.exportFormatTabs.querySelectorAll('[data-export-format]').forEach((t) => {
        const active = t.dataset.exportFormat === state.exportState.format;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', String(active));
      });
      refreshExportPreview();
    });

    dom.selectExportLimit.addEventListener('change', (e) => {
      state.exportState.limit = e.target.value;
      refreshExportPreview();
    });

    dom.checkboxExportAiPrompt.addEventListener('change', (e) => {
      state.exportState.includeAiPrompt = Boolean(e.target.checked);
      refreshExportPreview();
    });

    dom.btnExportCopy.addEventListener('click', copyExportToClipboard);
    dom.btnExportSave.addEventListener('click', saveExportToFile);
    dom.btnExportClose.addEventListener('click', () => closeModal(dom.modalExportReport));

    dom.largeTabs.forEach((tab) => {
      tab.addEventListener('click', () => {
        state.largeTab = tab.dataset.largeTab;
        dom.largeTabs.forEach((t) => {
          const active = t.dataset.largeTab === state.largeTab;
          t.classList.toggle('is-active', active);
          t.setAttribute('aria-selected', String(active));
        });
        renderLargeResults();
      });
    });

    dom.largeVerdictChips.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-large-verdict]');
      if (!chip) return;
      state.largeVerdictFilter = chip.dataset.largeVerdict;
      dom.largeVerdictChips.querySelectorAll('[data-large-verdict]').forEach((c) => {
        c.classList.toggle('is-active', c.dataset.largeVerdict === state.largeVerdictFilter);
      });
      renderLargeResults();
    });

    dom.largeResultsContainer.addEventListener('click', (e) => {
      const whyBtn = e.target.closest('[data-why-large]');
      if (!whyBtn || !state.largeResult) return;
      const idx = Number(whyBtn.dataset.whyLarge);
      const rawList =
        state.largeTab === 'folders'
          ? state.largeResult.largestFolders
          : state.largeResult.largestFiles;
      const filtered = (rawList || []).filter((entry) =>
        state.largeVerdictFilter === 'all' ? true : entry.advice && entry.advice.level === state.largeVerdictFilter
      );
      const entry = filtered[idx];
      if (!entry) return;
      openAdvisorModal({
        title: entry.name,
        path: entry.path,
        realPath: entry.path,
        sizeBytes: entry.sizeBytes,
        advice: entry.advice,
        canOpenExplorer: true,
      });
    });

    // Advisor Modal Actions
    dom.btnAdvisorClose.addEventListener('click', () => closeModal(dom.modalAdvisor));
    dom.btnAdvisorWhitelist.addEventListener('click', async () => {
      if (!state.advisorContext || !state.advisorContext.realPath) return;
      const added = await addWhitelistPath(state.advisorContext.realPath);
      if (added) {
        closeModal(dom.modalAdvisor);
      }
    });
    dom.btnAdvisorExplorer.addEventListener('click', async () => {
      if (!state.advisorContext || !state.advisorContext.realPath) return;
      try {
        await invoke('open_in_explorer', { path: state.advisorContext.realPath });
      } catch (err) {
        showToast(`เปิด File Explorer ไม่สำเร็จ: ${err}`, 'error');
      }
    });

    // Open in Explorer delegation (Review + Large Files)
    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-open-path]');
      if (!btn) return;
      const targetPath = btn.dataset.openPath;
      try {
        await invoke('open_in_explorer', { path: targetPath });
      } catch (err) {
        showToast(`เปิด File Explorer ไม่สำเร็จ: ${err}`, 'error');
      }
    });

    // Settings: Whitelist
    dom.btnWhitelistAdd.addEventListener('click', () => addWhitelistPath(dom.inputWhitelistPath.value));
    dom.inputWhitelistPath.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') addWhitelistPath(dom.inputWhitelistPath.value);
    });
    dom.btnWhitelistBrowse.addEventListener('click', async () => {
      try {
        const picked = await invoke('pick_folder', { title: 'เลือกโฟลเดอร์เพื่อเพิ่มใน Whitelist (ห้ามลบ)' });
        if (picked) addWhitelistPath(picked);
      } catch (err) {
        showToast(`เปิดหน้าต่างเลือกโฟลเดอร์ไม่สำเร็จ: ${err}`, 'error');
      }
    });
    dom.settingsWhitelistPresets.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-whitelist-preset]');
      if (!chip) return;
      addWhitelistPath(chip.dataset.whitelistPreset);
    });
    dom.whitelistList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove-whitelist]');
      if (!btn) return;
      const idx = Number(btn.dataset.removeWhitelist);
      state.config.whitelist.splice(idx, 1);
      persistConfig();
    });

    // Settings: Dev Project Roots
    dom.btnDevrootAdd.addEventListener('click', () => addDevRootPath(dom.inputDevrootPath.value));
    dom.inputDevrootPath.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') addDevRootPath(dom.inputDevrootPath.value);
    });
    dom.btnDevrootBrowse.addEventListener('click', async () => {
      try {
        const picked = await invoke('pick_folder', { title: 'เลือกโฟลเดอร์แม่ของโปรเจกต์ Dev' });
        if (picked) addDevRootPath(picked);
      } catch (err) {
        showToast(`เปิดหน้าต่างเลือกโฟลเดอร์ไม่สำเร็จ: ${err}`, 'error');
      }
    });
    dom.devrootList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove-devroot]');
      if (!btn) return;
      const idx = Number(btn.dataset.removeDevroot);
      state.config.devProjectRoots.splice(idx, 1);
      persistConfig();
    });

    // Settings: General preferences
    dom.prefCleanMode.addEventListener('change', (e) => {
      state.config.defaultCleanMode = e.target.value;
      applyCleanMode(e.target.value);
      persistConfig();
    });

    dom.prefDownloadsDays.addEventListener('change', (e) => {
      const days = Math.max(1, Math.min(365, parseInt(e.target.value, 10) || 30));
      state.config.downloadsOlderDays = days;
      e.target.value = String(days);
      persistConfig();
    });

    dom.prefMinimizeTray.addEventListener('change', (e) => {
      state.config.minimizeToTray = Boolean(e.target.checked);
      persistConfig();
    });

    dom.prefThemeSelect.addEventListener('change', (e) => {
      applyTheme(e.target.value);
      persistConfig(true);
    });

    // History clear modal
    dom.btnClearHistory.addEventListener('click', () => {
      openModal(dom.modalClearHistory, dom.btnClearHistCancel);
    });
    dom.btnClearHistCancel.addEventListener('click', () => closeModal(dom.modalClearHistory));
    dom.btnClearHistConfirm.addEventListener('click', async () => {
      try {
        await invoke('clear_history');
        state.history = [];
        renderHistory();
        closeModal(dom.modalClearHistory);
        showToast('ล้างประวัติการทำความสะอาดแล้ว');
      } catch (err) {
        showToast(`ล้างประวัติไม่สำเร็จ: ${err}`, 'error');
      }
    });

    // Action Dock mode switch & Clean Trigger
    dom.modeButtons.forEach((btn) => {
      btn.addEventListener('click', () => applyCleanMode(btn.dataset.cleanMode));
    });
    dom.btnCleanExecute.addEventListener('click', openCleanConfirmModal);

    // Clean Confirm Modal
    dom.checkboxPermanentAck.addEventListener('change', (e) => {
      if (state.cleanMode === 'permanent') {
        dom.btnCleanConfirm.disabled = !e.target.checked;
      }
    });
    dom.btnCleanCancel.addEventListener('click', () => {
      if (!state.isCleaning) closeModal(dom.modalConfirmClean);
    });
    dom.btnCleanConfirm.addEventListener('click', executeCleanAction);
    dom.btnCleanAbort.addEventListener('click', requestCancelClean);

    // Result Modal
    dom.btnResultClose.addEventListener('click', () => closeModal(dom.modalCleanResult));

    // Guide Modal
    dom.btnGuideSkip.addEventListener('click', dismissGuideModal);
    dom.btnGuideConfirm.addEventListener('click', dismissGuideModal);

    // Backdrop click to dismiss safe modals
    [dom.modalGuide, dom.modalAdvisor, dom.modalExportReport, dom.modalConfirmClean, dom.modalCleanResult, dom.modalClearHistory].forEach(
      (backdrop) => {
        backdrop.addEventListener('click', (e) => {
          if (e.target !== backdrop) return;
          if (backdrop === dom.modalGuide) {
            dismissGuideModal();
          } else if (backdrop === dom.modalConfirmClean && state.isCleaning) {
            return;
          } else {
            closeModal(backdrop);
          }
        });
      }
    );
  }

  /* ------------------------------------------------------------------------
     Tauri Event Listeners (Live Scan Progress & Tray Quick Scan)
     ------------------------------------------------------------------------ */
  async function attachTauriListeners() {
    if (!tauriEvent || typeof tauriEvent.listen !== 'function') return;

    try {
      await tauriEvent.listen('scan-progress', (event) => {
        const p = event.payload || {};
        const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
        dom.scanProgressWrap.hidden = false;
        dom.scanProgressMsg.textContent = p.message || 'กำลังสแกน...';
        dom.scanProgressPct.textContent = `${pct}%`;
        dom.scanProgressFill.style.transform = `scaleX(${(pct / 100).toFixed(4)})`;
        dom.scanProgressBarRole.setAttribute('aria-valuenow', String(pct));
      });

      await tauriEvent.listen('clean-progress', (event) => {
        handleCleanProgressEvent(event.payload);
      });

      await tauriEvent.listen('analyze-progress', (event) => {
        handleAnalyzeProgressEvent(event.payload);
      });

      await tauriEvent.listen('tray-quick-scan', () => {
        switchView('dashboard');
        runSystemScan();
      });
    } catch (err) {
      console.error('Failed to attach Tauri events:', err);
    }
  }

  /* ------------------------------------------------------------------------
     Bootstrap
     ------------------------------------------------------------------------ */
  async function init() {
    bindEvents();
    await attachTauriListeners();
    await Promise.all([loadConfig(), loadDrives(), loadUserFolderPresets(), loadHistory()]);
  }

  document.addEventListener('DOMContentLoaded', init);
})();
