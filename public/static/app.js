/* ==========================================================================
   NSM Recovery Hub v2.5.1 — Strict CSP Frontend Controller
   ========================================================================== */
(() => {
  'use strict';

  let deferredInstallPrompt = null;
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    const dismissed = localStorage.getItem('nsm_pwa_dismissed') === '1';
    if (!dismissed && !isStandalone()) {
      document.getElementById('pwaInstallBanner')?.classList.remove('hidden');
    }
    document.getElementById('btnTriggerNativeInstall')?.classList.remove('hidden');
  });

  function isStandalone() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }

  function getKstDateString(d = new Date()) {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Asia/Seoul',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(d);
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(b) {
    const n = Number(b || 0);
    if (!n || n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const idx = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return `${(n / Math.pow(1024, idx)).toFixed(idx >= 2 ? 2 : 0)} ${units[idx]}`;
  }

  const CLIENT_VERSION = document.querySelector('meta[name="app-version"]')?.getAttribute('content') || '2.5.1';
  const PAGE_SIZE = 100;
  const $ = (id) => document.getElementById(id);

  const state = {
    token: localStorage.getItem('nsm_auth_token') || '',
    theme: localStorage.getItem('nsm_theme') || 'dark',
    topbarCollapsed: localStorage.getItem('nsm_topbar_collapsed') === '1',
    isFullscreen: false,
    pollTimer: null,
    lastKstDate: getKstDateString(),
    nasScan: null,
    nasPendingScanId: null,
    nasFilterCat: 'all',
    nasRecFilter: 'all',
    nasSearch: '',
    nasPage: 1,
    nasSelectedSet: new Set(),
    gdriveScan: null,
    gdrivePendingScanId: null,
    gdriveFilterCat: 'all',
    gdriveRecFilter: 'all',
    gdriveSearch: '',
    gdrivePage: 1,
    gdriveSelectedSet: new Set(),
    gdriveFolderId: 'root',
    gdriveFolderLabel: '전체 드라이브 (.nsm 검색)',
    gdriveFolderStack: [],
    activeModalJobId: null,
    activeModalStatus: 'all',
    activeModalJob: null,
    activeModalItems: [],
    activeModalSearch: '',
    jobModalMaximized: localStorage.getItem('nsm_job_modal_max') === '1',
    jobModalCustomCols: null,
    lastActiveJobId: null,
    lastActiveJobStatus: null,
    currentActiveJobId: null,
    currentActiveJobSource: null,
    cancellingJobIds: new Set(),
    pollIntervalMs: 6000,
  };

  function showToast(msg, ms = 3000) {
    const box = $('toastContainer');
    if (!box) return;
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), ms);
  }

  function applyTheme(t) {
    state.theme = t === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('nsm_theme', state.theme);
  }

  function toggleTheme() {
    applyTheme(state.theme === 'dark' ? 'light' : 'dark');
  }

  function setTopbarCollapsed(collapsed) {
    state.topbarCollapsed = !!collapsed;
    localStorage.setItem('nsm_topbar_collapsed', state.topbarCollapsed ? '1' : '0');
    $('topbarCollapsible')?.classList.toggle('hidden', state.topbarCollapsed);
    $('collapsedSummary')?.classList.toggle('hidden', !state.topbarCollapsed);
    const btn = $('btnToggleTopbar');
    if (btn) btn.textContent = state.topbarCollapsed ? '▼' : '▲';
  }

  async function setZenFullscreen(enabled) {
    state.isFullscreen = !!enabled;
    document.body.classList.toggle('zen-fullscreen', state.isFullscreen);
    $('btnExitFullscreen')?.classList.toggle('hidden', !state.isFullscreen);
    try {
      if (state.isFullscreen && !document.fullscreenElement && document.documentElement.requestFullscreen) {
        await document.documentElement.requestFullscreen();
      } else if (!state.isFullscreen && document.fullscreenElement && document.exitFullscreen) {
        await document.exitFullscreen();
      }
    } catch {}
  }

  async function apiFetch(url, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, { ...opts, headers });
    if (res.status === 401 && !url.includes('/api/auth/login')) {
      // Clear token ONLY on explicit 401
      clearSessionAndShowGate('인증 세션이 만료되었습니다. 다시 로그인해 주세요.');
      throw new Error('401 Unauthorized');
    }
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.detail) || (data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function clearSessionAndShowGate(msg = '') {
    state.token = '';
    localStorage.removeItem('nsm_auth_token');
    stopPolling();
    $('appShell')?.classList.add('hidden');
    $('authGateContainer')?.classList.remove('hidden');
    if (msg) {
      const errEl = $('gateLoginErrorMsg');
      if (errEl) {
        errEl.textContent = msg;
        errEl.classList.remove('hidden');
      }
    }
  }

  function showAuthenticatedShell() {
    $('authGateContainer')?.classList.add('hidden');
    $('appShell')?.classList.remove('hidden');
    loadInitialData();
    startPolling();
  }

  // --- Rule 16: Live Version Rollover & What's New Modal ---
  function isNewerVersion(serverVer, clientVer) {
    const a = String(serverVer || '0').split('.').map((n) => parseInt(n, 10) || 0);
    const b = String(clientVer || '0').split('.').map((n) => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if ((a[i] || 0) > (b[i] || 0)) return true;
      if ((a[i] || 0) < (b[i] || 0)) return false;
    }
    return false;
  }

  async function checkAppVersionUpdate() {
    try {
      const res = await fetch(`/api/version?_t=${Date.now()}`, { cache: 'no-store' });
      if (!res.ok) return;
      const meta = await res.json();
      if (meta.version && isNewerVersion(meta.version, CLIENT_VERSION)) {
        const flagKey = `auto_reload_to_${meta.version}`;
        const prevTs = Number(sessionStorage.getItem(flagKey) || '0');
        if (Date.now() - prevTs < 60000) return;
        sessionStorage.setItem(flagKey, String(Date.now()));
        showToast(`🚀 새 버전(v${meta.version})이 감지되어 최신 화면으로 업데이트합니다...`);
        if ('caches' in window) {
          const keys = await caches.keys();
          await Promise.all(keys.map((k) => caches.delete(k)));
        }
        setTimeout(() => {
          window.location.replace(`/?_v=${encodeURIComponent(meta.version)}&_t=${Date.now()}`);
        }, 900);
        return;
      }
      checkWhatsNewPopup(meta);
    } catch {}
  }

  function checkWhatsNewPopup(meta) {
    if (!meta || !meta.version || !state.token) return;
    const dismissed = localStorage.getItem('nsm_dismissed_update_version');
    if (dismissed === meta.version) return;
    setTimeout(() => {
      $('whatsNewVerBadge').textContent = `v${meta.version}`;
      const feats = (meta.features || [])
        .map((f) => `<div style="margin-top:10px;padding:10px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border)"><strong>${escapeHtml(f.icon)} ${escapeHtml(f.title)}</strong><div class="muted-text" style="margin-top:4px">${escapeHtml(f.desc)}</div></div>`)
        .join('');
      $('whatsNewBody').innerHTML = `<p><strong>${escapeHtml(meta.title || meta.name)}</strong></p><p class="muted-text" style="margin-top:4px">${escapeHtml(meta.releaseNotes || '')}</p>${feats}`;
      $('modalWhatsNew')?.classList.remove('hidden');
    }, 600);
  }

  // --- Notifications ---
  function notifyDesktop(title, body) {
    if (!('Notification' in window) || Notification.permission !== 'granted') return;
    try {
      if (navigator.serviceWorker && navigator.serviceWorker.controller) {
        navigator.serviceWorker.ready.then((reg) => reg.showNotification(title, { body, icon: '/static/icons/icon-192.png' }));
      } else {
        new Notification(title, { body, icon: '/static/icons/icon-192.png' });
      }
    } catch {}
  }

  // --- Data & Status Refresh ---
  async function loadInitialData() {
    await Promise.allSettled([refreshStatus(), browseNas('/volume1'), loadGdriveDrives(), loadSettingsAndAudit()]);
  }

  async function refreshStatus() {
    try {
      const data = await apiFetch('/api/status');
      renderStatus(data);
      if (state.nasPendingScanId) {
        checkPendingNasScan();
      }
      if (state.gdrivePendingScanId) {
        checkPendingGdriveScan();
      }
    } catch {}
  }

  function renderStatus(data) {
    $('kstClock').textContent = `${data.kst || ''} · DS1019+`;
    const roots = data.nas_roots || [];
    const r1 = roots.find((r) => r.name === '/volume1');
    const r2 = roots.find((r) => r.name === '/volume2');
    $('kpiVol1').textContent = r1 ? `${r1.free_gb} GB / ${r1.total_gb} GB` : '미연결';
    $('kpiVol2').textContent = r2 ? `${r2.free_gb} GB / ${r2.total_gb} GB` : '미연결';

    const q = data.queue || {};
    const rl = q.rate_limit || {};
    const cd = Number(rl.cooldown_remaining_sec || 0);
    if (cd > 0) {
      $('kpiGdriveQuota').textContent = `⏳ 쿨다운 ${cd}초`;
      const banner = $('alertBanner');
      banner.textContent = `⚠️ Google API 보호 서킷 브레이커 가동 중 — ${cd}초 후 자동 재개 (${rl.cooldown_reason || ''})`;
      banner.classList.remove('hidden');
    } else if (!rl.configured) {
      $('kpiGdriveQuota').textContent = 'rclone.conf 미확인';
      $('alertBanner')?.classList.add('hidden');
    } else {
      $('kpiGdriveQuota').textContent = rl.has_custom_client_id ? '✅ 개인 OAuth 고속모드' : '🛡️ 공용 안전모드 (1.2 TPS)';
      $('alertBanner')?.classList.add('hidden');
    }

    $('kpiJobs').textContent = `${q.active_job_id ? '1 실행 중' : '대기'} · 큐 ${q.queued_tasks || 0}건`;

    // Active Job Hero & Stop Buttons & Completion Notification
    const aj = data.active_job;
    const serverCancelling = new Set(Array.isArray(q.cancelling_jobs) ? q.cancelling_jobs : []);
    const heroCancelBtn = $('btnHeroCancelJob');
    const collapsedCancelBtn = $('btnCollapsedCancelJob');
    const nasCancelBtn = $('btnNasCancelJob');
    const gdriveCancelBtn = $('btnGdriveCancelJob');
    const cancelAllBtn = $('btnCancelAllJobs');
    const hasRunningOrQueued = !!aj || Number(q.queued_tasks || 0) > 0;
    cancelAllBtn?.classList.toggle('hidden', !hasRunningOrQueued);

    if (aj) {
      state.currentActiveJobId = aj.id;
      state.currentActiveJobSource = aj.source_type;
      state.lastActiveJobId = aj.id;
      state.lastActiveJobStatus = aj.status;
      const isCancelling = aj.current_stage === 'cancelling' || serverCancelling.has(aj.id) || state.cancellingJobIds.has(aj.id);
      const total = Math.max(1, Number(aj.total_items || 1));
      const proc = Number(aj.processed_items || 0);
      const pct = Math.min(100, Math.round((proc / total) * 100));
      $('activeJobBadge').className = isCancelling ? 'status-badge status-cancelling' : `status-badge status-${aj.status}`;
      $('activeJobBadge').textContent = isCancelling
        ? `중지 중... · ${aj.source_type.toUpperCase()}`
        : `${aj.status.toUpperCase()} · ${aj.source_type.toUpperCase()}`;
      $('activeJobTitle').textContent = `${aj.current_file || aj.target} (${proc}/${total})`;
      $('activeJobSub').textContent = isCancelling
        ? `⏳ 안전 중지 및 임시파일 정리 중... | 대상: ${aj.target}`
        : `대상: ${aj.target} | 단계: ${aj.current_stage || '-'} | 방식: ${aj.mode} (${aj.cleanup_mode})`;
      $('activeJobProgressBar').style.width = `${pct}%`;
      $('heroPct').textContent = `${pct}%`;
      $('heroOk').textContent = `${aj.ok_items || 0} / ${aj.promoted_items || 0}`;
      $('heroFailUnrec').textContent = `${aj.fail_items || 0} / ${aj.unrecoverable_items || 0}`;
      $('heroBytes').textContent = formatBytes(aj.recovered_bytes || 0);
      $('collapsedSummaryText').textContent = isCancelling
        ? `⏳ 중지 중... (${pct}%)`
        : `⚡ ${aj.current_file || aj.target} (${pct}%)`;

      const stopText = isCancelling ? '⏳ 안전 중지 및 임시파일 정리 중...' : '⏹️ 현재 복원 즉시 중지';
      const tabStopText = isCancelling ? '⏳ 중지 중...' : '⏹️ 실행 중지';
      if (heroCancelBtn) {
        heroCancelBtn.classList.remove('hidden');
        heroCancelBtn.disabled = isCancelling;
        heroCancelBtn.textContent = stopText;
      }
      if (collapsedCancelBtn) {
        collapsedCancelBtn.classList.remove('hidden');
        collapsedCancelBtn.disabled = isCancelling;
        collapsedCancelBtn.textContent = isCancelling ? '⏳ 중지 중' : '⏹️ 중지';
      }
      if (nasCancelBtn) {
        nasCancelBtn.classList.toggle('hidden', aj.source_type !== 'nas');
        nasCancelBtn.disabled = isCancelling;
        nasCancelBtn.textContent = tabStopText;
      }
      if (gdriveCancelBtn) {
        gdriveCancelBtn.classList.toggle('hidden', aj.source_type !== 'gdrive');
        gdriveCancelBtn.disabled = isCancelling;
        gdriveCancelBtn.textContent = tabStopText;
      }
      if (cancelAllBtn) {
        cancelAllBtn.disabled = isCancelling && Number(q.queued_tasks || 0) === 0;
      }
      adjustPollingSpeed(isCancelling ? 1500 : 3500);
    } else {
      if (state.lastActiveJobId && state.lastActiveJobStatus === 'running') {
        const finishedJob = (data.recent_jobs || []).find((j) => j.id === state.lastActiveJobId);
        if (finishedJob && finishedJob.status === 'cancelled') {
          notifyDesktop('NSM 복구 작업 중지됨', `작업 ${state.lastActiveJobId}이 안전하게 중지되었습니다.`);
          showToast('⏹️ 진행 중이던 복구 작업이 안전하게 중지되었습니다.');
        } else {
          notifyDesktop('NSM 복구 작업 완료', `작업 ${state.lastActiveJobId} 처리가 완료되었습니다.`);
          showToast('✅ 진행 중이던 복구 작업이 완료되었습니다!');
        }
      }
      state.currentActiveJobId = null;
      state.currentActiveJobSource = null;
      state.lastActiveJobId = null;
      state.lastActiveJobStatus = null;
      state.cancellingJobIds.clear();
      heroCancelBtn?.classList.add('hidden');
      collapsedCancelBtn?.classList.add('hidden');
      nasCancelBtn?.classList.add('hidden');
      gdriveCancelBtn?.classList.add('hidden');
      if (cancelAllBtn) cancelAllBtn.disabled = false;
      adjustPollingSpeed(hasRunningOrQueued ? 3500 : 6000);

      const latest = (data.recent_jobs || [])[0];
      $('activeJobBadge').className = latest ? `status-badge status-${latest.status}` : 'status-badge status-idle';
      $('activeJobBadge').textContent = latest ? `최근 작업 (${latest.status})` : '대기 중';
      $('activeJobTitle').textContent = latest ? `최근 작업: ${latest.target}` : '진행 중인 복구 작업이 없습니다';
      $('activeJobSub').textContent = latest
        ? `성공 ${latest.ok_items}건 · 원본복귀 ${latest.promoted_items}건 · 불가 ${latest.unrecoverable_items}건 · ${latest.finished_kst || latest.created_kst}`
        : 'NAS 폴더 또는 Google Drive(plex001)를 스캔하여 복구·검증·원본 이동을 시작하세요.';
      $('activeJobProgressBar').style.width = latest && latest.status === 'completed' ? '100%' : '0%';
      $('heroPct').textContent = latest && latest.status === 'completed' ? '100%' : '0%';
      $('heroOk').textContent = latest ? `${latest.ok_items} / ${latest.promoted_items}` : '0 / 0';
      $('heroFailUnrec').textContent = latest ? `${latest.fail_items} / ${latest.unrecoverable_items}` : '0 / 0';
      $('heroBytes').textContent = latest ? formatBytes(latest.recovered_bytes || 0) : '0 MB';
      $('collapsedSummaryText').textContent = latest ? `대기 중 · 최근 ${latest.ok_items}건 복구` : '대기 중';
    }

    renderJobsTable(data.recent_jobs || [], serverCancelling);
    const logBox = $('workerLogBox');
    if (logBox && Array.isArray(q.logs)) {
      logBox.textContent = q.logs.join('\n');
      if ($('chkLogAutoScroll')?.checked) logBox.scrollTop = logBox.scrollHeight;
    }

    // Load active/latest completed NAS / GDrive scans
    if (!state.nasPendingScanId) {
      const activeNas = (data.recent_scans || []).find((s) => s.source_type === 'nas' && (s.status === 'running' || s.status === 'queued'));
      if (activeNas) {
        state.nasPendingScanId = activeNas.id;
        $('btnNasCancelScan')?.classList.remove('hidden');
        checkPendingNasScan();
      }
    }
    if (!state.nasScan) {
      const lastNas = (data.recent_scans || []).find((s) => s.source_type === 'nas' && s.status === 'completed');
      if (lastNas) loadScanDetail(lastNas.id, 'nas');
    }
    if (!state.gdrivePendingScanId) {
      const activeGd = (data.recent_scans || []).find((s) => s.source_type === 'gdrive' && (s.status === 'running' || s.status === 'queued'));
      if (activeGd) {
        state.gdrivePendingScanId = activeGd.id;
        $('btnGdriveCancelScan')?.classList.remove('hidden');
        checkPendingGdriveScan();
      }
    }
    if (!state.gdriveScan) {
      const lastGd = (data.recent_scans || []).find((s) => s.source_type === 'gdrive' && s.status === 'completed');
      if (lastGd) loadScanDetail(lastGd.id, 'gdrive');
    }
  }

  // --- NAS Actions ---
  async function browseNas(pathStr) {
    try {
      const data = await apiFetch(`/api/nas/browse?path=${encodeURIComponent(pathStr || '')}`);
      const chipsEl = $('nasDirChips');
      if (!chipsEl) return;
      let html = '';
      if (data.roots) {
        data.roots.forEach((r) => {
          (r.dirs || []).forEach((d) => {
            html += `<button type="button" class="dir-chip" data-nas-dir="${escapeHtml(d.path)}">📁 ${escapeHtml(d.path)}</button>`;
          });
        });
      } else {
        if (data.current) $('nasPathInput').value = data.current;
        (data.dirs || []).forEach((d) => {
          html += `<button type="button" class="dir-chip" data-nas-dir="${escapeHtml(d.path)}">📂 ${escapeHtml(d.name)}</button>`;
        });
      }
      chipsEl.innerHTML = html || '<span class="muted-text">하위 폴더 없음</span>';
    } catch (e) {
      showToast(`❌ 폴더 탐색 오류: ${e.message}`);
    }
  }

  function initScanSelection(sourceType, scan) {
    const selSet = sourceType === 'nas' ? state.nasSelectedSet : state.gdriveSelectedSet;
    selSet.clear();
    const keyFn = sourceType === 'nas' ? (it) => it.path : (it) => it.file_id;
    (scan?.items || []).forEach((it) => {
      if (it.harr?.recoverable) {
        const k = keyFn(it);
        if (k) selSet.add(k);
      }
    });
    if (sourceType === 'nas') state.nasPage = 1;
    else state.gdrivePage = 1;
  }

  async function scanNas() {
    const target = $('nasPathInput').value.trim();
    if (!target) return showToast('스캔할 NAS 경로를 입력하세요.');
    const btn = $('btnNasScan');
    btn.disabled = true;
    btn.textContent = '⏳ 스캔 요청 중...';
    try {
      const maxItems = Number($('nasMaxItemsSelect')?.value || 3000);
      const res = await apiFetch('/api/nas/scan', {
        method: 'POST',
        body: { target_path: target, decode_harr: true, async_mode: true, max_items: maxItems },
      });
      if (res.scan) {
        state.nasScan = res.scan;
        initScanSelection('nas', res.scan);
        renderScanTable('nas');
        showToast(`🔍 NAS 스캔 완료: .nsm ${res.scan.total_nsm}개 발견`);
      } else if (res.scan_id) {
        state.nasPendingScanId = res.scan_id;
        $('btnNasCancelScan')?.classList.remove('hidden');
        $('nasScanSummaryText').textContent = `⏳ ${target} 백그라운드 스캔 시작 중...`;
        showToast('🔍 NAS 백그라운드 스캔을 시작했습니다.');
        setTimeout(checkPendingNasScan, 700);
      }
    } catch (e) {
      showToast(`❌ 스캔 실패: ${e.message}`);
    } finally {
      btn.disabled = false;
      btn.textContent = '🔍 .nsm 스캔';
    }
  }

  async function cancelNasScan() {
    if (!state.nasPendingScanId) return;
    const btn = $('btnNasCancelScan');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ 중지 중...'; }
    try {
      await apiFetch(`/api/scans/${encodeURIComponent(state.nasPendingScanId)}/cancel`, { method: 'POST' });
      showToast('⏹️ NAS 스캔 중지 요청을 전송했습니다.');
      checkPendingNasScan();
    } catch (e) {
      showToast(`❌ 스캔 중지 실패: ${e.message}`);
      if (btn) { btn.disabled = false; btn.textContent = '⏹️ 스캔 중지'; }
    }
  }

  async function checkPendingNasScan() {
    if (!state.nasPendingScanId) return;
    try {
      const res = await apiFetch(`/api/scans/${encodeURIComponent(state.nasPendingScanId)}`);
      const sc = res.scan;
      const btn = $('btnNasCancelScan');
      if (sc.status === 'completed') {
        state.nasPendingScanId = null;
        if (btn) { btn.classList.add('hidden'); btn.disabled = false; btn.textContent = '⏹️ 스캔 중지'; }
        state.nasScan = sc;
        initScanSelection('nas', sc);
        renderScanTable('nas');
        showToast(`✅ NAS 스캔 완료: .nsm ${sc.total_nsm}개 (복구 가능 ${sc.recoverable_cnt}개)`);
      } else if (sc.status === 'cancelled') {
        state.nasPendingScanId = null;
        if (btn) { btn.classList.add('hidden'); btn.disabled = false; btn.textContent = '⏹️ 스캔 중지'; }
        $('nasScanSummaryText').textContent = `⏹️ NAS 스캔이 사용자 요청으로 중지되었습니다. (${sc.finished_kst || sc.started_kst || ''})`;
        showToast('⏹️ NAS 스캔이 중지되었습니다.');
      } else if (sc.status === 'failed') {
        state.nasPendingScanId = null;
        if (btn) { btn.classList.add('hidden'); btn.disabled = false; btn.textContent = '⏹️ 스캔 중지'; }
        $('nasScanSummaryText').textContent = `❌ 스캔 오류: ${sc.error || '알 수 없는 오류'}`;
        showToast(`❌ NAS 스캔 실패: ${sc.error}`);
      } else {
        btn?.classList.remove('hidden');
        const dirs = sc.summary?.scanned_dirs || 0;
        $('nasScanSummaryText').textContent = `⏳ NAS 스캔 진행 중... 폴더 ${dirs}개 탐색 · .nsm ${sc.total_nsm || 0}개 발견 (복구가능 ${sc.recoverable_cnt || 0}개)`;
        setTimeout(checkPendingNasScan, 2000);
      }
    } catch {}
  }

  async function loadScanDetail(scanId, type) {
    try {
      const res = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
      if (type === 'nas') {
        state.nasScan = res.scan;
        initScanSelection('nas', res.scan);
        renderScanTable('nas');
      } else {
        state.gdriveScan = res.scan;
        initScanSelection('gdrive', res.scan);
        renderScanTable('gdrive');
      }
    } catch {}
  }

  function getFilteredScanItems(sourceType) {
    const sc = sourceType === 'nas' ? state.nasScan : state.gdriveScan;
    if (!sc || !Array.isArray(sc.items)) return [];
    const cat = sourceType === 'nas' ? state.nasFilterCat : state.gdriveFilterCat;
    const recF = sourceType === 'nas' ? state.nasRecFilter : state.gdriveRecFilter;
    const q = (sourceType === 'nas' ? state.nasSearch : state.gdriveSearch).trim().toLowerCase();
    return sc.items.filter((it) => {
      const h = it.harr || {};
      if (cat !== 'all' && (h.category || 'other') !== cat) return false;
      if (recF === 'recoverable' && !h.recoverable) return false;
      if (recF === 'unrecoverable' && h.recoverable) return false;
      if (q) {
        const hay = `${it.path || ''} ${it.name || ''} ${h.orig_ext || ''} ${h.category || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderScanTable(sourceType) {
    const isNas = sourceType === 'nas';
    const sc = isNas ? state.nasScan : state.gdriveScan;
    const tbody = $(isNas ? 'nasScanTbody' : 'gdriveScanTbody');
    if (!sc || !tbody) return;

    const truncTxt = sc.summary?.truncated ? ' (최대치 도달)' : '';
    const modeTag = !isNas && sc.summary && 'peek_harr' in sc.summary
      ? (sc.summary.peek_harr ? ' [정밀 HARR]' : ' [고속 목록]')
      : '';
    $(isNas ? 'nasScanSummaryText' : 'gdriveScanSummaryText').textContent =
      `${sc.target}${modeTag} · 총 ${sc.total_nsm}개${truncTxt} (${formatBytes(sc.total_bytes)}) | 복구가능 ${sc.recoverable_cnt}개 · 불가 ${sc.unrecoverable_cnt}개 (${sc.finished_kst || sc.started_kst || ''})`;

    const filtered = getFilteredScanItems(sourceType);
    const selSet = isNas ? state.nasSelectedSet : state.gdriveSelectedSet;
    const keyFn = isNas ? (it) => it.path : (it) => it.file_id;
    const chkClass = isNas ? 'chk-nas-item' : 'chk-gd-item';

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    let curPage = isNas ? state.nasPage : state.gdrivePage;
    if (curPage > totalPages) curPage = totalPages;
    if (curPage < 1) curPage = 1;
    if (isNas) state.nasPage = curPage;
    else state.gdrivePage = curPage;

    const startIdx = (curPage - 1) * PAGE_SIZE;
    const pageItems = filtered.slice(startIdx, startIdx + PAGE_SIZE);

    $(isNas ? 'nasSelectedBadge' : 'gdriveSelectedBadge').textContent = `선택 ${selSet.size}건`;
    $(isNas ? 'nasPageInfo' : 'gdrivePageInfo').textContent = `${curPage} / ${totalPages} 페이지 (필터 결과 ${filtered.length}건)`;
    $(isNas ? 'btnNasPrevPage' : 'btnGdrivePrevPage').disabled = curPage <= 1;
    $(isNas ? 'btnNasNextPage' : 'btnGdriveNextPage').disabled = curPage >= totalPages;

    const chkAll = $(isNas ? 'chkNasAll' : 'chkGdriveAll');
    if (chkAll) {
      chkAll.checked = filtered.length > 0 && filtered.every((it) => selSet.has(keyFn(it)));
    }

    if (pageItems.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">해당 조건의 .nsm 파일이 없습니다.</td></tr>';
      return;
    }

    tbody.innerHTML = pageItems.map((it) => {
      const h = it.harr || {};
      const key = keyFn(it);
      const checked = selSet.has(key) ? 'checked' : '';
      const recBadge = h.recoverable
        ? `<span class="status-badge status-ok">${h.harr_valid === false ? '복구 후보' : '복구 가능'} (${escapeHtml(h.category)})</span>`
        : `<span class="status-badge status-unrec">불가 · ${escapeHtml(h.recover_reason || '암호화')}</span>`;
      const encText = (h.harr_valid === false && h.recoverable) ? '복구 시 판독' : formatBytes(h.enc_len || 0);
      return `<tr>
        <td><input type="checkbox" class="${chkClass}" value="${escapeHtml(key)}" ${checked}></td>
        <td class="mono-cell">${escapeHtml(it.path)}</td>
        <td><code>${escapeHtml(h.orig_ext || '?')}</code> (${escapeHtml(h.category || '-')})</td>
        <td>${formatBytes(it.size)}</td>
        <td>${encText}</td>
        <td>${recBadge}</td>
      </tr>`;
    }).join('');
  }

  function renderNasScanTable() { renderScanTable('nas'); }
  function renderGdriveScanTable() { renderScanTable('gdrive'); }

  async function startRecoveryJob(sourceType, onlySelected) {
    const sc = sourceType === 'nas' ? state.nasScan : state.gdriveScan;
    if (!sc) {
      if (sourceType === 'gdrive' && !onlySelected) {
        showToast('🔍 Google Drive 스캔 결과가 없어 현재 선택 영역을 먼저 스캔합니다. 스캔 완료 후 복구를 눌러 주세요.', 4500);
        return scanGdrive();
      }
      return showToast('먼저 [.nsm 정밀 스캔] 버튼을 눌러 대상을 조회해 주세요.', 4000);
    }
    const mode = $(sourceType === 'nas' ? 'nasModeSelect' : 'gdriveModeSelect').value;
    const cleanup = $(sourceType === 'nas' ? 'nasCleanupSelect' : 'gdriveCleanupSelect').value;
    const btnAll = $(sourceType === 'nas' ? 'btnNasRecoverAll' : 'btnGdriveRecoverAll');
    const btnSel = $(sourceType === 'nas' ? 'btnNasRecoverSelected' : 'btnGdriveRecoverSelected');
    const activeBtn = onlySelected ? btnSel : btnAll;
    const origBtnText = activeBtn ? activeBtn.textContent : '';

    let selectedPaths = null;
    let selectedIndices = null;
    let effectiveOnlyRec = !onlySelected;
    const activeCat = sourceType === 'nas' ? state.nasFilterCat : state.gdriveFilterCat;
    let incCats = !onlySelected && activeCat !== 'all' ? [activeCat] : null;

    if (onlySelected) {
      const selSet = sourceType === 'nas' ? state.nasSelectedSet : state.gdriveSelectedSet;
      if (selSet.size === 0) return showToast('선택된 파일이 없습니다.');
      const allItems = sc.items || [];
      const keyFn = sourceType === 'nas' ? (it) => it.path : (it) => it.file_id;
      let recCount = 0;
      let allRecMatched = true;
      for (let i = 0; i < allItems.length; i++) {
        const it = allItems[i];
        const k = keyFn(it);
        const isRec = !!it.harr?.recoverable;
        if (isRec) recCount++;
        if (isRec !== selSet.has(k)) {
          allRecMatched = false;
        }
      }
      if (allRecMatched && recCount === selSet.size) {
        // All recoverable items selected -> send tiny server-side filter instead of 3MB+ paths payload
        effectiveOnlyRec = true;
        incCats = null;
      } else if (selSet.size > 500 && allItems.length > 0) {
        // Compact integer index array (avoids Nginx 413 Request Entity Too Large on large selections)
        selectedIndices = [];
        for (let i = 0; i < allItems.length; i++) {
          if (selSet.has(keyFn(allItems[i]))) selectedIndices.push(i);
        }
      } else {
        selectedPaths = Array.from(selSet);
      }
    }

    if (btnAll) btnAll.disabled = true;
    if (btnSel) btnSel.disabled = true;
    if (activeBtn) activeBtn.textContent = '⏳ 복구 작업 등록 중...';
    try {
      const res = await apiFetch('/api/recover/start', {
        method: 'POST',
        body: {
          source_type: sourceType,
          scan_id: sc.id,
          target: sc.target,
          drive_id: sc.drive_id || '',
          mode,
          cleanup_mode: cleanup,
          selected_paths: selectedPaths,
          selected_indices: selectedIndices,
          include_categories: incCats,
          only_recoverable: effectiveOnlyRec,
        },
      });
      const skipTxt = res.skipped_already_done > 0 ? ` · 기완료 ${res.skipped_already_done}개 제외` : '';
      showToast(`🚀 복구 작업 등록 완료 (${res.queued_items}개 파일${skipTxt})`, 4000);
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === 'jobsTab'));
      document.querySelectorAll('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === 'jobsTab'));
      refreshStatus();
    } catch (e) {
      showToast(`❌ 작업 등록 실패: ${e.message}`);
    } finally {
      if (btnAll) btnAll.disabled = false;
      if (btnSel) btnSel.disabled = false;
      if (activeBtn && origBtnText) activeBtn.textContent = origBtnText;
    }
  }

  // --- Google Drive (plex001) Actions ---
  async function loadGdriveDrives() {
    const chips = $('gdriveFolderChips');
    try {
      const data = await apiFetch('/api/gdrive/drives');
      const sel = $('gdriveDriveSelect');
      if (sel && Array.isArray(data.drives) && data.drives.length > 0) {
        const prev = sel.value;
        sel.innerHTML = data.drives.map((d) => `<option value="${escapeHtml(d.id)}">${escapeHtml(d.name)}</option>`).join('');
        if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
      }
      if (data.ok) {
        loadGdriveFolders(sel.value, 'root');
      } else if (chips) {
        const msg = data.error || (data.rate_limited ? 'Google API 쿼터 쿨다운 대기 중 (잠시 후 새로고침)' : 'Google Drive 설정 미완료');
        chips.innerHTML = `<span class="muted-text">⚠️ ${escapeHtml(msg)}</span>`;
      }
    } catch (e) {
      if (chips) {
        chips.innerHTML = `<span class="muted-text">⚠️ 드라이브 조회 지연/오류 (${escapeHtml(e.message)}) — 상단 [↻ 드라이브 새로고침]을 눌러 주세요.</span>`;
      }
    }
  }

  async function loadGdriveFolders(driveId, parentId) {
    const chips = $('gdriveFolderChips');
    if (!chips) return;
    chips.innerHTML = '<span class="muted-text">폴더 불러오는 중...</span>';
    try {
      const data = await apiFetch(`/api/gdrive/folders?drive_id=${encodeURIComponent(driveId || '')}&parent_id=${encodeURIComponent(parentId || 'root')}`);
      const list = data.folders || [];
      chips.innerHTML = list.map((f) => `<button type="button" class="dir-chip" data-gd-fid="${escapeHtml(f.id)}" data-gd-fname="${escapeHtml(f.name)}">📂 ${escapeHtml(f.name)}</button>`).join('') || '<span class="muted-text">하위 폴더 없음</span>';
    } catch (e) {
      chips.innerHTML = `<span class="muted-text">조회 대기 중 (${escapeHtml(e.message)})</span>`;
    }
  }

  async function scanGdrive() {
    const driveId = $('gdriveDriveSelect').value;
    const btn = $('btnGdriveScan');
    const peekHarr = $('gdriveScanModeSelect')?.value === 'deep';
    btn.disabled = true;
    btn.textContent = '⏳ 백그라운드 스캔 요청 중...';
    try {
      const maxItems = Number($('gdriveMaxItemsSelect')?.value || 20000);
      const res = await apiFetch('/api/gdrive/scan', {
        method: 'POST',
        body: {
          drive_id: driveId,
          folder_id: state.gdriveFolderId === 'root' ? '' : state.gdriveFolderId,
          folder_name: state.gdriveFolderLabel,
          peek_harr: peekHarr,
          max_items: maxItems,
        },
      });
      state.gdrivePendingScanId = res.scan_id;
      $('btnGdriveCancelScan')?.classList.remove('hidden');
      const modeLabel = peekHarr ? '정밀 HARR(8배 병렬)' : '고속 목록';
      showToast(`☁️ Google Drive ${modeLabel} 스캔을 시작했습니다.`);
      checkPendingGdriveScan();
    } catch (e) {
      showToast(`❌ 스캔 요청 실패: ${e.message}`);
    } finally {
      btn.disabled = false;
      btn.textContent = '🔍 Google Drive .nsm 스캔';
    }
  }

  async function cancelGdriveScan() {
    if (!state.gdrivePendingScanId) return;
    try {
      await apiFetch(`/api/scans/${encodeURIComponent(state.gdrivePendingScanId)}/cancel`, { method: 'POST' });
      showToast('⏹️ Google Drive 스캔 중지 요청을 전송했습니다.');
      checkPendingGdriveScan();
    } catch (e) {
      showToast(`❌ 스캔 중지 실패: ${e.message}`);
    }
  }

  async function checkPendingGdriveScan() {
    if (!state.gdrivePendingScanId) return;
    try {
      const res = await apiFetch(`/api/scans/${encodeURIComponent(state.gdrivePendingScanId)}`);
      const sc = res.scan;
      if (sc.status === 'completed') {
        state.gdrivePendingScanId = null;
        $('btnGdriveCancelScan')?.classList.add('hidden');
        state.gdriveScan = sc;
        initScanSelection('gdrive', sc);
        renderGdriveScanTable();
        showToast(`✅ Google Drive 스캔 완료: ${sc.total_nsm.toLocaleString()}개 .nsm 발견`);
      } else if (sc.status === 'cancelled') {
        state.gdrivePendingScanId = null;
        $('btnGdriveCancelScan')?.classList.add('hidden');
        $('gdriveScanSummaryText').textContent = `⏹️ Google Drive 스캔이 사용자 요청으로 중지되었습니다. (${sc.finished_kst || sc.started_kst})`;
        showToast('⏹️ Google Drive 스캔이 중지되었습니다.');
      } else if (sc.status === 'failed') {
        state.gdrivePendingScanId = null;
        $('btnGdriveCancelScan')?.classList.add('hidden');
        $('gdriveScanSummaryText').textContent = `❌ Google Drive 스캔 실패: ${sc.error || '알 수 없는 오류'}`;
        showToast(`❌ Google Drive 스캔 오류: ${sc.error}`);
      } else {
        $('btnGdriveCancelScan')?.classList.remove('hidden');
        const stage = sc.summary?.stage || 'Google Drive 스캔 진행 중...';
        $('gdriveScanSummaryText').textContent = `⏳ ${stage} (${sc.started_kst})`;
      }
    } catch {}
  }

  function updateGdriveNavButtons() {
    const upBtn = $('btnGdriveUp');
    if (upBtn) upBtn.disabled = state.gdriveFolderStack.length === 0;
  }

  // --- Jobs & Modals ---
  async function cancelJobById(jobId) {
    if (!jobId) return;
    state.cancellingJobIds.add(jobId);
    const heroBtn = $('btnHeroCancelJob');
    if (heroBtn && state.currentActiveJobId === jobId) {
      heroBtn.disabled = true;
      heroBtn.textContent = '⏳ 안전 중지 및 임시파일 정리 중...';
    }
    const collapsedBtn = $('btnCollapsedCancelJob');
    if (collapsedBtn && state.currentActiveJobId === jobId) {
      collapsedBtn.disabled = true;
      collapsedBtn.textContent = '⏳ 중지 중';
    }
    adjustPollingSpeed(1500);
    try {
      const res = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
      const msg = res.state === 'cancelling'
        ? '⏹️ 즉시 중지 요청 완료 — 현재 파일의 하위 프로세스를 종료하고 임시파일을 정리합니다.'
        : '⏹️ 작업 중지 요청을 전송했습니다.';
      showToast(msg, 4000);
      refreshStatus();
    } catch (e) {
      state.cancellingJobIds.delete(jobId);
      showToast(`❌ 작업 중지 실패: ${e.message}`);
      refreshStatus();
    }
  }

  async function cancelAllJobs() {
    const btn = $('btnCancelAllJobs');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ 전체 중지 요청 중...'; }
    if (state.currentActiveJobId) state.cancellingJobIds.add(state.currentActiveJobId);
    adjustPollingSpeed(1500);
    try {
      const res = await apiFetch('/api/jobs/cancel-all', { method: 'POST' });
      const cnt = (res.cancelled_ids || []).length;
      showToast(`⏹️ 실행·대기 작업 ${cnt}건 전체 중지 요청을 전송했습니다.`, 4000);
      refreshStatus();
    } catch (e) {
      showToast(`❌ 전체 중지 실패: ${e.message}`);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '⏹️ 실행·대기 전체 중지'; }
    }
  }

  async function resumeJobById(jobId) {
    if (!jobId) return;
    try {
      const res = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}/resume`, { method: 'POST' });
      $('modalJobDetail')?.classList.add('hidden');
      showToast(`▶ 중단 지점부터 미처리 ${res.queued_items}건 이어하기 작업을 등록했습니다.`, 4000);
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === 'jobsTab'));
      document.querySelectorAll('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === 'jobsTab'));
      refreshStatus();
    } catch (e) {
      showToast(`❌ 이어하기 실패: ${e.message}`);
    }
  }

  function renderJobsTable(jobs, serverCancelling = new Set()) {
    const tbody = $('jobsTbody');
    if (!tbody) return;
    if (jobs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">작업 이력이 없습니다.</td></tr>';
      return;
    }
    tbody.innerHTML = jobs.map((j) => {
      const canCancel = j.status === 'running' || j.status === 'queued';
      const isCancelling = canCancel && (j.current_stage === 'cancelling' || serverCancelling.has(j.id) || state.cancellingJobIds.has(j.id));
      const remCnt = Number(j.remaining_count || 0);
      const canResume = (j.status === 'cancelled' || j.status === 'failed') && remCnt > 0;
      const badgeCls = isCancelling ? 'status-cancelling' : `status-${escapeHtml(j.status)}`;
      const badgeTxt = isCancelling ? 'cancelling' : escapeHtml(j.status);
      return `<tr>
        <td class="mono-cell">${escapeHtml(j.id)}</td>
        <td class="mono-cell">[${escapeHtml(j.source_type)}] ${escapeHtml(j.target)}</td>
        <td><span class="status-badge ${badgeCls}">${badgeTxt}</span></td>
        <td>${j.ok_items} / ${j.unrecoverable_items} / ${j.fail_items} (총 ${j.total_items})</td>
        <td>${j.promoted_items}건 (${formatBytes(j.recovered_bytes)})</td>
        <td>${escapeHtml(j.started_kst || j.created_kst)}</td>
        <td>
          <button type="button" class="btn-chip" data-job-detail="${escapeHtml(j.id)}">상세</button>
          ${canCancel ? `<button type="button" class="btn-chip btn-danger-sm" data-job-cancel="${escapeHtml(j.id)}" ${isCancelling ? 'disabled' : ''}>${isCancelling ? '중지 중...' : '⏹️ 중지'}</button>` : ''}
          ${canResume ? `<button type="button" class="btn-chip btn-resume" data-job-resume="${escapeHtml(j.id)}">▶ 이어하기 (${remCnt}건)</button>` : ''}
        </td>
      </tr>`;
    }).join('');
  }

  function formatVerifyDetailHtml(rawText) {
    const raw = String(rawText || '-').trim();
    if (!raw || raw === '-') return '<span class="muted-text">-</span>';
    const parts = raw.split(/\s*\|\s*/).map((s) => s.trim()).filter(Boolean);
    if (parts.length <= 1) {
      return `<div class="verify-main">${escapeHtml(raw)}</div>`;
    }
    const mainParts = [];
    const metaParts = [];
    parts.forEach((p, idx) => {
      if (idx === 0) {
        mainParts.push(p);
      } else if (/^(Drive ID|MD5|SHA|Size|Path|ID)=/i.test(p) || p.length > 26) {
        metaParts.push(p);
      } else {
        mainParts.push(p);
      }
    });
    const mainHtml = `<div class="verify-main">${escapeHtml(mainParts.join(' · '))}</div>`;
    const metaHtml = metaParts.length
      ? `<div class="verify-meta-row">${metaParts.map((m) => `<span class="verify-meta-chip">${escapeHtml(m)}</span>`).join('')}</div>`
      : '';
    return mainHtml + metaHtml;
  }

  function applyJobDetailColWidths(widthsPct) {
    const cols = document.querySelectorAll('#jobDetailColgroup col');
    if (cols.length !== 6 || !Array.isArray(widthsPct) || widthsPct.length !== 6) return;
    const sum = widthsPct.reduce((a, b) => a + b, 0) || 100;
    cols.forEach((col, idx) => {
      col.style.width = `${((widthsPct[idx] / sum) * 100).toFixed(2)}%`;
    });
  }

  function autoFitJobDetailColumns(items, forceReset = false) {
    if (forceReset) state.jobModalCustomCols = null;
    if (state.jobModalCustomCols && !forceReset) {
      applyJobDetailColWidths(state.jobModalCustomCols);
      return;
    }
    const list = Array.isArray(items) ? items : [];
    const p90Len = (arr, fallback) => {
      if (!arr.length) return fallback;
      const sorted = arr.slice().sort((a, b) => a - b);
      return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.9))];
    };

    const fileLens = list.map((it) => String(it.orig_name || '').length);
    const catLens = list.map((it) => String(it.category || '').length);
    const statusLens = list.map((it) => String(it.status || '').length);
    const methodLens = list.map((it) => String(it.method || '-').length);
    const verifyLens = list.map((it) => {
      const firstSeg = String(it.verify_detail || it.error || '-').split('|')[0].trim();
      return Math.min(120, firstSeg.length + (String(it.verify_detail || '').includes('|') ? 16 : 0));
    });

    const tableWrap = $('jobDetailTableWrap');
    const wrapW = Math.max(760, (tableWrap && tableWrap.clientWidth) ? tableWrap.clientWidth : 1120);

    // Compact fixed-purpose columns (category, status, promote/clean) scaled cleanly to container width
    const catPct = Math.min(10, Math.max(6.5, ((Math.max(6, p90Len(catLens, 6)) * 8 + 34) / wrapW) * 100));
    const statusPct = Math.min(9.5, Math.max(6.2, ((Math.max(5, p90Len(statusLens, 6)) * 8 + 38) / wrapW) * 100));
    const actionPct = Math.min(12.5, Math.max(8.5, (108 / wrapW) * 100));

    const flexPool = Math.max(66, 100 - catPct - statusPct - actionPct);
    const wFile = Math.min(54, Math.max(20, p90Len(fileLens, 30)));
    const wMethod = Math.min(36, Math.max(14, p90Len(methodLens, 22) * 0.85));
    const wVerify = Math.min(68, Math.max(24, p90Len(verifyLens, 46) * 0.9));
    const wSum = wFile + wMethod + wVerify;

    let filePct = (wFile / wSum) * flexPool;
    let methodPct = (wMethod / wSum) * flexPool;
    let verifyPct = (wVerify / wSum) * flexPool;

    // Clamp flexible columns so filename is never squished and method never wastes blank space
    filePct = Math.min(38, Math.max(22, filePct));
    methodPct = Math.min(25, Math.max(14, methodPct));
    verifyPct = Math.max(24, flexPool - filePct - methodPct);
    const total = filePct + catPct + statusPct + methodPct + verifyPct + actionPct;
    const normalized = [filePct, catPct, statusPct, methodPct, verifyPct, actionPct].map((v) => (v / total) * 100);
    applyJobDetailColWidths(normalized);
  }

  function updateJobModalSizeControls() {
    const sheet = $('modalJobSheet');
    const sizeBtn = $('btnJobModalSize');
    const resetBtn = $('btnJobModalResetSize');
    if (!sheet) return;
    const isMax = sheet.classList.contains('is-maximized');
    const hasCustom = Boolean(sheet.style.width || sheet.style.height);
    if (sizeBtn) {
      sizeBtn.textContent = isMax ? '🗗 보통 크기' : '⛶ 최대화';
      sizeBtn.title = isMax ? '보통 창 크기로 되돌리기' : '화면에 맞춰 최대화';
    }
    if (resetBtn) {
      resetBtn.classList.toggle('hidden', !hasCustom && !isMax);
    }
  }

  function restoreJobModalSize() {
    const sheet = $('modalJobSheet');
    if (!sheet) return;
    if (window.innerWidth <= 768) {
      sheet.classList.remove('is-maximized');
      sheet.style.width = '';
      sheet.style.height = '';
      updateJobModalSizeControls();
      return;
    }
    sheet.classList.toggle('is-maximized', state.jobModalMaximized);
    if (!state.jobModalMaximized) {
      try {
        const saved = JSON.parse(localStorage.getItem('nsm_job_modal_size') || 'null');
        if (saved && saved.w && saved.h) {
          const maxW = Math.floor(window.innerWidth * 0.96);
          const maxH = Math.floor(window.innerHeight * 0.94);
          const w = Math.min(maxW, Math.max(560, Number(saved.w)));
          const h = Math.min(maxH, Math.max(420, Number(saved.h)));
          sheet.style.width = `${w}px`;
          sheet.style.height = `${h}px`;
        }
      } catch {
        // Ignore malformed localStorage entry
      }
    }
    updateJobModalSizeControls();
  }

  function toggleJobModalMaximize() {
    const sheet = $('modalJobSheet');
    if (!sheet || window.innerWidth <= 768) return;
    state.jobModalMaximized = !sheet.classList.contains('is-maximized');
    sheet.classList.toggle('is-maximized', state.jobModalMaximized);
    localStorage.setItem('nsm_job_modal_max', state.jobModalMaximized ? '1' : '0');
    updateJobModalSizeControls();
    requestAnimationFrame(() => autoFitJobDetailColumns(getFilteredJobDetailItems()));
  }

  function resetJobModalSize() {
    const sheet = $('modalJobSheet');
    if (!sheet) return;
    state.jobModalMaximized = false;
    state.jobModalCustomCols = null;
    sheet.classList.remove('is-maximized');
    sheet.style.width = '';
    sheet.style.height = '';
    localStorage.removeItem('nsm_job_modal_size');
    localStorage.setItem('nsm_job_modal_max', '0');
    updateJobModalSizeControls();
    requestAnimationFrame(() => autoFitJobDetailColumns(getFilteredJobDetailItems(), true));
    showToast('↺ 작업 상세 창 크기와 열 간격을 기본값으로 복원했습니다.');
  }

  function getFilteredJobDetailItems() {
    const q = (state.activeModalSearch || '').trim().toLowerCase();
    const list = state.activeModalItems || [];
    if (!q) return list;
    return list.filter((it) => {
      const hay = `${it.orig_name || ''} ${it.category || ''} ${it.status || ''} ${it.method || ''} ${it.verify_detail || ''} ${it.error || ''}`.toLowerCase();
      return hay.includes(q);
    });
  }

  function renderJobDetailRows() {
    const j = state.activeModalJob;
    const filtered = getFilteredJobDetailItems();
    if (j) {
      const remCnt = Number(j.remaining_count || 0);
      const remTxt = remCnt > 0 ? ` · 미처리 ${remCnt}건` : '';
      const totalLoaded = (state.activeModalItems || []).length;
      const shownTxt = state.activeModalSearch
        ? `검색 ${filtered.length}/${totalLoaded}건`
        : `표시 ${totalLoaded}건`;
      $('modalJobSummary').textContent = `대상: ${j.target} | 방식: ${j.mode} (${j.cleanup_mode}) | 성공 ${j.ok_items} · 원본복귀 ${j.promoted_items} · 불가 ${j.unrecoverable_items} · 실패 ${j.fail_items}${remTxt} (${shownTxt})`;
    }
    const rows = filtered.map((it) => {
      const promoteTxt = it.promoted ? '✅ 원복' : '—';
      const cleanTxt = it.cleaned ? '🗑️ 정리' : '—';
      return `<tr>
        <th scope="row" class="job-col-file" title="${escapeHtml(it.orig_name)}">${escapeHtml(it.orig_name)}</th>
        <td class="job-col-cat"><span class="cat-pill">${escapeHtml(it.category || '-')}</span></td>
        <td class="job-col-status"><span class="status-badge status-${escapeHtml(it.status)}">${escapeHtml(it.status)}</span></td>
        <td class="job-col-method"><code class="job-method-code">${escapeHtml(it.method || '-')}</code></td>
        <td class="job-col-verify">${formatVerifyDetailHtml(it.verify_detail || it.error || '-')}</td>
        <td class="job-col-action"><div class="action-pair"><span>${promoteTxt}</span><span>${cleanTxt}</span></div></td>
      </tr>`;
    }).join('');
    $('modalJobItemsTbody').innerHTML = rows || '<tr><td colspan="6" class="empty-cell">해당 조건의 항목 기록 없음</td></tr>';
    requestAnimationFrame(() => autoFitJobDetailColumns(filtered));
  }

  async function openJobDetail(jobId, filterStatus = 'all') {
    try {
      const isNewJob = state.activeModalJobId !== jobId;
      state.activeModalJobId = jobId;
      state.activeModalStatus = filterStatus || 'all';
      if (isNewJob) {
        state.activeModalSearch = '';
        state.jobModalCustomCols = null;
        const searchEl = $('modalJobSearch');
        if (searchEl) searchEl.value = '';
      }
      document.querySelectorAll('#modalJobStatusPills .pill-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.jobStatus === state.activeModalStatus);
      });
      const qs = state.activeModalStatus !== 'all'
        ? `?limit=1000&status=${encodeURIComponent(state.activeModalStatus)}`
        : '?limit=1000';
      const res = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}${qs}`);
      const j = res.job;
      state.activeModalJob = j;
      state.activeModalItems = j.items || [];
      $('modalJobTitle').textContent = `작업 상세: ${j.id}`;
      const remCnt = Number(j.remaining_count || 0);
      const resumeBtn = $('btnJobResume');
      if (resumeBtn) {
        const showResume = (j.status === 'cancelled' || j.status === 'failed') && remCnt > 0;
        resumeBtn.classList.toggle('hidden', !showResume);
        resumeBtn.textContent = `▶ 중단 지점 이어하기 (${remCnt}건)`;
      }
      $('btnJobRetryFailed')?.classList.toggle('hidden', Number(j.fail_items || 0) <= 0);
      $('modalJobDetail')?.classList.remove('hidden');
      restoreJobModalSize();
      renderJobDetailRows();
    } catch (e) {
      showToast(`❌ 상세 조회 실패: ${e.message}`);
    }
  }

  async function downloadJobCsv(jobId) {
    if (!jobId) return;
    try {
      const res = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/export.csv`, {
        headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nsm_${jobId}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('📥 CSV 리포트를 저장했습니다.');
    } catch (e) {
      showToast(`❌ CSV 내보내기 실패: ${e.message}`);
    }
  }

  async function retryJobFailed(jobId) {
    if (!jobId) return;
    try {
      const res = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}/retry-failed`, { method: 'POST' });
      $('modalJobDetail')?.classList.add('hidden');
      const skipTxt = res.skipped_missing > 0 ? ` (누락 ${res.skipped_missing}건 제외)` : '';
      showToast(`↻ 실패 항목 ${res.queued_items}건 재시도 작업을 등록했습니다${skipTxt}.`);
      refreshStatus();
    } catch (e) {
      showToast(`❌ 재시도 요청 실패: ${e.message}`);
    }
  }

  // --- Settings & Audit ---
  async function loadSettingsAndAudit() {
    try {
      const [sRes, aRes] = await Promise.all([apiFetch('/api/settings'), apiFetch('/api/audit')]);
      const s = sRes.settings || {};
      const gc = sRes.gdrive_config || {};
      $('setWatchEnabled').checked = !!s.watch_enabled;
      $('setWatchInterval').value = s.watch_interval_min || 360;
      $('setWatchPaths').value = (s.watch_nas_paths || []).join(', ');
      $('setGdriveTps').value = s.gdrive_tps_limit || 1.2;
      $('setNasCleanup').value = s.nas_cleanup_mode || 'delete';
      if ($('setNasOverwrite')) $('setNasOverwrite').checked = !!s.nas_overwrite_existing;
      $('oauthStatusText').textContent = gc.has_custom_client_id
        ? '✅ 개인 Google OAuth Client ID 적용 중 (전용 고속 쿼터)'
        : '⚠️ 공용 rclone Client ID(202264815644) 사용 중 — 필요 시 개인 OAuth 키를 적용하면 분당 제한 없이 동작합니다.';

      const logs = aRes.logs || [];
      $('auditTbody').innerHTML = logs.slice(0, 40).map((l) => `<tr>
        <td>${escapeHtml(l.ts_kst)}</td>
        <td><code>${escapeHtml(l.action)}</code></td>
        <td>${escapeHtml(l.target)}</td>
        <td>${escapeHtml(l.status)}</td>
        <td>${escapeHtml(l.ip)}</td>
        <td class="muted-text">${escapeHtml(l.detail)}</td>
      </tr>`).join('') || '<tr><td colspan="6" class="empty-cell">감사 기록 없음</td></tr>';
    } catch {}
  }

  // --- Polling Lifecycle (Rule 5 Mobile Visibility) ---
  function adjustPollingSpeed(ms) {
    const target = Number(ms || 6000);
    if (state.pollIntervalMs === target && state.pollTimer) return;
    state.pollIntervalMs = target;
    if (state.token && !document.hidden) startPolling();
  }

  function startPolling() {
    stopPolling();
    if (!state.token || document.hidden) return;
    state.pollTimer = setInterval(() => {
      const today = getKstDateString();
      if (today !== state.lastKstDate) {
        state.lastKstDate = today;
      }
      if (!document.hidden && state.token) refreshStatus();
    }, state.pollIntervalMs || 6000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  // --- Event Listeners (Strict CSP: Zero Inline Handlers) ---
  function bindEvents() {
    $('btnGateTheme')?.addEventListener('click', toggleTheme);
    $('btnThemeToggle')?.addEventListener('click', toggleTheme);

    $('formGateLogin')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('gateLoginErrorMsg');
      errEl?.classList.add('hidden');
      try {
        const res = await apiFetch('/api/auth/login', {
          method: 'POST',
          body: { username: $('gateLoginUsername').value.trim(), password: $('gateLoginPassword').value },
        });
        state.token = res.token;
        localStorage.setItem('nsm_auth_token', res.token);
        showAuthenticatedShell();
        checkAppVersionUpdate();
      } catch (err) {
        if (errEl) {
          errEl.textContent = err.message;
          errEl.classList.remove('hidden');
        }
      }
    });

    $('btnLogout')?.addEventListener('click', async () => {
      try { await apiFetch('/api/auth/logout', { method: 'POST' }); } catch {}
      clearSessionAndShowGate();
    });

    $('btnRefreshAll')?.addEventListener('click', refreshStatus);
    $('btnRefreshJobs')?.addEventListener('click', refreshStatus);
    $('btnRefreshAudit')?.addEventListener('click', loadSettingsAndAudit);
    $('btnToggleTopbar')?.addEventListener('click', () => setTopbarCollapsed(!state.topbarCollapsed));
    $('btnQuickExpand')?.addEventListener('click', () => setTopbarCollapsed(false));
    $('btnFullscreen')?.addEventListener('click', () => setZenFullscreen(true));
    $('btnExitFullscreen')?.addEventListener('click', () => setZenFullscreen(false));

    $('btnNotifyPerm')?.addEventListener('click', async () => {
      if (!('Notification' in window)) return showToast('이 브라우저는 웹 알림을 지원하지 않습니다.');
      const p = await Notification.requestPermission();
      showToast(p === 'granted' ? '🔔 작업 완료 알림이 활성화되었습니다.' : '알림 권한이 거부되었습니다.');
    });

    $('btnPwaGuide')?.addEventListener('click', () => $('modalPwaGuide')?.classList.remove('hidden'));
    $('btnClosePwaModal')?.addEventListener('click', () => $('modalPwaGuide')?.classList.add('hidden'));
    $('btnPwaModalOk')?.addEventListener('click', () => $('modalPwaGuide')?.classList.add('hidden'));
    $('btnPwaBannerClose')?.addEventListener('click', () => {
      localStorage.setItem('nsm_pwa_dismissed', '1');
      $('pwaInstallBanner')?.classList.add('hidden');
    });

    const triggerInstall = async () => {
      if (deferredInstallPrompt) {
        deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        $('pwaInstallBanner')?.classList.add('hidden');
      } else {
        $('modalPwaGuide')?.classList.remove('hidden');
      }
    };
    $('btnPwaInstallBanner')?.addEventListener('click', triggerInstall);
    $('btnTriggerNativeInstall')?.addEventListener('click', triggerInstall);

    $('btnCloseWhatsNew')?.addEventListener('click', () => {
      localStorage.setItem('nsm_dismissed_update_version', CLIENT_VERSION);
      $('modalWhatsNew')?.classList.add('hidden');
    });
    $('btnWhatsNewConfirm')?.addEventListener('click', () => {
      localStorage.setItem('nsm_dismissed_update_version', CLIENT_VERSION);
      $('modalWhatsNew')?.classList.add('hidden');
    });
    $('btnCloseJobModal')?.addEventListener('click', () => $('modalJobDetail')?.classList.add('hidden'));
    $('btnJobModalOk')?.addEventListener('click', () => $('modalJobDetail')?.classList.add('hidden'));
    $('btnJobModalSize')?.addEventListener('click', toggleJobModalMaximize);
    $('btnJobModalResetSize')?.addEventListener('click', resetJobModalSize);
    $('btnJobAutoFit')?.addEventListener('click', () => {
      autoFitJobDetailColumns(getFilteredJobDetailItems(), true);
      showToast('📐 현재 항목 길이에 맞춰 열 간격을 자동 정리했습니다.');
    });
    $('modalJobHeader')?.addEventListener('dblclick', (e) => {
      if (e.target.closest('button')) return;
      toggleJobModalMaximize();
    });
    $('modalJobSearch')?.addEventListener('input', (e) => {
      state.activeModalSearch = e.target.value || '';
      renderJobDetailRows();
    });
    // Light-dismiss job modal only when both press and release occur on backdrop (prevents drag-resize accidental close)
    (() => {
      const bd = $('modalJobDetail');
      if (!bd) return;
      let pressedBackdrop = false;
      bd.addEventListener('pointerdown', (e) => { pressedBackdrop = e.target === bd; });
      bd.addEventListener('pointerup', (e) => {
        if (pressedBackdrop && e.target === bd) bd.classList.add('hidden');
        pressedBackdrop = false;
      });
    })();
    // Bottom-right corner pointer drag resize for job detail modal
    (() => {
      const handle = $('jobModalResizeHandle');
      const sheet = $('modalJobSheet');
      if (!handle || !sheet) return;
      handle.addEventListener('pointerdown', (e) => {
        if (window.innerWidth <= 768) return;
        e.preventDefault();
        const rect = sheet.getBoundingClientRect();
        const startX = e.clientX;
        const startY = e.clientY;
        const startW = rect.width;
        const startH = rect.height;
        state.jobModalMaximized = false;
        sheet.classList.remove('is-maximized');
        sheet.classList.add('is-resizing');
        localStorage.setItem('nsm_job_modal_max', '0');
        handle.setPointerCapture?.(e.pointerId);

        const onMove = (ev) => {
          const maxW = Math.floor(window.innerWidth * 0.96);
          const maxH = Math.floor(window.innerHeight * 0.94);
          // Modal is flex-centered, so dragging corner expands smoothly around center (* 2 delta feels 1:1 at handle)
          const nextW = Math.min(maxW, Math.max(560, Math.round(startW + (ev.clientX - startX) * 2)));
          const nextH = Math.min(maxH, Math.max(420, Math.round(startH + (ev.clientY - startY) * 2)));
          sheet.style.width = `${nextW}px`;
          sheet.style.height = `${nextH}px`;
        };
        const onUp = () => {
          sheet.classList.remove('is-resizing');
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
          window.removeEventListener('pointercancel', onUp);
          const finalRect = sheet.getBoundingClientRect();
          localStorage.setItem('nsm_job_modal_size', JSON.stringify({
            w: Math.round(finalRect.width),
            h: Math.round(finalRect.height),
          }));
          updateJobModalSizeControls();
          autoFitJobDetailColumns(getFilteredJobDetailItems());
        };
        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onUp);
      });
    })();
    // Column boundary pointer drag resize inside job detail table
    (() => {
      const table = $('jobDetailTable');
      if (!table) return;
      table.addEventListener('dblclick', (e) => {
        if (!e.target.closest('.col-resizer')) return;
        autoFitJobDetailColumns(getFilteredJobDetailItems(), true);
        showToast('📐 열 간격을 자동 정리했습니다.');
      });
      table.addEventListener('pointerdown', (e) => {
        const resizer = e.target.closest('.col-resizer');
        if (!resizer || window.innerWidth <= 768) return;
        e.preventDefault();
        const colIdx = Number(resizer.dataset.resizeCol);
        const cols = Array.from(document.querySelectorAll('#jobDetailColgroup col'));
        const ths = Array.from(table.querySelectorAll('thead th'));
        if (colIdx < 0 || colIdx >= cols.length - 1) return;
        const tableW = table.getBoundingClientRect().width || 1000;
        const startWidthsPct = ths.map((th) => (th.getBoundingClientRect().width / tableW) * 100);
        const startX = e.clientX;
        const sheet = $('modalJobSheet');
        resizer.classList.add('active');
        sheet?.classList.add('is-resizing');

        const minPct = [14, 5.5, 5.5, 10, 14, 7];
        const onMove = (ev) => {
          const deltaPct = ((ev.clientX - startX) / tableW) * 100;
          const pairSum = startWidthsPct[colIdx] + startWidthsPct[colIdx + 1];
          const minA = minPct[colIdx] || 6;
          const minB = minPct[colIdx + 1] || 6;
          const nextA = Math.min(pairSum - minB, Math.max(minA, startWidthsPct[colIdx] + deltaPct));
          const nextB = pairSum - nextA;
          const updated = startWidthsPct.slice();
          updated[colIdx] = nextA;
          updated[colIdx + 1] = nextB;
          state.jobModalCustomCols = updated;
          applyJobDetailColWidths(updated);
        };
        const onUp = () => {
          resizer.classList.remove('active');
          sheet?.classList.remove('is-resizing');
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
          window.removeEventListener('pointercancel', onUp);
        };
        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onUp);
      });
    })();
    window.addEventListener('resize', () => {
      if ($('modalJobDetail') && !$('modalJobDetail').classList.contains('hidden')) {
        restoreJobModalSize();
        autoFitJobDetailColumns(getFilteredJobDetailItems());
      }
    });
    $('btnJobExportCsv')?.addEventListener('click', () => downloadJobCsv(state.activeModalJobId));
    $('btnJobRetryFailed')?.addEventListener('click', () => retryJobFailed(state.activeModalJobId));
    $('btnJobResume')?.addEventListener('click', () => resumeJobById(state.activeModalJobId));
    $('btnHeroCancelJob')?.addEventListener('click', () => cancelJobById(state.currentActiveJobId));
    $('btnCollapsedCancelJob')?.addEventListener('click', () => cancelJobById(state.currentActiveJobId));
    $('btnNasCancelJob')?.addEventListener('click', () => cancelJobById(state.currentActiveJobId));
    $('btnGdriveCancelJob')?.addEventListener('click', () => cancelJobById(state.currentActiveJobId));
    $('btnCancelAllJobs')?.addEventListener('click', cancelAllJobs);
    $('modalJobStatusPills')?.addEventListener('click', (e) => {
      const p = e.target.closest('[data-job-status]');
      if (!p || !state.activeModalJobId) return;
      openJobDetail(state.activeModalJobId, p.dataset.jobStatus);
    });

    // Tab Switcher
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.dataset.tab)?.classList.add('active');
        if (btn.dataset.tab === 'gdriveTab') {
          const sel = $('gdriveDriveSelect');
          if (sel && sel.options.length <= 1) {
            loadGdriveDrives();
          }
        }
      });
    });

    // NAS Browsing, Filtering, Pagination & Selection
    $('btnNasUp')?.addEventListener('click', () => {
      const cur = $('nasPathInput').value.trim().replace(/\/+$/, '');
      const parts = cur.split('/').filter(Boolean);
      if (parts.length <= 1) browseNas('');
      else browseNas('/' + parts.slice(0, -1).join('/'));
    });
    $('nasDirChips')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-nas-dir]');
      if (btn) browseNas(btn.dataset.nasDir);
    });
    $('btnNasScan')?.addEventListener('click', scanNas);
    $('btnNasCancelScan')?.addEventListener('click', cancelNasScan);
    $('nasCategoryPills')?.addEventListener('click', (e) => {
      const p = e.target.closest('[data-cat]');
      if (!p) return;
      document.querySelectorAll('#nasCategoryPills .pill-btn').forEach((b) => b.classList.remove('active'));
      p.classList.add('active');
      state.nasFilterCat = p.dataset.cat;
      state.nasPage = 1;
      renderNasScanTable();
    });
    $('nasSearchInput')?.addEventListener('input', (e) => {
      state.nasSearch = e.target.value || '';
      state.nasPage = 1;
      renderNasScanTable();
    });
    $('nasRecFilter')?.addEventListener('change', (e) => {
      state.nasRecFilter = e.target.value || 'all';
      state.nasPage = 1;
      renderNasScanTable();
    });
    $('btnNasPrevPage')?.addEventListener('click', () => { state.nasPage -= 1; renderNasScanTable(); });
    $('btnNasNextPage')?.addEventListener('click', () => { state.nasPage += 1; renderNasScanTable(); });
    $('nasScanTbody')?.addEventListener('change', (e) => {
      if (!e.target.classList.contains('chk-nas-item')) return;
      if (e.target.checked) state.nasSelectedSet.add(e.target.value);
      else state.nasSelectedSet.delete(e.target.value);
      $('nasSelectedBadge').textContent = `선택 ${state.nasSelectedSet.size}건`;
    });
    $('chkNasAll')?.addEventListener('change', (e) => {
      const filtered = getFilteredScanItems('nas');
      filtered.forEach((it) => {
        if (e.target.checked) state.nasSelectedSet.add(it.path);
        else state.nasSelectedSet.delete(it.path);
      });
      renderNasScanTable();
    });
    $('btnNasRecoverAll')?.addEventListener('click', () => startRecoveryJob('nas', false));
    $('btnNasRecoverSelected')?.addEventListener('click', () => startRecoveryJob('nas', true));

    // Google Drive Navigation, Filtering, Pagination & Selection
    $('btnGdriveRefreshDrives')?.addEventListener('click', loadGdriveDrives);
    $('gdriveDriveSelect')?.addEventListener('change', (e) => {
      state.gdriveFolderStack = [];
      state.gdriveFolderId = 'root';
      state.gdriveFolderLabel = '전체 드라이브 (.nsm 검색)';
      $('gdriveFolderLabel').value = state.gdriveFolderLabel;
      updateGdriveNavButtons();
      loadGdriveFolders(e.target.value, 'root');
    });
    $('gdriveFolderChips')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-gd-fid]');
      if (!btn) return;
      state.gdriveFolderStack.push({ id: state.gdriveFolderId, label: state.gdriveFolderLabel });
      state.gdriveFolderId = btn.dataset.gdFid;
      state.gdriveFolderLabel = btn.dataset.gdFname;
      $('gdriveFolderLabel').value = `📂 ${btn.dataset.gdFname}`;
      updateGdriveNavButtons();
      loadGdriveFolders($('gdriveDriveSelect').value, btn.dataset.gdFid);
    });
    $('btnGdriveUp')?.addEventListener('click', () => {
      const prev = state.gdriveFolderStack.pop();
      if (!prev) return;
      state.gdriveFolderId = prev.id;
      state.gdriveFolderLabel = prev.label;
      $('gdriveFolderLabel').value = prev.id === 'root' ? prev.label : `📂 ${prev.label}`;
      updateGdriveNavButtons();
      loadGdriveFolders($('gdriveDriveSelect').value, prev.id);
    });
    $('btnGdriveRootReset')?.addEventListener('click', () => {
      state.gdriveFolderStack = [];
      state.gdriveFolderId = 'root';
      state.gdriveFolderLabel = '전체 드라이브 (.nsm 검색)';
      $('gdriveFolderLabel').value = state.gdriveFolderLabel;
      updateGdriveNavButtons();
      loadGdriveFolders($('gdriveDriveSelect').value, 'root');
    });
    $('btnGdriveScan')?.addEventListener('click', scanGdrive);
    $('btnGdriveCancelScan')?.addEventListener('click', cancelGdriveScan);
    $('gdriveCategoryPills')?.addEventListener('click', (e) => {
      const p = e.target.closest('[data-gd-cat]');
      if (!p) return;
      document.querySelectorAll('#gdriveCategoryPills .pill-btn').forEach((b) => b.classList.remove('active'));
      p.classList.add('active');
      state.gdriveFilterCat = p.dataset.gdCat;
      state.gdrivePage = 1;
      renderGdriveScanTable();
    });
    $('gdriveSearchInput')?.addEventListener('input', (e) => {
      state.gdriveSearch = e.target.value || '';
      state.gdrivePage = 1;
      renderGdriveScanTable();
    });
    $('gdriveRecFilter')?.addEventListener('change', (e) => {
      state.gdriveRecFilter = e.target.value || 'all';
      state.gdrivePage = 1;
      renderGdriveScanTable();
    });
    $('btnGdrivePrevPage')?.addEventListener('click', () => { state.gdrivePage -= 1; renderGdriveScanTable(); });
    $('btnGdriveNextPage')?.addEventListener('click', () => { state.gdrivePage += 1; renderGdriveScanTable(); });
    $('gdriveScanTbody')?.addEventListener('change', (e) => {
      if (!e.target.classList.contains('chk-gd-item')) return;
      if (e.target.checked) state.gdriveSelectedSet.add(e.target.value);
      else state.gdriveSelectedSet.delete(e.target.value);
      $('gdriveSelectedBadge').textContent = `선택 ${state.gdriveSelectedSet.size}건`;
    });
    $('chkGdriveAll')?.addEventListener('change', (e) => {
      const filtered = getFilteredScanItems('gdrive');
      filtered.forEach((it) => {
        if (e.target.checked) state.gdriveSelectedSet.add(it.file_id);
        else state.gdriveSelectedSet.delete(it.file_id);
      });
      renderGdriveScanTable();
    });
    $('btnGdriveRecoverAll')?.addEventListener('click', () => startRecoveryJob('gdrive', false));
    $('btnGdriveRecoverSelected')?.addEventListener('click', () => startRecoveryJob('gdrive', true));

    // Jobs Table Actions
    $('jobsTbody')?.addEventListener('click', async (e) => {
      const det = e.target.closest('[data-job-detail]');
      if (det) return openJobDetail(det.dataset.jobDetail);
      const can = e.target.closest('[data-job-cancel]');
      if (can) return cancelJobById(can.dataset.jobCancel);
      const resBtn = e.target.closest('[data-job-resume]');
      if (resBtn) return resumeJobById(resBtn.dataset.jobResume);
    });

    // Settings & OAuth Forms
    $('formSettings')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const paths = $('setWatchPaths').value.split(',').map((s) => s.trim()).filter(Boolean);
        await apiFetch('/api/settings', {
          method: 'PUT',
          body: {
            watch_enabled: $('setWatchEnabled').checked,
            watch_interval_min: Number($('setWatchInterval').value || 360),
            watch_nas_paths: paths,
            gdrive_tps_limit: Number($('setGdriveTps').value || 1.2),
            nas_cleanup_mode: $('setNasCleanup').value,
            nas_overwrite_existing: !!$('setNasOverwrite')?.checked,
          },
        });
        showToast('💾 복구 정책 및 자동 감시 설정이 저장되었습니다.');
        refreshStatus();
      } catch (err) {
        showToast(`❌ 저장 실패: ${err.message}`);
      }
    });

    $('formOAuth')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiFetch('/api/settings/gdrive-oauth', {
          method: 'PUT',
          body: { client_id: $('oauthClientId').value.trim(), client_secret: $('oauthClientSecret').value.trim() },
        });
        $('oauthClientSecret').value = '';
        showToast('🔐 개인 Google OAuth Client ID가 적용되었습니다.');
        loadSettingsAndAudit();
      } catch (err) {
        showToast(`❌ 적용 실패: ${err.message}`);
      }
    });

    // Keyboard Shortcuts (Rule 19)
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-backdrop').forEach((m) => m.classList.add('hidden'));
        if (state.isFullscreen) setZenFullscreen(false);
      } else if (e.altKey && (e.key === 'h' || e.key === 'H')) {
        e.preventDefault();
        setTopbarCollapsed(!state.topbarCollapsed);
      } else if (e.altKey && (e.key === 'f' || e.key === 'F')) {
        e.preventDefault();
        setZenFullscreen(!state.isFullscreen);
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        stopPolling();
      } else if (state.token) {
        checkAppVersionUpdate();
        refreshStatus();
        startPolling();
      }
    });
    window.addEventListener('pageshow', () => { if (state.token) refreshStatus(); });
  }

  async function init() {
    applyTheme(state.theme);
    setTopbarCollapsed(state.topbarCollapsed);
    bindEvents();

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {});
    }

    if (state.token) {
      try {
        await apiFetch('/api/auth/me');
        showAuthenticatedShell();
      } catch {
        // Explicit 401 handled inside apiFetch; network errors preserve token gracefully
      }
    }
    setTimeout(checkAppVersionUpdate, 1200);
  }

  document.addEventListener('DOMContentLoaded', init);
})();
