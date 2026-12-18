// ==========================================================================
// TARSPECTRA v2.5 — WORKSPACE CONTROLLER
// ==========================================================================

const state = {
  currentRoute: 'home',
  currentScan: null,
  historyScans: [],
  historySearch: '',
  historyStatusFilter: 'all',
  activeTab: 'findings',
  severityFilter: 'all',
  sourceFilter: 'all',
  searchQuery: '',
  sitemapQuery: '',
  sitemapMode: 'flowchart', // 'flowchart' | 'treelist'
  sitemapFilterType: 'all', // 'all' | 'forms' | 'params'
  collapsedSubs: new Set(),
  pollTimer: null,
  eventSource: null,
  matrixRainActive: true,
  aiStatus: { configured: false, model: '' },
  aiSummaryLoading: false,
  aiChatLoading: false,
  chatSessions: {}, // scanId -> { messages: [{role, text, error}], focusedFindingIndex: number|null }
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => document.querySelectorAll(selector);

const escapeHtml = (str) =>
  String(str ?? '').replace(/[&<>'"]/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[c])
  );

// ─────────────────────────────────────────────────────────────────────────────
// 0. CRIMSON MATRIX BACKGROUND RAIN
// ─────────────────────────────────────────────────────────────────────────────
(function initMatrixRain() {
  const canvas = $('#matrix-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  let width = (canvas.width = window.innerWidth);
  let height = (canvas.height = window.innerHeight);

  const CHARS =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%&*<>/\\|[]{}' +
    'アイウエオカキクケコサシスセソタチツテトナニヌネノ';

  const FONT_SIZE = 14;
  let cols = Math.floor(width / FONT_SIZE);
  let drops = [];

  function initDrops() {
    cols = Math.floor(width / FONT_SIZE);
    drops = Array.from({ length: cols }, () => ({
      y: Math.random() * -100,
      speed: 0.28 + Math.random() * 0.65,
      bright: Math.random() > 0.86,
    }));
  }
  initDrops();

  window.addEventListener('resize', () => {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
    initDrops();
  });

  let lastFrame = 0;
  const FRAME_MS = 1000 / 26;

  function render(now) {
    requestAnimationFrame(render);
    if (!state.matrixRainActive) return;
    if (now - lastFrame < FRAME_MS) return;
    lastFrame = now;

    ctx.fillStyle = 'rgba(5, 5, 8, 0.08)';
    ctx.fillRect(0, 0, width, height);

    for (let i = 0; i < drops.length; i++) {
      const drop = drops[i];
      const char = CHARS[Math.floor(Math.random() * CHARS.length)];
      const x = i * FONT_SIZE;
      const y = drop.y * FONT_SIZE;

      if (drop.bright && drop.y > 1) {
        ctx.shadowBlur = 10;
        ctx.shadowColor = '#ff2e4c';
        ctx.fillStyle = '#fecaca';
        ctx.font = `600 ${FONT_SIZE}px "JetBrains Mono", monospace`;
      } else {
        ctx.shadowBlur = 0;
        const alpha = 0.45 + Math.random() * 0.45;
        ctx.fillStyle = `rgba(220, 38, 38, ${alpha})`;
        ctx.font = `${FONT_SIZE}px "JetBrains Mono", monospace`;
      }

      ctx.fillText(char, x, y);

      if (y > height && Math.random() > 0.975) {
        drop.y = 0;
        drop.speed = 0.28 + Math.random() * 0.65;
        drop.bright = Math.random() > 0.86;
      }

      drop.y += drop.speed;
    }
  }
  requestAnimationFrame(render);

  const toggleBtn = $('#toggle-rain');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      state.matrixRainActive = !state.matrixRainActive;
      if (!state.matrixRainActive) {
        ctx.clearRect(0, 0, width, height);
        canvas.style.opacity = '0';
      } else {
        canvas.style.opacity = '';
      }
      toggleBtn.classList.toggle('rain-active', state.matrixRainActive);
    });
  }
})();

// ─────────────────────────────────────────────────────────────────────────────
// 1. API REQUEST WRAPPER
// ─────────────────────────────────────────────────────────────────────────────
async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(body.error || 'Server returned an error.');
  }
  return body;
}

function showMessage(text = '', type = '') {
  const el = $('#form-message');
  el.textContent = text;
  el.className = `form-message ${type}`;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. LIVE STATUS & SSE LOG STREAMING
// ─────────────────────────────────────────────────────────────────────────────
function updateProgress(scan) {
  const panel = $('#status-panel');
  panel.classList.remove('hidden');

  const status = scan.status || 'queued';
  $('#scan-status').textContent = status.toUpperCase();
  $('#status-stage').textContent = scan.error || scan.stage || 'In progress…';

  const dot = $('#status-dot');
  dot.className = `status-dot ${status === 'completed' ? 'complete' : status === 'failed' ? 'failed' : ''}`;

  const prog = scan.progress || {};
  const found = prog.pages_found || 0;
  const scanned = prog.pages_scanned || 0;
  const subs = prog.subdomains_found || 0;
  const findings = prog.total_findings || 0;

  $('#metric-subdomains').textContent = subs;
  $('#metric-pages-found').textContent = found;
  $('#metric-pages-scanned').textContent = scanned;
  $('#metric-findings').textContent = findings;

  const pct =
    status === 'completed'
      ? 100
      : found > 0
      ? Math.min(92, Math.max(8, Math.round((scanned / found) * 100)))
      : 8;

  $('#progress-fill').style.width = `${pct}%`;
}

function startSseStream(scanId) {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }

  const logBox = $('#log-output');
  logBox.textContent = '';

  const es = new EventSource(`/api/scans/${scanId}/stream`);
  state.eventSource = es;

  es.addEventListener('message', (e) => {
    try {
      const data = JSON.parse(e.data);
      if (data.log) {
        logBox.textContent += data.log + '\n';
        logBox.scrollTop = logBox.scrollHeight;
      }
    } catch (_) {}
  });

  es.addEventListener('done', () => {
    es.close();
    state.eventSource = null;
  });

  es.onerror = () => {
    es.close();
    state.eventSource = null;
  };
}

$('#toggle-log-btn').addEventListener('click', () => {
  const drawer = $('#log-drawer');
  drawer.classList.toggle('hidden');
});
$('#clear-log-btn').addEventListener('click', () => {
  $('#log-output').textContent = '';
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. SEPARATE VIEW 1: SITE MAP FLOWCHART & HIERARCHY
// ─────────────────────────────────────────────────────────────────────────────

function renderFlowchart(sitemap) {
  const container = $('#flowchart-canvas-view');
  if (!container || !sitemap || !sitemap.subdomains) return;

  const query = state.sitemapQuery.trim().toLowerCase();
  const filterType = state.sitemapFilterType;
  const subEntries = Object.entries(sitemap.subdomains);

  if (!subEntries.length) {
    container.innerHTML = '<p class="empty-state">No attack surface discovered yet.</p>';
    return;
  }

  const rootDomain = sitemap.root_domain || 'Apex Target';

  let branchesHtml = '';
  let visibleSubCount = 0;
  let visibleEpCount = 0;

  for (const [host, info] of subEntries) {
    const endpoints = (info.endpoints || []).filter((ep) => {
      // 1. Text search filter
      if (query) {
        const matchesQuery =
          host.includes(query) ||
          ep.path.toLowerCase().includes(query) ||
          ep.path_with_query.toLowerCase().includes(query) ||
          (ep.params || []).some((p) => p.toLowerCase().includes(query));
        if (!matchesQuery) return false;
      }
      // 2. Quick type filter
      if (filterType === 'forms' && ep.forms_count === 0) return false;
      if (filterType === 'params' && (!ep.params || ep.params.length === 0)) return false;
      return true;
    });

    if (query && !host.includes(query) && !endpoints.length) {
      continue;
    }

    visibleSubCount++;
    visibleEpCount += endpoints.length;

    const isCollapsed = state.collapsedSubs.has(host);
    const status = info.status_code || 200;
    const statusClass =
      status === 200 ? 'status-200' : String(status).startsWith('3') ? 'status-300' : status > 0 ? 'status-400' : 'status-unknown';

    let epCardsHtml = '';
    if (endpoints.length === 0) {
      epCardsHtml = `<div class="fc-leaf-node fc-empty-leaf"><span class="fc-leaf-path">No matching endpoints under filter</span></div>`;
    } else {
      epCardsHtml = endpoints
        .map((ep) => {
          const method = ep.forms_count > 0 ? 'POST' : 'GET';
          const methodClass = ep.forms_count > 0 ? 'method-post' : 'method-get';
          const epStatus = ep.status_code || 200;
          const statusBadge = `<span class="status-pill ${epStatus === 200 ? 'status-200' : 'status-300'}">${epStatus}</span>`;
          const paramBadge = (ep.params || []).length
            ? `<span class="param-pill" title="Parameters: ${escapeHtml(ep.params.join(', '))}">?${escapeHtml(ep.params.join(','))}</span>`
            : '';
          const formBadge = ep.forms_count > 0
            ? `<span class="form-pill" title="${ep.forms_count} HTML Form(s)">Form: ${ep.forms_count}</span>`
            : '';

          return `
          <div class="fc-leaf-node">
            <div class="fc-leaf-head">
              <span class="method-badge ${methodClass}">${method}</span>
              <span class="fc-leaf-path" title="${escapeHtml(ep.url)}">${escapeHtml(ep.path_with_query || ep.path || '/')}</span>
            </div>
            <div class="fc-leaf-meta">
              ${paramBadge}
              ${formBadge}
              ${statusBadge}
              <button type="button" class="tiny-btn copy-url-btn" data-url="${escapeHtml(ep.url)}" title="Copy full URL">Copy</button>
              <a href="${escapeHtml(ep.url)}" target="_blank" rel="noopener noreferrer" class="fc-ext-link" title="Open in browser">↗</a>
            </div>
          </div>`;
        })
        .join('');
    }

    branchesHtml += `
    <div class="fc-branch ${isCollapsed ? 'collapsed' : ''}" data-host="${escapeHtml(host)}">
      <div class="fc-branch-connector"></div>
      <div class="fc-sub-node">
        <div class="fc-sub-header" data-toggle-host="${escapeHtml(host)}">
          <span class="fc-toggle-arrow">${isCollapsed ? '▶' : '▼'}</span>
          <span class="fc-sub-icon"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg></span>
          <span class="fc-sub-name">${escapeHtml(host)}</span>
          ${info.is_target_host ? '<span class="badge-target-host">Target Apex</span>' : ''}
          ${info.server ? `<span class="subdomain-server">${escapeHtml(info.server)}</span>` : ''}
          <div class="fc-sub-badges">
            <span class="status-pill ${statusClass}">${status > 0 ? status : 'Passive'}</span>
            <span class="ep-count-pill">${endpoints.length} endpoints</span>
          </div>
        </div>
        <div class="fc-leaf-container ${isCollapsed ? 'hidden' : ''}">
          ${epCardsHtml}
        </div>
      </div>
    </div>`;
  }

  container.innerHTML = `
  <div class="flowchart-tree">
    <div class="fc-root-node">
      <div class="fc-root-badge">Apex Domain Root</div>
      <div class="fc-root-title">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
        <span class="fc-root-domain">${escapeHtml(rootDomain)}</span>
      </div>
      <div class="fc-root-stats">
        <span class="fc-stat-pill"><strong>${visibleSubCount}</strong> Subdomains</span>
        <span class="fc-stat-pill"><strong>${visibleEpCount}</strong> Endpoints</span>
      </div>
      <div class="fc-stem-line"></div>
    </div>

    <!-- Subdomain Flowchart Branches -->
    <div class="fc-branches-wrapper">
      ${branchesHtml || '<p class="empty-state">No matching endpoints found in flowchart.</p>'}
    </div>
  </div>`;

  // Bind toggle clicks on subdomain nodes in flowchart
  $$('#flowchart-canvas-view [data-toggle-host]').forEach((header) => {
    header.addEventListener('click', () => {
      const host = header.dataset.toggleHost;
      if (state.collapsedSubs.has(host)) {
        state.collapsedSubs.delete(host);
      } else {
        state.collapsedSubs.add(host);
      }
      renderFlowchart(sitemap);
    });
  });

  // Bind copy URL buttons in flowchart
  $$('#flowchart-canvas-view .copy-url-btn').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      navigator.clipboard.writeText(btn.dataset.url);
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = prev), 1500);
    });
  });
}

function renderSiteMap(sitemap) {
  if (!sitemap || !sitemap.subdomains) return;

  $('#sitemap-root-domain').textContent = sitemap.root_domain || 'Target Domain';
  $('#sitemap-total-subs').textContent = sitemap.total_subdomains || 0;
  $('#sitemap-total-eps').textContent = sitemap.total_endpoints || 0;
  $('#sitemap-count-pill').textContent = `${sitemap.total_subdomains} subs / ${sitemap.total_endpoints} eps`;

  // 1. Render Visual Flowchart
  renderFlowchart(sitemap);

  // 2. Render Classic List View
  const listContainer = $('#subdomains-tree-list');
  const query = state.sitemapQuery.trim().toLowerCase();
  const filterType = state.sitemapFilterType;
  const subEntries = Object.entries(sitemap.subdomains);

  if (!subEntries.length) {
    listContainer.innerHTML = '<p class="empty-state">No subdomains discovered.</p>';
    return;
  }

  const html = subEntries
    .map(([host, info]) => {
      const endpoints = (info.endpoints || []).filter((ep) => {
        if (query) {
          const matchQuery =
            host.includes(query) ||
            ep.path.toLowerCase().includes(query) ||
            ep.path_with_query.toLowerCase().includes(query) ||
            (ep.params || []).some((p) => p.toLowerCase().includes(query));
          if (!matchQuery) return false;
        }
        if (filterType === 'forms' && ep.forms_count === 0) return false;
        if (filterType === 'params' && (!ep.params || ep.params.length === 0)) return false;
        return true;
      });

      if (query && !host.includes(query) && !endpoints.length) {
        return '';
      }

      const isCollapsed = state.collapsedSubs.has(host);
      const status = info.status_code;
      const statusClass =
        status === 200 ? 'status-200' : String(status).startsWith('3') ? 'status-300' : status > 0 ? 'status-400' : 'status-unknown';

      const endpointsHtml = endpoints
        .map((ep) => {
          const methodClass = ep.forms_count > 0 ? 'method-post' : 'method-get';
          const methodLabel = ep.forms_count > 0 ? 'POST' : 'GET';
          const epStatus = ep.status_code || 200;
          const paramsBadge = (ep.params || []).length
            ? `<span class="param-pill" title="Parameters: ${escapeHtml(ep.params.join(', '))}">?${escapeHtml(ep.params.join(', '))}</span>`
            : '';
          const formBadge = ep.forms_count > 0 ? `<span class="form-pill">Forms: ${ep.forms_count}</span>` : '';

          return `
          <div class="endpoint-row">
            <div class="endpoint-left">
              <span class="method-badge ${methodClass}">${methodLabel}</span>
              <a href="${escapeHtml(ep.url)}" target="_blank" rel="noopener noreferrer" class="endpoint-path" title="${escapeHtml(ep.url)}">
                ${escapeHtml(ep.path_with_query || ep.path || '/')}
              </a>
            </div>
            <div class="endpoint-right">
              ${paramsBadge}
              ${formBadge}
              <span class="status-pill ${epStatus === 200 ? 'status-200' : 'status-300'}">${epStatus}</span>
              <button type="button" class="tiny-btn copy-url-btn" data-url="${escapeHtml(ep.url)}" title="Copy full URL">Copy</button>
            </div>
          </div>`;
        })
        .join('');

      return `
      <article class="subdomain-card ${isCollapsed ? 'collapsed' : ''}" data-host="${escapeHtml(host)}">
        <div class="subdomain-header">
          <div class="subdomain-title-group">
            <span class="subdomain-toggle-icon">${isCollapsed ? '▶' : '▼'}</span>
            <span class="subdomain-host"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:6px;vertical-align:-2px"><circle cx="12" cy="12" r="10"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>${escapeHtml(host)}</span>
            ${info.is_target_host ? '<span class="badge-target-host">Target Apex</span>' : ''}
            ${info.server ? `<span class="subdomain-server">Server: ${escapeHtml(info.server)}</span>` : ''}
          </div>
          <div class="subdomain-badges">
            ${status > 0 ? `<span class="status-pill ${statusClass}">${status}</span>` : '<span class="status-pill status-unknown">Passive</span>'}
            <span class="ep-count-pill">${endpoints.length} endpoints</span>
          </div>
        </div>
        <div class="endpoints-list ${isCollapsed ? 'hidden' : ''}">
          ${endpointsHtml || '<p class="empty-state">No matching endpoints under this subdomain.</p>'}
        </div>
      </article>`;
    })
    .join('');

  listContainer.innerHTML = html || '<p class="empty-state">No subdomains or endpoints match filter.</p>';

  $$('#subdomains-tree-list .subdomain-header').forEach((hdr) => {
    hdr.addEventListener('click', () => {
      const card = hdr.closest('.subdomain-card');
      const host = card.dataset.host;
      if (state.collapsedSubs.has(host)) {
        state.collapsedSubs.delete(host);
      } else {
        state.collapsedSubs.add(host);
      }
      renderSiteMap(sitemap);
    });
  });

  $$('#subdomains-tree-list .copy-url-btn').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      navigator.clipboard.writeText(btn.dataset.url);
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = prev), 1500);
    });
  });
}

// Flowchart vs List View Switcher
$('#sitemap-flowchart-btn').addEventListener('click', () => {
  state.sitemapMode = 'flowchart';
  $('#sitemap-flowchart-btn').classList.add('active');
  $('#sitemap-treelist-btn').classList.remove('active');
  $('#sitemap-flowchart-container').classList.remove('hidden');
  $('#subdomains-tree-list').classList.add('hidden');
});

$('#sitemap-treelist-btn').addEventListener('click', () => {
  state.sitemapMode = 'treelist';
  $('#sitemap-treelist-btn').classList.add('active');
  $('#sitemap-flowchart-btn').classList.remove('active');
  $('#subdomains-tree-list').classList.remove('hidden');
  $('#sitemap-flowchart-container').classList.add('hidden');
});

// Quick Filters (All / Forms Only / Parameters Only)
$$('.sm-qfilter').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.sitemapFilterType = btn.dataset.qfilter;
    $$('.sm-qfilter').forEach((b) => b.classList.toggle('active', b === btn));
    if (state.currentScan?.sitemap) {
      renderSiteMap(state.currentScan.sitemap);
    }
  });
});

$('#expand-all-subs').addEventListener('click', () => {
  state.collapsedSubs.clear();
  if (state.currentScan?.sitemap) {
    renderSiteMap(state.currentScan.sitemap);
  }
});

$('#collapse-all-subs').addEventListener('click', () => {
  if (state.currentScan?.sitemap?.subdomains) {
    Object.keys(state.currentScan.sitemap.subdomains).forEach((h) => state.collapsedSubs.add(h));
    renderSiteMap(state.currentScan.sitemap);
  }
});

$('#sitemap-search').addEventListener('input', (e) => {
  state.sitemapQuery = e.target.value;
  if (state.currentScan?.sitemap) {
    renderSiteMap(state.currentScan.sitemap);
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// 5. SEPARATE VIEW 2: TRUE-POSITIVE VULNERABILITY REPORT
// ─────────────────────────────────────────────────────────────────────────────
function isInformationalFinding(f) {
  const sev = (f.severity || 'low').toLowerCase();
  if (sev === 'info') return true;
  const fid = (f.id || '').toLowerCase();
  if (fid === 'cookie_without_samesite') return true;
  const title = String(f.title || f.type || '').toLowerCase();
  return (
    title.includes('cookie missing samesite attribute') ||
    title.includes('nikto cannot test http/3 over quic')
  );
}

function groupConsolidatedFindings(rawFindings) {
  const groups = new Map();

  rawFindings.forEach((f, idx) => {
    if (isInformationalFinding(f)) return;

    const sev = (f.severity || 'low').toLowerCase();
    const src = (f.source || 'passive').toLowerCase();
    const title = f.title || f.type || 'Security Signal';
    const key = `${src}::${title.toLowerCase()}`;

    const urls = [];
    for (const u of f.affected_urls || f.sample_urls || []) {
      if (u && !urls.includes(u)) urls.push(u);
    }
    const primaryUrl = f.url || f.uri || '';
    if (primaryUrl && !urls.includes(primaryUrl)) {
      urls.push(primaryUrl);
    }

    if (!groups.has(key)) {
      groups.set(key, {
        firstIndex: idx,
        sev,
        src,
        title,
        conf: f.confidence || 'Medium',
        scope: f.scope || 'Audited Resource',
        primaryUrl,
        evidence: String(f.evidence || 'Verified through active response evaluation.').replace(
          /\s*\(Observed across \d+ crawled pages on [^)]+\)\s*$/,
          ''
        ),
        remediation: f.remediation || 'Apply defense-in-depth hardening to the affected component.',
        curlCmd: f.curl_command || '',
        affectedUrls: [],
        seenUrls: new Set(),
      });
    }

    const group = groups.get(key);
    for (const u of urls) {
      if (!group.seenUrls.has(u)) {
        group.seenUrls.add(u);
        group.affectedUrls.push(u);
      }
    }
    if (!group.curlCmd && f.curl_command) {
      group.curlCmd = f.curl_command;
    }
  });

  return Array.from(groups.values());
}

function renderSeverityBarWidget(containerEl, { high = 0, medium = 0, low = 0 }, onSelectSeverity = null) {
  if (!containerEl) return;
  const total = high + medium + low;
  if (total === 0) {
    containerEl.innerHTML = `
      <div class="severity-bar-widget">
        <div class="sev-bar-track"></div>
        <div class="sev-bar-legend"><span>No actionable vulnerabilities recorded</span></div>
      </div>`;
    return;
  }

  const pct = (val) => ((val / total) * 100).toFixed(1);
  containerEl.innerHTML = `
    <div class="severity-bar-widget">
      <div class="sev-bar-track" role="img" aria-label="Severity distribution: ${high} high, ${medium} medium, ${low} low">
        ${high > 0 ? `<div class="sev-bar-seg sev-seg-high" style="width:${pct(high)}%" data-sev-pick="high" title="High/Critical: ${high}"></div>` : ''}
        ${medium > 0 ? `<div class="sev-bar-seg sev-seg-medium" style="width:${pct(medium)}%" data-sev-pick="medium" title="Medium: ${medium}"></div>` : ''}
        ${low > 0 ? `<div class="sev-bar-seg sev-seg-low" style="width:${pct(low)}%" data-sev-pick="low" title="Low: ${low}"></div>` : ''}
      </div>
      <div class="sev-bar-legend">
        <button type="button" class="sev-legend-item" data-sev-pick="high"><span class="sev-dot high"></span>High / Critical: <strong>${high}</strong></button>
        <button type="button" class="sev-legend-item" data-sev-pick="medium"><span class="sev-dot medium"></span>Medium: <strong>${medium}</strong></button>
        <button type="button" class="sev-legend-item" data-sev-pick="low"><span class="sev-dot low"></span>Low: <strong>${low}</strong></button>
        <button type="button" class="sev-legend-item" data-sev-pick="all">Total Unique: <strong>${total}</strong></button>
      </div>
    </div>`;

  if (onSelectSeverity) {
    containerEl.querySelectorAll('[data-sev-pick]').forEach((el) => {
      el.addEventListener('click', () => onSelectSeverity(el.dataset.sevPick));
    });
  }
}

function renderFindings(scan) {
  const rawFindings = scan.consolidated_findings || [];
  const groupedFindings = groupConsolidatedFindings(rawFindings);

  $('#findings-count-pill').textContent = groupedFindings.length;
  $('#metric-findings').textContent = groupedFindings.length;
  const navBadge = $('#nav-findings-badge');
  if (navBadge) {
    navBadge.textContent = groupedFindings.length;
    navBadge.classList.toggle('hidden', groupedFindings.length === 0);
  }

  let highCnt = 0;
  let medCnt = 0;
  let lowCnt = 0;
  let toolHits = 0;
  for (const g of groupedFindings) {
    if (g.sev === 'critical' || g.sev === 'high') highCnt++;
    else if (g.sev === 'medium') medCnt++;
    else lowCnt++;
    if (['nuclei', 'nikto', 'nmap', 'sqlmap', 'shodan'].includes(g.src)) toolHits++;
  }

  $('#cnt-high').textContent = highCnt;
  $('#cnt-medium').textContent = medCnt;
  $('#cnt-low').textContent = lowCnt;
  $('#cnt-tools').textContent = toolHits;

  renderSeverityBarWidget(
    $('#report-severity-bar'),
    { high: highCnt, medium: medCnt, low: lowCnt },
    (sev) => {
      state.severityFilter = sev;
      $$('#severity-filters .f-pill').forEach((b) => b.classList.toggle('active', b.dataset.severity === sev));
      renderFindings(scan);
    }
  );

  const container = $('#finding-list');
  const search = state.searchQuery.trim().toLowerCase();

  const filtered = groupedFindings.filter((g) => {
    const matchSev = state.severityFilter === 'all' || g.sev === state.severityFilter;
    const matchSrc = state.sourceFilter === 'all' || g.src.includes(state.sourceFilter);
    const searchable = `${g.title} ${g.primaryUrl} ${g.affectedUrls.join(' ')} ${g.evidence} ${g.remediation} ${g.src}`.toLowerCase();
    const matchSearch = !search || searchable.includes(search);
    return matchSev && matchSrc && matchSearch;
  });

  if (!filtered.length) {
    container.innerHTML = '<p class="empty-state">No vulnerabilities match current filter criteria.</p>';
    return;
  }

  container.innerHTML = filtered
    .map((g) => {
      const curlBlock = g.curlCmd
        ? `<div class="curl-repro-block">
             <code>${escapeHtml(g.curlCmd)}</code>
             <button type="button" class="tiny-btn copy-curl-btn" data-curl="${escapeHtml(g.curlCmd)}">Copy cURL</button>
           </div>`
        : '';

      const urlsCount = g.affectedUrls.length;
      const urlItemsHtml = g.affectedUrls
        .map(
          (u) => `
          <li class="affected-url-item">
            <a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">${escapeHtml(u)}</a>
            <button type="button" class="tiny-btn copy-url-btn" data-url="${escapeHtml(u)}">Copy</button>
          </li>`
        )
        .join('');

      const affectedUrlsBlock = urlsCount
        ? `<details class="affected-urls-box" open>
             <summary>Affected URLs (${urlsCount})</summary>
             <ul class="affected-urls-list">${urlItemsHtml}</ul>
           </details>`
        : '';

      return `
      <article class="finding-card" data-severity="${escapeHtml(g.sev)}">
        <div class="finding-header-row">
          <div class="finding-topline">
            <span class="sev-badge ${escapeHtml(g.sev)}">${escapeHtml(g.sev.toUpperCase())}</span>
            <span class="source-badge">${escapeHtml(g.src.toUpperCase())}</span>
            <span class="conf-badge">${escapeHtml(g.conf)}</span>
            <span class="scope-badge">${escapeHtml(g.scope)}</span>
            ${urlsCount > 1 ? `<span class="affected-count-badge">${urlsCount} URLs</span>` : ''}
          </div>
          <button type="button" class="ask-ai-finding-btn" data-finding-index="${g.firstIndex}">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
            Ask AI
          </button>
        </div>
        <h3>${escapeHtml(g.title)}</h3>
        <div class="finding-evidence-block">${escapeHtml(g.evidence)}</div>
        ${curlBlock}
        <details class="finding-remediation" open>
          <summary>Remediation Guidance</summary>
          <p>${escapeHtml(g.remediation)}</p>
        </details>
        ${affectedUrlsBlock}
      </article>`;
    })
    .join('');

  $$('#finding-list .copy-curl-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(btn.dataset.curl);
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = 'Copy cURL'), 1500);
    });
  });

  $$('#finding-list .copy-url-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(btn.dataset.url);
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = 'Copy'), 1500);
    });
  });

  $$('.ask-ai-finding-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = parseInt(btn.dataset.findingIndex, 10);
      if (!Number.isNaN(idx)) {
        openAiDrawer({ findingIndex: idx });
      }
    });
  });
}

function switchMainTab(tabName) {
  state.activeTab = tabName === 'sitemap' ? 'sitemap' : 'findings';
  const tabs = {
    findings: { btn: '#tab-findings-btn', view: '#findings-view' },
    sitemap: { btn: '#tab-sitemap-btn', view: '#sitemap-view' },
  };
  for (const [name, sel] of Object.entries(tabs)) {
    const active = name === state.activeTab;
    const btnEl = $(sel.btn);
    const viewEl = $(sel.view);
    if (btnEl) {
      btnEl.classList.toggle('active', active);
      btnEl.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    if (viewEl) {
      viewEl.classList.toggle('active', active);
      viewEl.classList.toggle('hidden', !active);
    }
  }
}

$('#tab-sitemap-btn')?.addEventListener('click', () => switchMainTab('sitemap'));
$('#tab-findings-btn')?.addEventListener('click', () => switchMainTab('findings'));

$('#finding-search').addEventListener('input', (e) => {
  state.searchQuery = e.target.value;
  if (state.currentScan) renderFindings(state.currentScan);
});

$('#severity-filters').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-severity]');
  if (!btn) return;
  state.severityFilter = btn.dataset.severity;
  $$('#severity-filters .f-pill').forEach((b) => b.classList.toggle('active', b === btn));
  if (state.currentScan) renderFindings(state.currentScan);
});

$('#source-filters').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-source]');
  if (!btn) return;
  state.sourceFilter = btn.dataset.source;
  $$('#source-filters .f-pill').forEach((b) => b.classList.toggle('active', b === btn));
  if (state.currentScan) renderFindings(state.currentScan);
});

$('#download-sitemap-btn').addEventListener('click', () => {
  if (state.currentScan?.id) {
    window.location.assign(`/api/scans/${state.currentScan.id}/download-sitemap`);
  }
});
$('#download-report-btn').addEventListener('click', () => {
  if (state.currentScan?.id) {
    window.location.assign(`/api/scans/${state.currentScan.id}/download`);
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// 6. SCAN LIFECYCLE, ROUTER & POLLING
// ─────────────────────────────────────────────────────────────────────────────
function onScanLoaded(scan) {
  state.currentScan = scan;
  if (scan?.id) {
    try {
      sessionStorage.setItem('tarspectra_active_scan', scan.id);
    } catch (_) {}
  }
  updateProgress(scan);

  const hasScan = Boolean(scan && scan.id);
  $('#results-panel')?.classList.toggle('hidden', !hasScan);
  $('#report-empty-state')?.classList.toggle('hidden', hasScan);
  $('#ai-summary-card')?.classList.toggle('hidden', !hasScan);
  $('#ai-report-empty-state')?.classList.toggle('hidden', hasScan);

  if (hasScan) {
    if (scan.sitemap) renderSiteMap(scan.sitemap);
    renderFindings(scan);
    renderAiSummary(scan);
    populateScanSelectors();
  }
  syncAiDrawerContext();
}

async function selectScan(scanId) {
  if (!scanId) return null;
  const scan = await api(`/api/scans/${scanId}`);
  onScanLoaded(scan);
  return scan;
}

async function pollScan(scanId) {
  clearTimeout(state.pollTimer);
  try {
    const scan = await api(`/api/scans/${scanId}`);
    state.currentScan = scan;
    updateProgress(scan);
    await loadHistory();

    if (scan.status === 'completed') {
      $('#start-scan').disabled = false;
      showMessage('Scan complete. Open Report or AI Report to review findings.', 'success');
      $('#scan-open-report-btn')?.classList.remove('hidden');
      $('#scan-open-ai-btn')?.classList.remove('hidden');
      onScanLoaded(scan);
      return;
    }

    if (scan.status === 'failed') {
      $('#start-scan').disabled = false;
      showMessage(scan.error || 'Scan encountered a failure.', '');
      return;
    }

    state.pollTimer = setTimeout(() => pollScan(scanId), 1200);
  } catch (err) {
    $('#start-scan').disabled = false;
    showMessage(err.message);
  }
}

$('#scan-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#start-scan');
  btn.disabled = true;
  showMessage('Initializing scanner & engines…', 'success');

  $('#scan-open-report-btn')?.classList.add('hidden');
  $('#scan-open-ai-btn')?.classList.add('hidden');
  $('#log-drawer').classList.remove('hidden');

  const payload = {
    target: $('#target').value.trim(),
    max_pages: parseInt($('#max-pages').value, 10),
    max_depth: parseInt($('#max-depth').value, 10),
    tool_timeout: parseInt($('#tool-timeout').value, 10),
    run_nuclei: $('#run-nuclei').checked,
    run_subfinder: $('#run-subfinder').checked,
    run_nikto: $('#run-nikto').checked,
    run_nmap: $('#run-nmap').checked,
    run_sqlmap: $('#run-sqlmap').checked,
    run_shodan: $('#run-shodan') ? $('#run-shodan').checked : true,
    shodan_api_key: $('#shodan-api-key') ? $('#shodan-api-key').value.trim() : '',
    safe_reflection: $('#safe-reflection').checked,
    check_headers: $('#check-headers') ? $('#check-headers').checked : true,
  };

  try {
    const scan = await api('/api/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    state.currentScan = scan;
    updateProgress(scan);
    startSseStream(scan.id);
    await pollScan(scan.id);
  } catch (err) {
    btn.disabled = false;
    showMessage(err.message);
  }
});

$('#home-quick-scan-form')?.addEventListener('submit', (e) => {
  e.preventDefault();
  const quickTarget = $('#home-quick-target')?.value.trim();
  if (!quickTarget) return;
  const targetInput = $('#target');
  if (targetInput) targetInput.value = quickTarget;
  navigateTo('scan');
  $('#scan-form')?.requestSubmit();
});

// ─────────────────────────────────────────────────────────────────────────────
// 7. AI REPORT SUMMARY & INTERACTIVE BUG CHATBOT
// ─────────────────────────────────────────────────────────────────────────────
function formatInlineMarkdown(escapedLine) {
  return escapedLine
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>');
}

function renderMarkdown(rawText) {
  const text = String(rawText || '').replace(/\r\n/g, '\n');
  const codeBlocks = [];
  const withPlaceholders = text.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
    const idx = codeBlocks.length;
    codeBlocks.push({ lang: lang || 'code', code: code.replace(/\n$/, '') });
    return `@@CODEBLOCK_${idx}@@`;
  });

  const lines = withPlaceholders.split('\n');
  const out = [];
  let inUl = false;
  let inOl = false;

  const closeLists = () => {
    if (inUl) {
      out.push('</ul>');
      inUl = false;
    }
    if (inOl) {
      out.push('</ol>');
      inOl = false;
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    const blockMatch = trimmed.match(/^@@CODEBLOCK_(\d+)@@$/);
    if (blockMatch) {
      closeLists();
      const cb = codeBlocks[parseInt(blockMatch[1], 10)];
      const rawCode = cb.code;
      out.push(
        `<div class="ai-code-block">` +
          `<div class="ai-code-head"><span>${escapeHtml(cb.lang)}</span>` +
          `<button type="button" class="tiny-btn ai-copy-code-btn" data-code="${escapeHtml(rawCode)}">Copy</button></div>` +
          `<pre><code>${escapeHtml(rawCode)}</code></pre>` +
        `</div>`
      );
      continue;
    }

    if (!trimmed) {
      closeLists();
      continue;
    }

    if (/^[-*_]{3,}$/.test(trimmed)) {
      closeLists();
      out.push('<hr class="ai-md-hr">');
      continue;
    }

    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      closeLists();
      const level = Math.min(4, headingMatch[1].length + 1);
      out.push(`<h${level}>${formatInlineMarkdown(escapeHtml(headingMatch[2]))}</h${level}>`);
      continue;
    }

    const ulMatch = trimmed.match(/^[-*]\s+(.+)$/);
    if (ulMatch) {
      if (inOl) {
        out.push('</ol>');
        inOl = false;
      }
      if (!inUl) {
        out.push('<ul>');
        inUl = true;
      }
      out.push(`<li>${formatInlineMarkdown(escapeHtml(ulMatch[1]))}</li>`);
      continue;
    }

    const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
    if (olMatch) {
      if (inUl) {
        out.push('</ul>');
        inUl = false;
      }
      if (!inOl) {
        out.push('<ol>');
        inOl = true;
      }
      out.push(`<li>${formatInlineMarkdown(escapeHtml(olMatch[1]))}</li>`);
      continue;
    }

    closeLists();
    out.push(`<p>${formatInlineMarkdown(escapeHtml(trimmed))}</p>`);
  }
  closeLists();
  return `<div class="ai-markdown">${out.join('')}</div>`;
}

function bindCodeCopyButtons(rootEl) {
  if (!rootEl) return;
  rootEl.querySelectorAll('.ai-copy-code-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(btn.dataset.code || '');
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = prev), 1500);
    });
  });
}

function getAiApiKeyOverride() {
  const el = $('#ai-api-key-input');
  return el ? el.value.trim() : '';
}

function getOrCreateChatSession(scanId) {
  if (!state.chatSessions[scanId]) {
    state.chatSessions[scanId] = {
      messages: [],
      focusedFindingIndex: null,
    };
  }
  return state.chatSessions[scanId];
}

function renderAiSummary(scan) {
  const body = $('#ai-summary-body');
  const meta = $('#ai-summary-meta');
  const btn = $('#generate-ai-summary-btn');
  const copyBtn = $('#copy-ai-summary-btn');
  if (!body || !meta || !btn) return;

  if (!scan || scan.status !== 'completed') {
    body.innerHTML = `<div class="ai-empty-state"><p>Complete a scan to generate an AI report summary and remediation plan.</p></div>`;
    btn.querySelector('.btn-text').textContent = 'Generate AI Summary';
    copyBtn?.classList.add('hidden');
    return;
  }

  const actionableCount = groupConsolidatedFindings(scan.consolidated_findings || []).length;
  const aiSummary = scan.ai_summary;
  if (aiSummary && aiSummary.summary_markdown) {
    meta.textContent = `Target: ${scan.target} · Generated: ${new Date(aiSummary.generated_at).toLocaleString()}`;
    body.innerHTML = renderMarkdown(aiSummary.summary_markdown);
    bindCodeCopyButtons(body);
    btn.querySelector('.btn-text').textContent = 'Regenerate Summary';
    copyBtn?.classList.remove('hidden');
  } else {
    meta.textContent = `Target: ${scan.target} · ${actionableCount} findings ready for AI analysis.`;
    body.innerHTML = `<div class="ai-empty-state"><p>Click <strong>Generate AI Summary</strong> to analyze this report with AI and build a prioritized remediation roadmap.</p></div>`;
    btn.querySelector('.btn-text').textContent = 'Generate AI Summary';
    copyBtn?.classList.add('hidden');
  }
}

async function generateAiSummary(refresh = false) {
  const scan = state.currentScan;
  if (!scan?.id) {
    showMessage('Select or complete a scan first.');
    return;
  }
  if (state.aiSummaryLoading) return;

  state.aiSummaryLoading = true;
  const btn = $('#generate-ai-summary-btn');
  const body = $('#ai-summary-body');
  btn.disabled = true;
  btn.querySelector('.btn-text').textContent = 'Analyzing…';
  body.innerHTML = `<div class="ai-loading-box"><span class="ai-spinner"></span><span>AI is analyzing findings, endpoints, and remediations…</span></div>`;

  try {
    const res = await api(`/api/scans/${scan.id}/ai-summary`, {
      method: 'POST',
      body: JSON.stringify({
        refresh,
        api_key: getAiApiKeyOverride() || undefined,
      }),
    });
    state.currentScan.ai_summary = res.ai_summary;
    renderAiSummary(state.currentScan);
  } catch (err) {
    body.innerHTML = `<div class="ai-msg ai-msg-error"><div class="ai-msg-role">ERROR</div><p>${escapeHtml(err.message)}</p></div>`;
  } finally {
    state.aiSummaryLoading = false;
    btn.disabled = false;
    const hasSummary = !!state.currentScan?.ai_summary?.summary_markdown;
    btn.querySelector('.btn-text').textContent = hasSummary ? 'Regenerate Summary' : 'Generate AI Summary';
  }
}

function syncAiDrawerContext() {
  const scan = state.currentScan;
  const subtitle = $('#ai-drawer-subtitle');
  const focusBanner = $('#ai-focus-banner');
  const focusTitle = $('#ai-focus-title');
  const suggestions = $('#ai-chat-suggestions');
  if (!subtitle || !focusBanner || !suggestions) return;

  if (!scan) {
    subtitle.textContent = 'Select a scan session to begin';
    focusBanner.classList.add('hidden');
    suggestions.innerHTML = '';
    renderChatMessages();
    return;
  }

  const actionableCount = groupConsolidatedFindings(scan.consolidated_findings || []).length;
  subtitle.textContent = `${scan.target} · ${actionableCount} findings`;
  const session = getOrCreateChatSession(scan.id);
  const findings = scan.consolidated_findings || [];
  const focused =
    session.focusedFindingIndex !== null && findings[session.focusedFindingIndex]
      ? findings[session.focusedFindingIndex]
      : null;

  if (focused) {
    const sev = String(focused.severity || 'low').toUpperCase();
    const title = focused.title || focused.type || 'Security Signal';
    focusTitle.textContent = `[${sev}] ${title}`;
    focusBanner.classList.remove('hidden');

    const prompts = [
      { label: 'Explain Risk', text: `Explain the security impact and root cause of "${title}" on this target.` },
      { label: 'Step-by-Step Fix', text: `Give me concrete remediation steps and configuration/code snippets to fix "${title}".` },
      { label: 'Verify Safely', text: `How can I safely verify whether "${title}" is a true positive and confirm it is fixed afterward?` },
    ];
    suggestions.innerHTML = prompts
      .map((p) => `<button type="button" class="sm-qfilter ai-chat-chip" data-prompt="${escapeHtml(p.text)}">${escapeHtml(p.label)}</button>`)
      .join('');
  } else {
    focusBanner.classList.add('hidden');
    const prompts = [
      { label: 'Top Risks', text: 'What are the highest-priority bugs in this scan and why?' },
      { label: 'Remediation Plan', text: 'Give me a prioritized remediation checklist for the whole report.' },
      { label: 'Header & Cookie Fixes', text: 'Show me exact server configuration fixes for the header and cookie findings.' },
    ];
    suggestions.innerHTML = prompts
      .map((p) => `<button type="button" class="sm-qfilter ai-chat-chip" data-prompt="${escapeHtml(p.text)}">${escapeHtml(p.label)}</button>`)
      .join('');
  }

  suggestions.querySelectorAll('.ai-chat-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      sendAiChatMessage(chip.dataset.prompt);
    });
  });

  renderChatMessages();
}

function renderChatMessages() {
  const container = $('#ai-chat-messages');
  if (!container) return;
  const scan = state.currentScan;
  if (!scan) {
    container.innerHTML = `
      <div class="ai-msg ai-msg-assistant">
        <div class="ai-msg-role">TARSPECTRA AI</div>
        <div class="ai-msg-content"><p>Load a completed scan or run a new target audit, then ask me about any vulnerability found, its impact, or remediation steps.</p></div>
      </div>`;
    return;
  }

  const session = getOrCreateChatSession(scan.id);
  if (!session.messages.length) {
    const findings = scan.consolidated_findings || [];
    const actionableCount = groupConsolidatedFindings(findings).length;
    const focused =
      session.focusedFindingIndex !== null && findings[session.focusedFindingIndex]
        ? findings[session.focusedFindingIndex]
        : null;
    const intro = focused
      ? `I'm focused on **${focused.title || focused.type}** (\`${String(focused.severity || 'low').toUpperCase()}\`). Ask me about its risk, false-positive verification, or exact remediation.`
      : `I have loaded the full scan report for **${scan.target}** (${actionableCount} consolidated findings). Ask me about any bug, attack surface endpoint, or remediation.`;

    container.innerHTML = `
      <div class="ai-msg ai-msg-assistant">
        <div class="ai-msg-role">TARSPECTRA AI</div>
        <div class="ai-msg-content">${renderMarkdown(intro)}</div>
      </div>`;
    return;
  }

  container.innerHTML = session.messages
    .map((m) => {
      if (m.error) {
        return `<div class="ai-msg ai-msg-error"><div class="ai-msg-role">ERROR</div><p>${escapeHtml(m.text)}</p></div>`;
      }
      const cls = m.role === 'user' ? 'ai-msg-user' : 'ai-msg-assistant';
      const label = m.role === 'user' ? 'YOU' : 'TARSPECTRA AI';
      const bodyHtml = m.role === 'user' ? `<p>${escapeHtml(m.text)}</p>` : renderMarkdown(m.text);
      return `<div class="ai-msg ${cls}"><div class="ai-msg-role">${escapeHtml(label)}</div><div class="ai-msg-content">${bodyHtml}</div></div>`;
    })
    .join('');

  if (state.aiChatLoading) {
    container.innerHTML += `<div class="ai-loading-box"><span class="ai-spinner"></span><span>AI is thinking…</span></div>`;
  }

  bindCodeCopyButtons(container);
  container.scrollTop = container.scrollHeight;
}

function openAiDrawer({ findingIndex = null, autoPrompt = null } = {}) {
  const drawer = $('#ai-chat-drawer');
  const backdrop = $('#ai-drawer-backdrop');
  if (!drawer || !backdrop) return;

  if (state.currentScan?.id && findingIndex !== null && findingIndex !== undefined) {
    const session = getOrCreateChatSession(state.currentScan.id);
    session.focusedFindingIndex = findingIndex;
  }

  syncAiDrawerContext();
  drawer.classList.remove('hidden');
  backdrop.classList.remove('hidden');
  $('#ai-fab-btn')?.classList.add('hidden');
  $('#ai-chat-input')?.focus();

  if (autoPrompt) {
    sendAiChatMessage(autoPrompt);
  }
}

function closeAiDrawer() {
  $('#ai-chat-drawer')?.classList.add('hidden');
  $('#ai-drawer-backdrop')?.classList.add('hidden');
  $('#ai-fab-btn')?.classList.remove('hidden');
}

async function sendAiChatMessage(rawText) {
  const scan = state.currentScan;
  const text = String(rawText || '').trim();
  if (!text) return;
  if (!scan?.id) {
    openAiDrawer();
    return;
  }
  if (state.aiChatLoading) return;

  const session = getOrCreateChatSession(scan.id);
  session.messages.push({ role: 'user', text });
  state.aiChatLoading = true;
  const sendBtn = $('#ai-chat-send-btn');
  if (sendBtn) sendBtn.disabled = true;
  renderChatMessages();

  const apiMessages = session.messages
    .filter((m) => !m.error)
    .map((m) => ({ role: m.role, text: m.text }));

  try {
    const res = await api(`/api/scans/${scan.id}/ai-chat`, {
      method: 'POST',
      body: JSON.stringify({
        messages: apiMessages,
        finding_index: session.focusedFindingIndex,
        api_key: getAiApiKeyOverride() || undefined,
      }),
    });
    session.messages.push({ role: 'model', text: res.reply });
  } catch (err) {
    session.messages.push({ role: 'model', text: err.message, error: true });
  } finally {
    state.aiChatLoading = false;
    if (sendBtn) sendBtn.disabled = false;
    renderChatMessages();
  }
}

// Event Listeners for AI Summary & Single Chatbot Launcher
$('#ai-fab-btn')?.addEventListener('click', () => openAiDrawer());
$('#close-ai-drawer-btn')?.addEventListener('click', closeAiDrawer);
$('#ai-drawer-backdrop')?.addEventListener('click', closeAiDrawer);

$('#report-to-ai-btn')?.addEventListener('click', () => {
  navigateTo('ai-report', { scanId: state.currentScan?.id });
});

$('#ai-to-report-btn')?.addEventListener('click', () => {
  navigateTo('report', { scanId: state.currentScan?.id, view: 'findings' });
});

$('#scan-open-report-btn')?.addEventListener('click', () => {
  navigateTo('report', { scanId: state.currentScan?.id, view: 'findings' });
});

$('#scan-open-ai-btn')?.addEventListener('click', () => {
  navigateTo('ai-report', { scanId: state.currentScan?.id });
});

$('#copy-ai-summary-btn')?.addEventListener('click', () => {
  const md = state.currentScan?.ai_summary?.summary_markdown;
  if (!md) return;
  navigator.clipboard.writeText(md);
  const btn = $('#copy-ai-summary-btn');
  const prev = btn.textContent;
  btn.textContent = 'Copied!';
  setTimeout(() => (btn.textContent = prev), 1500);
});

$('#generate-ai-summary-btn')?.addEventListener('click', () => {
  const hasExisting = !!state.currentScan?.ai_summary?.summary_markdown;
  generateAiSummary(hasExisting);
});

$$('.ai-preset-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    openAiDrawer({ autoPrompt: btn.dataset.prompt });
  });
});

$('#ai-key-toggle-btn')?.addEventListener('click', () => {
  $('#ai-key-bar')?.classList.toggle('hidden');
});

$('#ai-clear-focus-btn')?.addEventListener('click', () => {
  if (state.currentScan?.id) {
    getOrCreateChatSession(state.currentScan.id).focusedFindingIndex = null;
    syncAiDrawerContext();
  }
});

$('#ai-clear-chat-btn')?.addEventListener('click', () => {
  if (state.currentScan?.id) {
    const session = getOrCreateChatSession(state.currentScan.id);
    session.messages = [];
    renderChatMessages();
  }
});

$('#ai-chat-form')?.addEventListener('submit', (e) => {
  e.preventDefault();
  const input = $('#ai-chat-input');
  const val = input.value.trim();
  if (!val) return;
  input.value = '';
  sendAiChatMessage(val);
});

$('#ai-chat-input')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    $('#ai-chat-form')?.requestSubmit();
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// 8. SUBPAGE ROUTER, HOME DASHBOARD, HISTORY & TOOLS INITIALIZATION
// ─────────────────────────────────────────────────────────────────────────────
const ROUTE_PATHS = {
  home: '/',
  scan: '/scan',
  report: '/report',
  'ai-report': '/ai-report',
  history: '/history',
};

function resolvePathToRoute(pathname) {
  const clean = (pathname || '/').replace(/\/+$/, '') || '/';
  if (clean === '/' || clean === '/home') return { route: 'home' };
  if (clean === '/scan') return { route: 'scan' };
  if (clean === '/sitemap') return { route: 'report', view: 'sitemap' };
  if (clean === '/report') return { route: 'report' };
  if (clean === '/ai-report') return { route: 'ai-report' };
  if (clean === '/history') return { route: 'history' };
  return { route: 'home' };
}

function buildRouteUrl(route, { scanId, view } = {}) {
  const basePath = ROUTE_PATHS[route] || '/';
  const params = new URLSearchParams();
  if ((route === 'report' || route === 'ai-report') && scanId) {
    params.set('scan', scanId);
  }
  if (route === 'report' && view) {
    params.set('view', view);
  }
  const qs = params.toString();
  return qs ? `${basePath}?${qs}` : basePath;
}

async function ensureScanForPage(explicitScanId = null) {
  if (explicitScanId && state.currentScan?.id !== explicitScanId) {
    try {
      await selectScan(explicitScanId);
      return;
    } catch (_) {}
  }
  if (state.currentScan?.id) {
    onScanLoaded(state.currentScan);
    return;
  }

  let savedId = null;
  try {
    savedId = sessionStorage.getItem('tarspectra_active_scan');
  } catch (_) {}

  const fallbackId =
    savedId ||
    state.historyScans.find((s) => s.status === 'completed')?.id ||
    state.historyScans[0]?.id;

  if (fallbackId) {
    try {
      await selectScan(fallbackId);
      return;
    } catch (_) {}
  }
  onScanLoaded(null);
}

const ROUTE_TITLES = {
  home: 'Overview',
  scan: 'New Scan',
  report: 'Reports',
  'ai-report': 'AI Analyst',
  history: 'Scan History',
};

function closeMobileSidebar() {
  $('#app-sidebar')?.classList.remove('open');
  $('#sidebar-backdrop')?.classList.add('hidden');
}

$('#sidebar-toggle-btn')?.addEventListener('click', () => {
  const isMobile = window.innerWidth <= 860;
  if (isMobile) {
    const sidebar = $('#app-sidebar');
    const backdrop = $('#sidebar-backdrop');
    const willOpen = !sidebar?.classList.contains('open');
    sidebar?.classList.toggle('open', willOpen);
    backdrop?.classList.toggle('hidden', !willOpen);
  } else {
    document.body.classList.toggle('sidebar-collapsed');
  }
});

window.addEventListener('resize', () => {
  if (window.innerWidth > 860) {
    closeMobileSidebar();
  }
});

$('#sidebar-backdrop')?.addEventListener('click', closeMobileSidebar);

async function navigateTo(route, { scanId = null, view = null, replace = false, skipHistory = false } = {}) {
  const validRoute = ROUTE_PATHS[route] ? route : 'home';
  state.currentRoute = validRoute;
  closeMobileSidebar();

  const pageTitle = $('#topbar-page-title');
  if (pageTitle) pageTitle.textContent = ROUTE_TITLES[validRoute] || 'Overview';

  $$('.subpage-view').forEach((el) => {
    el.classList.toggle('hidden', el.dataset.page !== validRoute);
  });

  $$('.sidebar-nav .nav-link').forEach((link) => {
    link.classList.toggle('active', link.dataset.route === validRoute);
  });

  if (validRoute === 'report') {
    await ensureScanForPage(scanId || state.currentScan?.id);
    switchMainTab(view === 'sitemap' ? 'sitemap' : 'findings');
  } else if (validRoute === 'ai-report') {
    await ensureScanForPage(scanId || state.currentScan?.id);
  } else if (validRoute === 'home') {
    renderHomeDashboard();
  } else if (validRoute === 'history') {
    renderHistoryList();
  }

  const targetChip = $('#topbar-active-target');
  if (targetChip) {
    if (state.currentScan?.target) {
      targetChip.textContent = state.currentScan.target;
      targetChip.classList.remove('hidden');
    } else {
      targetChip.classList.add('hidden');
    }
  }

  if (!skipHistory) {
    const activeId = scanId || state.currentScan?.id;
    const targetUrl = buildRouteUrl(validRoute, { scanId: activeId, view });
    if (replace) {
      window.history.replaceState({ route: validRoute, scanId: activeId, view }, '', targetUrl);
    } else {
      window.history.pushState({ route: validRoute, scanId: activeId, view }, '', targetUrl);
    }
  }

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

document.addEventListener('click', (e) => {
  const routeLink = e.target.closest('a[data-route]');
  if (!routeLink) return;
  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  navigateTo(routeLink.dataset.route);
});

window.addEventListener('popstate', () => {
  const params = new URLSearchParams(window.location.search);
  const resolved = resolvePathToRoute(window.location.pathname);
  navigateTo(resolved.route, {
    scanId: params.get('scan'),
    view: params.get('view') || resolved.view,
    skipHistory: true,
  });
});

function populateScanSelectors() {
  const scans = state.historyScans || [];
  const selectors = ['#report-scan-select', '#ai-scan-select'];
  for (const sel of selectors) {
    const el = $(sel);
    if (!el) continue;
    if (!scans.length) {
      el.innerHTML = '<option value="">No scan sessions yet</option>';
      el.disabled = true;
      continue;
    }
    el.disabled = false;
    el.innerHTML = scans
      .map((s) => {
        const dt = s.finished_at || s.started_at;
        const shortTime = dt ? new Date(dt).toLocaleDateString() : '';
        return `<option value="${escapeHtml(s.id)}">${escapeHtml(s.target)} (${escapeHtml(s.status)}${shortTime ? ` · ${shortTime}` : ''})</option>`;
      })
      .join('');
    if (state.currentScan?.id) {
      el.value = state.currentScan.id;
    }
  }
}

$('#report-scan-select')?.addEventListener('change', async (e) => {
  const id = e.target.value;
  if (!id) return;
  await selectScan(id);
  const url = buildRouteUrl('report', { scanId: id, view: state.activeTab });
  window.history.replaceState({ route: 'report', scanId: id, view: state.activeTab }, '', url);
});

$('#ai-scan-select')?.addEventListener('change', async (e) => {
  const id = e.target.value;
  if (!id) return;
  await selectScan(id);
  const url = buildRouteUrl('ai-report', { scanId: id });
  window.history.replaceState({ route: 'ai-report', scanId: id }, '', url);
});

function renderHomeDashboard() {
  const scans = state.historyScans || [];
  $('#home-stat-scans').textContent = scans.length;

  const latest = scans.find((s) => s.status === 'completed') || scans[0];
  const latestTargetEl = $('#home-stat-latest-target');
  if (latest) {
    $('#home-stat-findings').textContent = latest.progress?.total_findings ?? 0;
    $('#home-stat-endpoints').textContent = latest.progress?.pages_found ?? 0;
    if (latestTargetEl) latestTargetEl.textContent = latest.target || 'Completed scan';

    const sev = latest.summary?.by_severity || {};
    const h = (sev.critical || 0) + (sev.high || 0);
    const m = sev.medium || 0;
    const l = sev.low || 0;
    renderSeverityBarWidget($('#home-severity-bar'), { high: h, medium: m, low: l }, (pickedSev) => {
      state.severityFilter = pickedSev;
      navigateTo('report', { scanId: latest.id, view: 'findings' });
    });
  } else {
    $('#home-stat-findings').textContent = '0';
    $('#home-stat-endpoints').textContent = '0';
    if (latestTargetEl) latestTargetEl.textContent = 'No completed scan yet';
    renderSeverityBarWidget($('#home-severity-bar'), { high: 0, medium: 0, low: 0 });
  }
  $('#home-stat-ai').textContent = state.aiStatus?.configured ? 'AI Copilot Ready' : 'API Key Required';

  const tbody = $('#home-recent-tbody');
  if (!tbody) return;
  const topFive = scans.slice(0, 5);
  if (!topFive.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="table-empty">No scan sessions yet. Launch your first scan above.</td></tr>';
    return;
  }

  tbody.innerHTML = topFive
    .map((s) => {
      const sev = s.summary?.by_severity || {};
      const h = (sev.critical || 0) + (sev.high || 0);
      const m = sev.medium || 0;
      const l = sev.low || 0;
      return `
      <tr class="history-row" data-id="${escapeHtml(s.id)}">
        <td>
          <span class="target-cell-url">${escapeHtml(s.target)}</span>
          <span class="target-cell-id">${escapeHtml(s.id)}</span>
        </td>
        <td>${s.progress?.subdomains_found || 0} subs · ${s.progress?.pages_scanned || 0} pages</td>
        <td>
          <div class="sev-mini-group">
            <span class="sev-mini high">H:${h}</span>
            <span class="sev-mini medium">M:${m}</span>
            <span class="sev-mini low">L:${l}</span>
          </div>
        </td>
        <td><span class="history-status ${escapeHtml(s.status)}">${escapeHtml(s.status)}</span></td>
        <td class="col-right">
          <div class="table-actions-cell">
            <button type="button" class="tiny-btn row-open-report" data-id="${escapeHtml(s.id)}">Report</button>
            <button type="button" class="tiny-btn row-open-sitemap" data-id="${escapeHtml(s.id)}">Site Map</button>
            <button type="button" class="tiny-btn row-open-ai" data-id="${escapeHtml(s.id)}">AI Brief</button>
          </div>
        </td>
      </tr>`;
    })
    .join('');

  bindHistoryRowActions(tbody);
}

function renderHistoryList() {
  const tbody = $('#history-tbody');
  if (!tbody) return;
  const scans = state.historyScans || [];
  const q = state.historySearch.trim().toLowerCase();
  const statusFilter = state.historyStatusFilter;

  const filtered = scans.filter((s) => {
    const matchStatus = statusFilter === 'all' || String(s.status).toLowerCase() === statusFilter;
    const matchText =
      !q ||
      String(s.target || '').toLowerCase().includes(q) ||
      String(s.id || '').toLowerCase().includes(q);
    return matchStatus && matchText;
  });

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="table-empty">No matching scan sessions found.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered
    .map((s) => {
      const dt = s.finished_at || s.started_at;
      const dateStr = dt ? new Date(dt).toLocaleString() : '—';
      const sev = s.summary?.by_severity || {};
      const h = (sev.critical || 0) + (sev.high || 0);
      const m = sev.medium || 0;
      const l = sev.low || 0;
      return `
      <tr class="history-row" data-id="${escapeHtml(s.id)}">
        <td>
          <span class="target-cell-url">${escapeHtml(s.target)}</span>
          <span class="target-cell-id">${escapeHtml(s.id)}</span>
        </td>
        <td>${s.progress?.subdomains_found || 0} subs · ${s.progress?.pages_scanned || 0} pages</td>
        <td>
          <div class="sev-mini-group">
            <span class="sev-mini high">H:${h}</span>
            <span class="sev-mini medium">M:${m}</span>
            <span class="sev-mini low">L:${l}</span>
          </div>
        </td>
        <td>${s.has_ai_summary ? '<span class="history-ai-badge">Generated</span>' : '<span class="target-cell-id">—</span>'}</td>
        <td><span class="history-status ${escapeHtml(s.status)}">${escapeHtml(s.status)}</span></td>
        <td><span class="target-cell-id">${escapeHtml(dateStr)}</span></td>
        <td class="col-right">
          <div class="table-actions-cell">
            <button type="button" class="tiny-btn row-open-report" data-id="${escapeHtml(s.id)}">Report</button>
            <button type="button" class="tiny-btn row-open-sitemap" data-id="${escapeHtml(s.id)}">Site Map</button>
            <button type="button" class="tiny-btn row-open-ai" data-id="${escapeHtml(s.id)}">AI Brief</button>
            <button type="button" class="tiny-btn row-download-json" data-id="${escapeHtml(s.id)}">JSON</button>
          </div>
        </td>
      </tr>`;
    })
    .join('');

  bindHistoryRowActions(tbody);
}

function bindHistoryRowActions(rootEl) {
  rootEl.querySelectorAll('.row-open-report').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      navigateTo('report', { scanId: btn.dataset.id, view: 'findings' });
    });
  });
  rootEl.querySelectorAll('.row-open-sitemap').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      navigateTo('report', { scanId: btn.dataset.id, view: 'sitemap' });
    });
  });
  rootEl.querySelectorAll('.row-open-ai').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      navigateTo('ai-report', { scanId: btn.dataset.id });
    });
  });
  rootEl.querySelectorAll('.row-download-json').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      window.location.assign(`/api/scans/${btn.dataset.id}/download`);
    });
  });
  rootEl.querySelectorAll('.history-row').forEach((row) => {
    row.addEventListener('click', () => {
      navigateTo('report', { scanId: row.dataset.id, view: 'findings' });
    });
  });
}

$('#history-search')?.addEventListener('input', (e) => {
  state.historySearch = e.target.value;
  renderHistoryList();
});

$('#history-status-filters')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-status]');
  if (!btn) return;
  state.historyStatusFilter = btn.dataset.status;
  $$('#history-status-filters .f-pill').forEach((b) => b.classList.toggle('active', b === btn));
  renderHistoryList();
});

async function loadHistory() {
  try {
    const data = await api('/api/scans');
    state.historyScans = data.scans || [];
    populateScanSelectors();
    renderHomeDashboard();
    renderHistoryList();
  } catch (_) {}
}

async function checkSystem() {
  try {
    await api('/api/health');
    const pill = $('#connection');
    pill.innerHTML = '<span class="pulse-dot"></span> Online';

    try {
      const aiStatus = await api('/api/ai/status');
      state.aiStatus = aiStatus;
      const hint = $('#ai-server-key-status');
      if (hint) {
        hint.textContent = aiStatus.configured
          ? 'Server AI connected and ready.'
          : 'No server AI key configured — enter an API key above.';
      }
      renderHomeDashboard();
    } catch (_) {}

    const toolsData = await api('/api/tools');
    const installed = toolsData.tools || {};

    const toolElemMap = {
      nuclei: '#run-nuclei',
      subfinder: '#run-subfinder',
      nikto: '#run-nikto',
      nmap: '#run-nmap',
      sqlmap: '#run-sqlmap',
      shodan: '#run-shodan',
    };

    let activeCount = 0;
    for (const [tool, sel] of Object.entries(toolElemMap)) {
      if (installed[tool]) activeCount++;
      const el = $(sel);
      if (el && !installed[tool]) {
        el.disabled = true;
        el.checked = false;
        el.closest('.tool-checkbox-card').style.opacity = '0.4';
      }
    }
    const homeEngSum = $('#home-engines-summary');
    if (homeEngSum) {
      homeEngSum.textContent = `${activeCount}/6`;
    }
    const sidebarEng = $('#sidebar-engines-count');
    if (sidebarEng) {
      sidebarEng.textContent = `${activeCount} engines installed`;
    }

    const badgeMap = {
      nuclei: 0,
      subfinder: 1,
      nikto: 2,
      nmap: 3,
      sqlmap: 4,
      shodan: 5,
    };
    const badges = $$('#engines-bar .engine-badge');
    for (const [tool, idx] of Object.entries(badgeMap)) {
      if (badges[idx]) {
        badges[idx].classList.toggle('active', !!installed[tool]);
        badges[idx].style.opacity = installed[tool] ? '1' : '0.35';
      }
    }
  } catch (_) {
    $('#connection').innerHTML = '<span style="color:#ef4444">● Offline</span>';
  }
}

(async function initApp() {
  await Promise.all([checkSystem(), loadHistory()]);
  const params = new URLSearchParams(window.location.search);
  const resolved = resolvePathToRoute(window.location.pathname);
  const scanId = params.get('scan');
  let targetRoute = resolved.route;
  let targetView = params.get('view') || resolved.view;

  // Backward compatibility for /?scan=<id>&view=ai|findings|sitemap links
  if (targetRoute === 'home' && scanId) {
    if (targetView === 'ai') {
      targetRoute = 'ai-report';
    } else {
      targetRoute = 'report';
    }
  }

  await navigateTo(targetRoute, {
    scanId,
    view: targetView,
    replace: true,
  });
})();
