document.addEventListener('DOMContentLoaded', function () {
  const form = document.getElementById('uploadForm');
  const status = document.getElementById('status');
  const resultsSection = document.getElementById('resultsSection');

  let timeline = null;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = document.getElementById('logInput');
    if (!input.files || input.files.length === 0) return;

    // Show loading
    status.innerHTML = '<div class="alert alert-info"><i class="bi bi-hourglass-split"></i> Uploading and analyzing...</div>';
    resultsSection.style.display = 'none';

    const fd = new FormData();
    fd.append('logfile', input.files[0]);

    try {
      const res = await fetch('/upload', { method: 'POST', body: fd });
      if (!res.ok) {
        const err = await res.json();
        status.innerHTML = `<div class="alert alert-danger"><i class="bi bi-exclamation-triangle"></i> Error: ${err.error || res.statusText}</div>`;
        return;
      }

      const data = await res.json();
      status.innerHTML = '<div class="alert alert-success border-success bg-success text-success"><i class="bi bi-check-circle"></i> Analysis complete!</div>';
      resultsSection.style.display = 'block';

      // Display all results
      displayLogInfo(data);
      displayThreatScore(data.threat_score);
      displayMLAnomaly(data);
      displayMITRETechniques(data.detected_techniques);
      displayIOCs(data.iocs);
      displayTopEvents(data.top_events);
      displayTimeline(data.timeline);
      displayAttackScenarios(data.attack_scenarios);
      displayLateralMovement(data.lateral_movement);
      displayPersistence(data.persistence);
      displayCredentialAccess(data.credential_access);

      // Scroll to results
      resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });

      // Enable forensic report generation button
      if (typeof enableReportGeneration === 'function') {
        enableReportGeneration();
      }

      // Render visual analytics charts
      if (typeof renderMainDashboardCharts === 'function') {
        // Build chart data from analysis results
        const chartData = {
          threat_score: data.threat_score?.score || 0,
          severity_distribution: calculateSeverityDistribution(data.detected_techniques || []),
          tactic_distribution: calculateTacticDistribution(data.detected_techniques || []),
          ioc_breakdown: calculateIOCBreakdown(data.iocs || {}),
          total_techniques: (data.detected_techniques || []).length,
          ml_anomaly: data.is_anomaly || false,
          total_iocs: Object.values(data.iocs || {}).flat().length,
          top_techniques: (data.detected_techniques || [])
            .sort((a, b) => (b.event_count || 0) - (a.event_count || 0))
            .slice(0, 10)
            .map(t => ({ id: t.technique_id, name: t.technique_name, count: t.event_count || 0 }))
        };
        renderMainDashboardCharts(chartData);
      }

    } catch (err) {
      status.innerHTML = `<div class="alert alert-danger"><i class="bi bi-exclamation-triangle"></i> Error: ${err.message}</div>`;
    }
  });

  function displayLogInfo(data) {
    document.getElementById('logFormat').textContent = data.log_format || 'Unknown';
    document.getElementById('totalEvents').textContent = data.total_events || 0;
    document.getElementById('techniquesCount').textContent = data.detected_techniques ? data.detected_techniques.length : 0;
    document.getElementById('iocsCount').textContent = data.iocs ? Object.values(data.iocs).flat().length : 0;
  }

  function displayThreatScore(scoreData) {
    if (!scoreData) return;

    const score = scoreData.score || 0;
    const severity = scoreData.severity || 'info';
    const severityLabel = scoreData.severity_label || 'No Threats';

    // Update score value
    document.getElementById('threatScoreValue').textContent = score;
    document.getElementById('threatScoreSeverity').textContent = severityLabel;

    // Modern Color Palette
    const colors = {
      'critical': '#ef4444', // Red-500
      'high': '#f97316',     // Orange-500
      'medium': '#f59e0b',   // Amber-500
      'low': '#10b981',      // Emerald-500
      'info': '#3b82f6'      // Blue-500
    };

    const color = colors[severity] || colors['info'];
    document.getElementById('threatScoreValue').style.color = color;

    // Display score gauge (simple progress bar with solid color)
    const gaugeHTML = `
      <div class="progress" style="height: 12px; background-color: #e2e8f0;">
        <div class="progress-bar" 
             role="progressbar" 
             style="width: ${score}%; background-color: ${color};"
             aria-valuenow="${score}" aria-valuemin="0" aria-valuemax="100">
        </div>
      </div>
      <div class="d-flex justify-content-between mt-1 text-muted small">
        <span>0</span>
        <span>100</span>
      </div>
    `;
    document.getElementById('threatScoreGauge').innerHTML = gaugeHTML;

    // Display factors
    if (scoreData.factors) {
      let factorsHTML = '<strong>Threat Factors:</strong><ul class="list-unstyled mt-2 mb-0">';
      for (const [key, value] of Object.entries(scoreData.factors)) {
        const label = key.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
        factorsHTML += `<li class="d-flex align-items-center mb-1"><i class="bi bi-dot me-1 fs-5"></i> ${label}: <span class="fw-bold ms-1">${value}</span></li>`;
      }
      factorsHTML += '</ul>';
      document.getElementById('threatFactors').innerHTML = factorsHTML;
    }

    // Display unified assessment if available
    if (scoreData.unified_assessment) {
      // Use border classes for assessment to match pills
      const alertClass = severity === 'critical' || severity === 'high' ? 'alert-danger' :
        severity === 'medium' ? 'alert-warning' : 'alert-info';

      // Since we redefined alert background, use our custom badge classes or just text
      const assessmentHTML = `
        <div class="mt-3 pt-3 border-top">
          <p class="mb-1 fw-bold"><i class="bi bi-clipboard-check"></i> Assessment</p>
          <p class="small text-secondary mb-0">
            ${scoreData.unified_assessment}
          </p>
        </div>
      `;
      document.getElementById('threatFactors').innerHTML += assessmentHTML;
    }

    // Display ML context explanation if available
    if (scoreData.ml_context && scoreData.ml_context.explanation) {
      const mlExplanationHTML = `
        <div class="mt-3 pt-3 border-top">
          <p class="mb-1 fw-bold text-primary"><i class="bi bi-robot"></i> ML Insight</p>
          <p class="small text-secondary mb-0">
            ${scoreData.ml_context.explanation}
          </p>
        </div>
      `;
      document.getElementById('threatFactors').innerHTML += mlExplanationHTML;
    }
  }

  function displayMLAnomaly(data) {
    const card = document.getElementById('anomalyCard');

    if (!data.ml_available || data.distance == null) {
      card.innerHTML = '<p class="text-muted"><i class="bi bi-info-circle"></i> ML model not available or insufficient data.</p>';
      return;
    }

    const badge = data.is_anomaly
      ? '<span class="badge bg-danger fs-5 px-4 py-2"><i class="bi bi-exclamation-triangle-fill me-2"></i> ANOMALY</span>'
      : '<span class="badge bg-success fs-5 px-4 py-2"><i class="bi bi-check-circle-fill me-2"></i> NORMAL</span>';

    // Add context-aware message
    let contextMsg = '';
    if (!data.is_anomaly && data.threat_score && data.threat_score.score >= 50) {
      contextMsg = '<div class="alert bg-warning text-warning mt-3 small"><i class="bi bi-exclamation-triangle"></i> <strong>Note:</strong> High threat score with Normal ML behavior suggests stealthy "living-off-the-land" techniques.</div>';
    }

    card.innerHTML = `
      <div class="mb-4 text-center">${badge}</div>
      <div class="row text-center g-2">
         <div class="col-6">
           <div class="p-2 border rounded bg-subtle">
             <div class="small text-muted">Distance</div>
             <div class="fw-bold fs-5">${data.distance.toFixed(4)}</div>
           </div>
         </div>
         <div class="col-6">
           <div class="p-2 border rounded bg-subtle">
             <div class="small text-muted">Threshold</div>
             <div class="fw-bold fs-5">${data.threshold}</div>
           </div>
         </div>
      </div>
      ${contextMsg}
    `;
  }

  function displayMITRETechniques(techniques) {
    const card = document.getElementById('techniquesCard');

    if (!techniques || techniques.length === 0) {
      card.innerHTML = '<p class="text-muted text-center py-4">No MITRE ATT&CK techniques detected.</p>';
      return;
    }

    let html = '<div class="row g-3">';

    techniques.forEach(tech => {
      const severityClass = tech.severity === 'critical' ? 'danger' :
        tech.severity === 'high' ? 'warning' :
          tech.severity === 'medium' ? 'info' : 'secondary';

      html += `
        <div class="col-md-6">
          <div class="p-3 border rounded h-100 position-relative hover-shadow transition-all bg-surface">
            <div class="d-flex justify-content-between align-items-start mb-2">
              <span class="badge bg-${severityClass}">${tech.severity.toUpperCase()}</span>
              <small class="text-muted">${tech.technique_id}</small>
            </div>
            <h6 class="mb-1 text-primary fw-bold">
              <a href="https://attack.mitre.org/techniques/${tech.technique_id}/" target="_blank" class="text-decoration-none stretched-link">
                ${tech.technique_name}
              </a>
            </h6>
            <p class="small text-secondary mb-2 line-clamp-2">${tech.description}</p>
            <div class="d-flex gap-2">
               <span class="badge bg-light text-dark border">${tech.tactic}</span>
               <span class="badge bg-light text-dark border">${tech.event_count} events</span>
            </div>
          </div>
        </div>
      `;
    });

    html += '</div>';
    card.innerHTML = html;
  }

  function displayIOCs(iocs) {
    const card = document.getElementById('iocsCard');

    if (!iocs || Object.values(iocs).every(list => list.length === 0)) {
      card.innerHTML = '<p class="text-muted text-center py-4">No IOCs detected.</p>';
      return;
    }

    let html = '<ul class="nav nav-pills mb-3 gap-2" id="iocTabs" role="tablist">';
    let tabContent = '<div class="tab-content">';
    let firstTab = true;

    const iocIcons = {
      'suspicious_processes': 'bi-cpu',
      'suspicious_commands': 'bi-terminal',
      'registry_keys': 'bi-folder',
      'file_paths': 'bi-file-earmark',
      'ip_addresses': 'bi-globe',
      'domains': 'bi-link-45deg',
      'ports': 'bi-hdd-network',
      'hashes': 'bi-hash'
    };

    for (const [category, items] of Object.entries(iocs)) {
      if (!items || items.length === 0) continue;

      const tabId = category + 'Tab';
      const icon = iocIcons[category] || 'bi-exclamation-circle';
      const label = category.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());

      html += `
        <li class="nav-item">
          <a class="nav-link ${firstTab ? 'active' : ''} d-flex align-items-center gap-2" data-bs-toggle="pill" href="#${tabId}">
            <i class="${icon}"></i> ${label} 
            <span class="badge bg-white text-dark border">${items.length}</span>
          </a>
        </li>
      `;

      tabContent += `
        <div class="tab-pane fade ${firstTab ? 'show active' : ''}" id="${tabId}">
          <div class="list-group list-group-flush">
            ${items.map(item => `
              <div class="list-group-item px-0 py-2">
                <code class="text-danger bg-danger bg-opacity-10 px-2 py-1 rounded">${escapeHtml(item)}</code>
              </div>
            `).join('')}
          </div>
        </div>
      `;

      firstTab = false;
    }

    html += '</ul>';
    tabContent += '</div>';
    card.innerHTML = html + tabContent;
  }

  function displayTopEvents(events) {
    const card = document.getElementById('topEvents');

    if (!events || events.length === 0) {
      card.innerHTML = '<p class="text-muted">No event counts available.</p>';
      return;
    }

    const ul = document.createElement('div');
    ul.className = 'list-group list-group-flush';
    events.forEach(ev => {
      const item = document.createElement('div');
      item.className = 'list-group-item d-flex justify-content-between align-items-center px-3 py-2';
      item.innerHTML = `
        <span class="text-secondary">Event ID <strong>${ev.event_id}</strong></span>
        <span class="badge bg-primary rounded-pill">${ev.count}</span>
      `;
      ul.appendChild(item);
    });
    card.innerHTML = '';
    card.appendChild(ul);
  }

  function displayTimeline(timelineData) {
    const container = document.getElementById('timeline');
    container.innerHTML = '';

    if (!timelineData || timelineData.length === 0) {
      container.innerHTML = '<p class="text-muted text-center py-5">No timestamped events found.</p>';
      return;
    }

    const items = new vis.DataSet(timelineData.map(t => ({
      id: t.id,
      content: t.content,
      start: t.start,
      title: t.title || ''
    })));

    const options = {
      selectable: true,
      zoomable: true,
      orientation: 'top',
      height: '380px',
      maxHeight: '380px',
      verticalScroll: true
    };

    timeline = new vis.Timeline(container, items, options);
  }

  function displayAttackScenarios(scenarios) {
    const section = document.getElementById('attackScenariosSection');
    const card = document.getElementById('attackScenariosCard');

    if (!scenarios || scenarios.length === 0) {
      section.style.display = 'none';
      return;
    }

    section.style.display = 'block';

    let html = '';
    scenarios.forEach((scenario, idx) => {
      const severityClass = scenario.severity === 'critical' ? 'danger' :
        scenario.severity === 'high' ? 'warning' : 'info';

      // Minimalist Accordion
      html += `
        <div class="accordion mb-3" id="scenario${idx}">
          <div class="accordion-item border-0 shadow-sm mb-2">
            <h2 class="accordion-header">
              <button class="accordion-button ${idx > 0 ? 'collapsed' : ''} bg-surface" type="button" 
                      data-bs-toggle="collapse" data-bs-target="#collapse${idx}">
                <span class="badge bg-${severityClass} me-3">${scenario.severity.toUpperCase()}</span>
                <span class="fw-semibold">${scenario.name}</span>
              </button>
            </h2>
            <div id="collapse${idx}" class="accordion-collapse collapse ${idx === 0 ? 'show' : ''}" 
                 data-bs-parent="#scenario${idx}">
              <div class="accordion-body bg-subtle">
                <p class="mb-2"><strong>Description:</strong> ${scenario.description}</p>
                <div class="mt-3">
                    <strong class="text-primary">Recommendations:</strong>
                    <ul class="mt-1 mb-0">
                      ${scenario.recommendations.map(r => `<li>${r}</li>`).join('')}
                    </ul>
                </div>
              </div>
            </div>
          </div>
        </div>
      `;
    });

    card.innerHTML = html;
  }

  function displayLateralMovement(indicators) {
    const badge = document.getElementById('lateralBadge');
    const content = document.getElementById('lateralContent');

    if (!indicators || indicators.length === 0) {
      badge.style.display = 'none';
      content.innerHTML = '<p class="text-muted text-center py-4">No lateral movement detected.</p>';
      return;
    }

    badge.style.display = 'inline-block';
    badge.textContent = indicators.length;

    let html = '<div class="table-responsive"><table class="table table-hover align-middle mb-0">';
    html += '<thead class="bg-light"><tr><th>Type</th><th>Details</th><th>User</th><th>Timestamp</th></tr></thead><tbody>';

    indicators.forEach(ind => {
      html += `<tr>
        <td><span class="badge bg-danger">${ind.type}</span></td>
        <td><code class="text-wrap">${escapeHtml(ind.process || ind.description || '-')}</code></td>
        <td>${escapeHtml(ind.user || '-')}</td>
        <td class="text-muted small">${ind.timestamp || '-'}</td>
      </tr>`;
    });

    html += '</tbody></table></div>';
    content.innerHTML = html;
  }

  function displayPersistence(indicators) {
    const badge = document.getElementById('persistenceBadge');
    const content = document.getElementById('persistenceContent');

    if (!indicators || indicators.length === 0) {
      badge.style.display = 'none';
      content.innerHTML = '<p class="text-muted text-center py-4">No persistence mechanisms detected.</p>';
      return;
    }

    badge.style.display = 'inline-block';
    badge.textContent = indicators.length;

    let html = '<div class="table-responsive"><table class="table table-hover align-middle mb-0">';
    html += '<thead class="bg-light"><tr><th>Type</th><th>Details</th><th>User</th><th>Timestamp</th></tr></thead><tbody>';

    indicators.forEach(ind => {
      html += `<tr>
        <td><span class="badge bg-warning">${ind.type}</span></td>
        <td><code class="text-wrap">${escapeHtml(ind.details || ind.registry_key || ind.description || '-')}</code></td>
        <td>${escapeHtml(ind.user || '-')}</td>
        <td class="text-muted small">${ind.timestamp || '-'}</td>
      </tr>`;
    });

    html += '</tbody></table></div>';
    content.innerHTML = html;
  }

  function displayCredentialAccess(indicators) {
    const badge = document.getElementById('credAccessBadge');
    const content = document.getElementById('credAccessContent');

    if (!indicators || indicators.length === 0) {
      badge.style.display = 'none';
      content.innerHTML = '<p class="text-muted text-center py-4">No credential access attempts detected.</p>';
      return;
    }

    badge.style.display = 'inline-block';
    badge.textContent = indicators.length;

    let html = '<div class="table-responsive"><table class="table table-hover align-middle mb-0">';
    html += '<thead class="bg-light"><tr><th>Type</th><th>Details</th><th>User</th><th>Timestamp</th></tr></thead><tbody>';

    indicators.forEach(ind => {
      html += `<tr>
        <td><span class="badge bg-danger">${ind.type}</span></td>
        <td><code class="text-wrap">${escapeHtml(ind.process || ind.file_path || ind.description || '-')}</code></td>
        <td>${escapeHtml(ind.user || '-')}</td>
        <td class="text-muted small">${ind.timestamp || '-'}</td>
      </tr>`;
    });

    html += '</tbody></table></div>';
    content.innerHTML = html;
  }

  function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }
});
