// Chart rendering function - now supports different ID prefixes for flexibility
// Store chart instances to destroy them before recreating
window.chartInstances = {};

function renderMainDashboardCharts(chartData) {
    renderCharts(chartData, 'main');
}

function renderCharts(chartData, idPrefix = 'main') {
    if (!chartData) {
        console.warn('No chart data available');
        return;
    }

    const dashboard = document.getElementById(`${idPrefix}ChartsDashboard`);
    if (dashboard) {
        dashboard.style.display = 'block';
    }

    // Destroy existing charts to prevent "canvas already in use" error
    const chartIds = ['ThreatScoreGauge', 'SeverityChart', 'TacticsChart', 'IocChart', 'TopTechniquesChart'];
    chartIds.forEach(id => {
        const fullId = `${idPrefix}${id}`;
        if (window.chartInstances[fullId]) {
            window.chartInstances[fullId].destroy();
            delete window.chartInstances[fullId];
        }
    });

    const colors = { critical: '#dc3545', high: '#fd7e14', medium: '#ffc107', low: '#28a745', primary: '#0d6efd' };

    // 1. Threat Score Gauge
    const threatScore = chartData.threat_score || 0;
    const scoreColor = threatScore > 70 ? colors.critical : threatScore > 40 ? colors.high : colors.low;

    window.chartInstances[`${idPrefix}ThreatScoreGauge`] = new Chart(document.getElementById(`${idPrefix}ThreatScoreGauge`), {
        type: 'doughnut',
        data: { datasets: [{ data: [threatScore, 100 - threatScore], backgroundColor: [scoreColor, '#e9ecef'], borderWidth: 0 }] },
        options: { cutout: '75%', plugins: { legend: { display: false }, tooltip: { enabled: false } }, rotation: -90, circumference: 180 },
        plugins: [{
            id: 'centerText', beforeDraw: (chart) => {
                const { ctx, chartArea: { width, height } } = chart;
                ctx.save();
                ctx.font = 'bold 32px Inter';
                ctx.fillStyle = scoreColor;
                ctx.textAlign = 'center';
                ctx.fillText(threatScore, width / 2, height * 0.75);
                ctx.font = '14px Inter';
                ctx.fillStyle = '#6c757d';
                ctx.fillText('/100', width / 2, height * 0.75 + 20);
                ctx.restore();
            }
        }]
    });

    // 2. Severity Distribution
    const sevDist = chartData.severity_distribution || {};
    window.chartInstances[`${idPrefix}SeverityChart`] = new Chart(document.getElementById(`${idPrefix}SeverityChart`), {
        type: 'bar',
        data: {
            labels: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
            datasets: [{
                label: 'Techniques', data: [sevDist.CRITICAL || 0, sevDist.HIGH || 0, sevDist.MEDIUM || 0, sevDist.LOW || 0],
                backgroundColor: [colors.critical, colors.high, colors.medium, colors.low]
            }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } }
    });

    // 3. MITRE Tactics
    const tacticDist = chartData.tactic_distribution || {};
    const tacticLabels = Object.keys(tacticDist).slice(0, 8);
    window.chartInstances[`${idPrefix}TacticsChart`] = new Chart(document.getElementById(`${idPrefix}TacticsChart`), {
        type: 'bar',
        data: { labels: tacticLabels, datasets: [{ label: 'Count', data: tacticLabels.map(t => tacticDist[t]), backgroundColor: colors.primary }] },
        options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true } } }
    });

    // 4. IOC Breakdown
    const iocBreakdown = chartData.ioc_breakdown || {};
    const iocLabels = Object.keys(iocBreakdown);
    if (iocLabels.length > 0) {
        window.chartInstances[`${idPrefix}IocChart`] = new Chart(document.getElementById(`${idPrefix}IocChart`), {
            type: 'doughnut',
            data: {
                labels: iocLabels.map(l => l.replace(/_/g, ' ').toUpperCase()),
                datasets: [{ data: iocLabels.map(k => iocBreakdown[k]), backgroundColor: ['#0d6efd', '#6610f2', '#6f42c1', '#d63384', '#dc3545', '#fd7e14'] }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }
        });
    }

    // 5. Top Techniques
    const topTechs = chartData.top_techniques || [];
    if (topTechs.length > 0) {
        window.chartInstances[`${idPrefix}TopTechniquesChart`] = new Chart(document.getElementById(`${idPrefix}TopTechniquesChart`), {
            type: 'bar',
            data: {
                labels: topTechs.map(t => `${t.id}: ${t.name.substring(0, 30)}`),
                datasets: [{ label: 'Event Count', data: topTechs.map(t => t.count), backgroundColor: colors.critical }]
            },
            options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true } } }
        });
    }

    console.log(`Charts rendered with prefix: ${idPrefix}`);
}
