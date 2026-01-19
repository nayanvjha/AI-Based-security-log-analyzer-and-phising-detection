// Helper functions for visual analytics chart data calculation
window.calculateSeverityDistribution = function (techniques) {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    techniques.forEach(t => {
        const sev = (t.severity || 'LOW').toUpperCase();
        if (counts.hasOwnProperty(sev)) counts[sev]++;
    });
    return counts;
};

window.calculateTacticDistribution = function (techniques) {
    const counts = {};
    techniques.forEach(t => {
        const tactic = t.tactic || 'Unknown';
        counts[tactic] = (counts[tactic] || 0) + 1;
    });
    return counts;
};

window.calculateIOCBreakdown = function (iocs) {
    const breakdown = {};
    Object.keys(iocs).forEach(category => {
        if (Array.isArray(iocs[category]) && iocs[category].length > 0) {
            breakdown[category] = iocs[category].length;
        }
    });
    return breakdown;
};
