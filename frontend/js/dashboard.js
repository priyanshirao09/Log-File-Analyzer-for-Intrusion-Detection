document.addEventListener("DOMContentLoaded", () => {
    // DOM Elements
    const emptyState = document.getElementById("empty-dashboard-state");
    const dashboardContent = document.getElementById("dashboard-content");
    const statusBar = document.getElementById("status-bar");
    const statusText = document.getElementById("status-text");
    const filenameLabel = document.getElementById("active-filename-label");
    
    // Metrics DOM Elements
    const mTotalLines = document.getElementById("metric-total-lines");
    const mThreats = document.getElementById("metric-threats");
    const mUniqueIps = document.getElementById("metric-unique-ips");
    const mSevere = document.getElementById("metric-severe");
    
    const alertsFeed = document.getElementById("dashboard-alerts-list");
    
    // Modals DOM Elements
    const ipModal = document.getElementById("ip-details-modal");
    const closeIpModalBtn = document.getElementById("close-ip-modal");
    
    // Chart Variables
    let timelineChart = null;
    let severityChart = null;
    let categoryChart = null;
    let ipChart = null;

    // Theme Chart Styling defaults
    Chart.defaults.color = '#9ca3af';
    Chart.defaults.font.family = "'Outfit', sans-serif";
    Chart.defaults.font.size = 12;

    // 1. Fetch Dashboard Stats & Build Charts
    function loadDashboard() {
        fetch("/api/dashboard-stats")
            .then(res => res.json())
            .then(data => {
                if (!data.loaded) {
                    emptyState.style.display = "block";
                    dashboardContent.style.display = "none";
                    statusBar.className = "log-status-badge inactive";
                    statusText.innerText = "No active log file loaded";
                    return;
                }

                // Show dashboard data
                emptyState.style.display = "none";
                dashboardContent.style.display = "block";
                
                // Update header status
                statusBar.className = "log-status-badge";
                statusText.innerText = `Active Log: ${data.filename}`;
                filenameLabel.innerText = `SOC SIEM - ${data.filename.split('.')[0].toUpperCase()}`;

                // Update Metrics counts
                mTotalLines.innerText = data.total_entries.toLocaleString();
                mThreats.innerText = data.total_alerts.toLocaleString();
                mUniqueIps.innerText = data.unique_ips.toLocaleString();
                
                const severeCount = (data.severities.Critical || 0) + (data.severities.High || 0);
                mSevere.innerText = severeCount.toLocaleString();

                // Draw Charts
                drawTimelineChart(data.timeline);
                drawSeverityChart(data.severities);
                drawCategoryChart(data.types);
                drawIpChart(data.top_ips);
                
                // Load recent alert feed cards
                loadAlertFeed();
            })
            .catch(err => console.error("Error loading dashboard statistics:", err));
    }

    // 2. Load Alarms Feed Card List
    function loadAlertFeed() {
        fetch("/api/alerts")
            .then(res => res.json())
            .then(alerts => {
                alertsFeed.innerHTML = "";
                
                if (alerts.length === 0) {
                    alertsFeed.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 40px 0; font-size: 13px;">No alerts triggered. Logs appear clean.</div>`;
                    return;
                }

                // Show up to 15 recent alerts in the panel
                alerts.slice(0, 15).forEach(alert => {
                    const card = document.createElement("div");
                    const severityClass = alert.severity.toLowerCase();
                    card.className = `alert-item ${severityClass}`;
                    
                    card.innerHTML = `
                        <div class="alert-item-header">
                            <span class="alert-type">${alert.type}</span>
                            <span class="alert-time">${alert.timestamp.split(' ')[1] || alert.timestamp}</span>
                        </div>
                        <div class="alert-desc">${alert.description}</div>
                        <div class="alert-ip-badge" data-ip="${alert.ip}">Source IP: ${alert.ip}</div>
                    `;
                    
                    // Bind click for IP modal checks
                    card.querySelector(".alert-ip-badge").addEventListener("click", (e) => {
                        e.stopPropagation();
                        openIpModal(alert.ip);
                    });
                    
                    alertsFeed.appendChild(card);
                });
            })
            .catch(err => console.error("Error loading alerts feed:", err));
    }

    // 3. Render Graph 1: Timeline Log Density vs Alerts
    function drawTimelineChart(timeline) {
        const ctx = document.getElementById("timelineChart").getContext("2d");
        
        if (timelineChart) timelineChart.destroy();
        
        timelineChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: timeline.labels,
                datasets: [
                    {
                        label: 'Network Requests',
                        data: timeline.requests,
                        borderColor: '#0ea5e9',
                        backgroundColor: 'rgba(14, 165, 233, 0.05)',
                        borderWidth: 2,
                        tension: 0.3,
                        fill: true,
                        yAxisID: 'y'
                    },
                    {
                        label: 'Threat Flags',
                        data: timeline.alerts,
                        borderColor: '#ef4444',
                        backgroundColor: 'rgba(239, 68, 68, 0.2)',
                        borderWidth: 2,
                        tension: 0.2,
                        fill: true,
                        yAxisID: 'yAlert'
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'top', labels: { boxWidth: 12, padding: 15 } }
                },
                scales: {
                    x: {
                        grid: { color: 'rgba(255, 255, 255, 0.04)' },
                        ticks: { font: { family: 'JetBrains Mono', size: 10 } }
                    },
                    y: {
                        position: 'left',
                        grid: { color: 'rgba(255, 255, 255, 0.04)' },
                        title: { display: true, text: 'Requests / 5 min' }
                    },
                    yAlert: {
                        position: 'right',
                        grid: { drawOnChartArea: false },
                        title: { display: true, text: 'Alerts / 5 min' },
                        ticks: { stepSize: 1 }
                    }
                }
            }
        });
    }

    // 4. Render Graph 2: Alert Severity Donut Breakdown
    function drawSeverityChart(severities) {
        const ctx = document.getElementById("severityChart").getContext("2d");
        
        if (severityChart) severityChart.destroy();
        
        const labels = Object.keys(severities);
        const values = Object.values(severities);
        
        const bgColors = {
            'Critical': '#ef4444',
            'High': '#f97316',
            'Medium': '#f59e0b',
            'Info': '#3b82f6'
        };
        
        const colors = labels.map(l => bgColors[l] || '#6b7280');
        
        severityChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: values,
                    backgroundColor: colors,
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right', labels: { boxWidth: 10, padding: 10 } }
                },
                cutout: '65%'
            }
        });
    }

    // 5. Render Graph 3: Attack Categories Split
    function drawCategoryChart(types) {
        const ctx = document.getElementById("categoryChart").getContext("2d");
        
        if (categoryChart) categoryChart.destroy();
        
        const labels = Object.keys(types);
        const values = Object.values(types);
        
        categoryChart = new Chart(ctx, {
            type: 'polarArea',
            data: {
                labels: labels,
                datasets: [{
                    data: values,
                    backgroundColor: [
                        'rgba(239, 68, 68, 0.65)',
                        'rgba(249, 115, 22, 0.65)',
                        'rgba(245, 158, 11, 0.65)',
                        'rgba(59, 130, 246, 0.65)',
                        'rgba(16, 185, 129, 0.65)',
                        'rgba(167, 139, 250, 0.65)'
                    ],
                    borderColor: 'rgba(255,255,255,0.06)',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    r: {
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { display: false }
                    }
                },
                plugins: {
                    legend: { display: false }
                }
            }
        });
    }

    // 6. Render Graph 4: Top Offending IPs Horizontal Bar Chart
    function drawIpChart(topIps) {
        const ctx = document.getElementById("ipChart").getContext("2d");
        
        if (ipChart) ipChart.destroy();
        
        const labels = topIps.map(item => item.ip);
        const values = topIps.map(item => item.count);
        
        ipChart = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    data: values,
                    backgroundColor: 'rgba(88, 80, 236, 0.65)',
                    borderColor: '#5850ec',
                    borderWidth: 1,
                    borderRadius: 4
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: 'rgba(255, 255, 255, 0.04)' }, ticks: { precision: 0 } },
                    y: { grid: { display: false }, ticks: { font: { family: 'JetBrains Mono', size: 10 } } }
                }
            }
        });
    }

    // 7. IP Intelligence Modal Controller
    function openIpModal(ip) {
        fetch(`/api/lookup-ip?ip=${ip}`)
            .then(res => res.json())
            .then(data => {
                document.getElementById("modal-ip-address").innerHTML = `<code>${data.ip}</code>`;
                document.getElementById("modal-ip-category").innerText = data.category;
                document.getElementById("modal-ip-country").innerText = data.country;
                document.getElementById("modal-ip-isp").innerText = data.isp;
                
                const blacklistSpan = document.getElementById("modal-ip-blacklist");
                if (data.blacklisted) {
                    blacklistSpan.innerHTML = `<span class="badge critical">Blacklisted</span>`;
                } else {
                    blacklistSpan.innerHTML = `<span class="badge success">Clean</span>`;
                }
                
                document.getElementById("modal-ip-scope").innerText = data.private ? "Private Intranet Subnet" : "Public Web Range";
                document.getElementById("modal-threat-score").innerText = data.score;

                // Animate risk ring indicator color based on threat level
                const ring = document.getElementById("ip-threat-gauge");
                const score = data.score;
                
                let color = "var(--severity-success)";
                if (score >= 70) color = "var(--severity-critical)";
                else if (score >= 40) color = "var(--severity-high)";
                else if (score > 0) color = "var(--severity-medium)";
                
                // Conic gradient ring matching risk score percentage representation
                const deg = (score / 100) * 360;
                ring.style.background = `radial-gradient(closest-side, #0d1222 79%, transparent 80% 100%), conic-gradient(${color} ${deg}deg, rgba(255, 255, 255, 0.05) 0deg)`;

                // Open modal
                ipModal.classList.add("open");
            })
            .catch(err => console.error("Error looking up IP details:", err));
    }

    closeIpModalBtn.addEventListener("click", () => {
        ipModal.classList.remove("open");
    });

    window.addEventListener("click", (e) => {
        if (e.target === ipModal) {
            ipModal.classList.remove("open");
        }
    });

    // Run dashboard setup
    loadDashboard();
});
