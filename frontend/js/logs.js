document.addEventListener("DOMContentLoaded", () => {
    // State values
    let currentPage = 1;
    let totalLogs = 0;
    const perPage = 50;

    // DOM Elements
    const searchInput = document.getElementById("search-input");
    const filterType = document.getElementById("filter-type");
    const filterStatus = document.getElementById("filter-status");
    const applyFiltersBtn = document.getElementById("apply-filters-btn");
    
    const logsTableBody = document.getElementById("logs-table-body");
    const tableHeaderRow = document.getElementById("table-header-row");
    
    const paginationInfo = document.getElementById("pagination-info-label");
    const prevPageBtn = document.getElementById("prev-page-btn");
    const nextPageBtn = document.getElementById("next-page-btn");

    // Modal elements
    const logModal = document.getElementById("log-detail-modal");
    const closeLogModalBtn = document.getElementById("close-log-modal");
    const logDetailsGrid = document.getElementById("log-details-grid");
    const modalRawPayload = document.getElementById("modal-raw-payload");

    const ipModal = document.getElementById("ip-details-modal");
    const closeIpModalBtn = document.getElementById("close-ip-modal");

    // Download buttons
    const exportJsonBtn = document.getElementById("export-btn-json");
    const exportCsvBtn = document.getElementById("export-btn-csv");
    const exportHtmlBtn = document.getElementById("export-btn-html");

    // 1. Fetch Log Entries from Flask API
    function fetchLogs() {
        const query = searchInput.value;
        const type = filterType.value;
        const status = filterStatus.value;

        logsTableBody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-secondary); padding: 40px 0;">Searching logs database...</td></tr>`;

        fetch(`/api/logs?page=${currentPage}&per_page=${perPage}&search=${encodeURIComponent(query)}&type=${type}&status=${encodeURIComponent(status)}`)
            .then(res => res.json())
            .then(data => {
                totalLogs = data.total;
                renderTableHeader(type);
                renderTableBody(data.logs, type);
                updatePagination();
            })
            .catch(err => {
                console.error("Error loading parsed logs:", err);
                logsTableBody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--severity-critical); padding: 40px 0;">Failed to load logs from server.</td></tr>`;
            });
    }

    // 2. Adjust columns header dynamically
    function renderTableHeader(type) {
        if (type === "ssh") {
            tableHeaderRow.innerHTML = `
                <th style="width: 18%;">Timestamp</th>
                <th style="width: 15%;">Source IP</th>
                <th style="width: 12%;">User</th>
                <th style="width: 12%;">Status</th>
                <th style="width: 43%;">Event Description</th>
            `;
        } else {
            // Default to Apache Combined log columns
            tableHeaderRow.innerHTML = `
                <th style="width: 18%;">Timestamp</th>
                <th style="width: 15%;">Source IP</th>
                <th style="width: 10%;">Method</th>
                <th style="width: 37%;">Request Path</th>
                <th style="width: 10%;">Status</th>
                <th style="width: 10%;">Size</th>
            `;
        }
    }

    // 3. Render log rows with event triggers
    function renderTableBody(logs, type) {
        logsTableBody.innerHTML = "";
        
        if (logs.length === 0) {
            logsTableBody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 40px 0;">No matching log rows found.</td></tr>`;
            return;
        }

        logs.forEach(log => {
            const tr = document.createElement("tr");
            tr.style.cursor = "pointer";
            
            // Row double click opens details modal
            tr.addEventListener("click", () => {
                openLogDetails(log);
            });

            if (type === "ssh") {
                const statusBadge = log.status === "success" 
                    ? `<span class="badge success">Success</span>`
                    : log.status === "failed" ? `<span class="badge critical">Failed</span>` : `<span class="badge info">Info</span>`;

                tr.innerHTML = `
                    <td style="font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary);">${log.timestamp}</td>
                    <td><span class="ip-link">${log.ip}</span></td>
                    <td style="font-weight: 500;">${log.user !== "-" ? log.user : '<span style="color:var(--text-muted)">-</span>'}</td>
                    <td>${statusBadge}</td>
                    <td style="color: var(--text-secondary); text-overflow: ellipsis; white-space: nowrap; overflow: hidden; max-width: 300px;">${log.description}</td>
                `;
            } else {
                let statusBadgeClass = "info";
                if (log.status >= 500) statusBadgeClass = "critical";
                else if (log.status >= 400) statusBadgeClass = "high";
                else if (log.status >= 300) statusBadgeClass = "medium";
                else if (log.status >= 200) statusBadgeClass = "success";
                
                const statusBadge = `<span class="badge ${statusBadgeClass}">${log.status}</span>`;

                tr.innerHTML = `
                    <td style="font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary);">${log.timestamp}</td>
                    <td><span class="ip-link">${log.ip}</span></td>
                    <td style="font-weight: 600; font-size: 12px; color: #fff;">${log.method}</td>
                    <td style="color: var(--text-secondary); text-overflow: ellipsis; white-space: nowrap; overflow: hidden; max-width: 280px;" title="${log.path}">${log.path}</td>
                    <td>${statusBadge}</td>
                    <td style="font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary);">${log.size ? log.size.toLocaleString() + ' B' : '-'}</td>
                `;
            }

            // Bind click to IP Link within row to prevent trigger modal opening
            const ipLink = tr.querySelector(".ip-link");
            if (ipLink) {
                ipLink.addEventListener("click", (e) => {
                    e.stopPropagation();
                    openIpReputationModal(log.ip);
                });
            }

            logsTableBody.appendChild(tr);
        });
    }

    // 4. Modal 1: Open raw log row attributes
    function openLogDetails(log) {
        logDetailsGrid.innerHTML = "";
        modalRawPayload.innerText = log.raw;

        const commonItems = [
            { label: "IP Address", val: `<code>${log.ip}</code>` },
            { label: "Date & Time", val: log.timestamp },
            { label: "Log Format", val: log.log_type.toUpperCase() }
        ];

        let typeItems = [];
        if (log.log_type === "apache") {
            typeItems = [
                { label: "HTTP Method", val: `<code>${log.method}</code>` },
                { label: "HTTP Status Code", val: log.status },
                { label: "Request Path", val: log.path, full: true },
                { label: "Byte Length", val: log.size },
                { label: "Referrer URL", val: log.referrer, full: true },
                { label: "Browser User Agent", val: log.user_agent, full: true }
            ];
        } else {
            typeItems = [
                { label: "Target Username", val: `<code>${log.user}</code>` },
                { label: "Source Port", val: log.port },
                { label: "Event Type Tag", val: log.event_type },
                { label: "Authentication Status", val: log.status },
                { label: "Summary Description", val: log.description, full: true }
            ];
        }

        [...commonItems, ...typeItems].forEach(item => {
            const div = document.createElement("div");
            div.className = "detail-item";
            if (item.full) div.classList.add("detail-val-full");
            
            div.innerHTML = `
                <div class="detail-lbl">${item.label}</div>
                <div class="detail-val">${item.val}</div>
            `;
            logDetailsGrid.appendChild(div);
        });

        logModal.classList.add("open");
    }

    // 5. Modal 2: Open IP reputation details
    function openIpReputationModal(ip) {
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
                
                document.getElementById("modal-ip-scope").innerText = data.private ? "Private Local Scope" : "Public Host Range";
                document.getElementById("modal-threat-score").innerText = data.score;

                const ring = document.getElementById("ip-threat-gauge");
                const score = data.score;
                
                let color = "var(--severity-success)";
                if (score >= 70) color = "var(--severity-critical)";
                else if (score >= 40) color = "var(--severity-high)";
                else if (score > 0) color = "var(--severity-medium)";
                
                const deg = (score / 100) * 360;
                ring.style.background = `radial-gradient(closest-side, #0d1222 79%, transparent 80% 100%), conic-gradient(${color} ${deg}deg, rgba(255, 255, 255, 0.05) 0deg)`;

                ipModal.classList.add("open");
            })
            .catch(err => console.error("Error fetching IP intel:", err));
    }

    // 6. Pagination UI updates
    function updatePagination() {
        const start = (currentPage - 1) * perPage + 1;
        const end = Math.min(currentPage * perPage, totalLogs);
        
        if (totalLogs === 0) {
            paginationInfo.innerText = "Showing 0 of 0 entries";
            prevPageBtn.disabled = true;
            nextPageBtn.disabled = true;
            return;
        }

        paginationInfo.innerText = `Showing ${start.toLocaleString()} - ${end.toLocaleString()} of ${totalLogs.toLocaleString()} entries`;
        
        prevPageBtn.disabled = currentPage === 1;
        nextPageBtn.disabled = end >= totalLogs;
    }

    prevPageBtn.addEventListener("click", () => {
        if (currentPage > 1) {
            currentPage--;
            fetchLogs();
        }
    });

    nextPageBtn.addEventListener("click", () => {
        currentPage++;
        fetchLogs();
    });

    applyFiltersBtn.addEventListener("click", () => {
        currentPage = 1;
        fetchLogs();
    });

    // Press enter inside inputs triggers search
    searchInput.addEventListener("keypress", (e) => {
        if (e.key === "Enter") {
            currentPage = 1;
            fetchLogs();
        }
    });
    filterStatus.addEventListener("keypress", (e) => {
        if (e.key === "Enter") {
            currentPage = 1;
            fetchLogs();
        }
    });

    // 7. Modals close triggers
    closeLogModalBtn.addEventListener("click", () => logModal.classList.remove("open"));
    closeIpModalBtn.addEventListener("click", () => ipModal.classList.remove("open"));
    
    window.addEventListener("click", (e) => {
        if (e.target === logModal) logModal.classList.remove("open");
        if (e.target === ipModal) ipModal.classList.remove("open");
    });

    // 8. Download report redirects
    exportJsonBtn.addEventListener("click", () => window.location.href = "/api/export?format=json");
    exportCsvBtn.addEventListener("click", () => window.location.href = "/api/export?format=csv");
    exportHtmlBtn.addEventListener("click", () => window.location.href = "/api/export?format=html");

    // Initialize list load
    fetchLogs();
});
