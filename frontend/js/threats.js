document.addEventListener("DOMContentLoaded", () => {
    // DOM Elements
    const ipInput = document.getElementById("ip-lookup-input");
    const checkBtn = document.getElementById("ip-lookup-btn");
    
    const lookupEmpty = document.getElementById("lookup-empty");
    const lookupResult = document.getElementById("lookup-result");
    
    // Result DOM Elements
    const resIp = document.getElementById("lookup-res-ip");
    const resCategory = document.getElementById("lookup-res-category");
    const resCountry = document.getElementById("lookup-res-country");
    const resIsp = document.getElementById("lookup-res-isp");
    const resBlacklist = document.getElementById("lookup-res-blacklist");
    const resScope = document.getElementById("lookup-res-scope");
    const resScoreVal = document.getElementById("lookup-score-val");
    const resThreatRing = document.getElementById("lookup-threat-ring");

    const blacklistFeedContainer = document.getElementById("blacklist-feed-container");

    // 1. Fetch Blacklist Feeds
    function loadBlacklistFeed() {
        fetch("/api/blacklist")
            .then(res => res.json())
            .then(feed => {
                blacklistFeedContainer.innerHTML = "";
                
                if (feed.length === 0) {
                    blacklistFeedContainer.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 20px 0; font-size: 13px;">No blacklisted IPs cached in system.</div>`;
                    return;
                }

                feed.forEach(item => {
                    const card = document.createElement("div");
                    card.style.background = "rgba(255, 255, 255, 0.02)";
                    card.style.border = "1px solid var(--border-color)";
                    card.style.borderRadius = "8px";
                    card.style.padding = "12px 16px";
                    card.style.display = "flex";
                    card.style.justifyContent = "space-between";
                    card.style.alignItems = "center";
                    card.style.cursor = "pointer";
                    card.style.transition = "background-color 0.2s, border-color 0.2s";

                    card.innerHTML = `
                        <div>
                            <div style="font-family: var(--font-mono); font-weight: 600; color: #fff; margin-bottom: 4px;">${item.ip}</div>
                            <div style="font-size: 11px; color: var(--text-secondary);">${item.category} &bull; ${item.country}</div>
                        </div>
                        <div style="text-align: right;">
                            <span class="badge critical" style="box-shadow: none;">Score: ${item.score}</span>
                            <div style="font-size: 10px; color: var(--text-muted); margin-top: 4px; font-family: var(--font-mono);">${item.isp.substring(0, 15)}</div>
                        </div>
                    `;

                    // Clicking a feed card loads it into the manual lookup area
                    card.addEventListener("click", () => {
                        ipInput.value = item.ip;
                        performLookup(item.ip);
                    });

                    blacklistFeedContainer.appendChild(card);
                });
            })
            .catch(err => console.error("Error loading static blacklist feed:", err));
    }

    // 2. Perform Lookup action
    function performLookup(ip) {
        if (!ip) return;

        fetch(`/api/lookup-ip?ip=${ip}`)
            .then(res => res.json())
            .then(data => {
                // Populate results fields
                resIp.innerHTML = `<code>${data.ip}</code>`;
                resCategory.innerText = data.category;
                resCountry.innerText = data.country;
                resIsp.innerText = data.isp;
                
                if (data.blacklisted) {
                    resBlacklist.innerHTML = `<span class="badge critical">Blacklisted</span>`;
                } else {
                    resBlacklist.innerHTML = `<span class="badge success">Clean</span>`;
                }
                
                resScope.innerText = data.private ? "Local / Intranet Address" : "Public Web Network";
                resScoreVal.innerText = data.score;

                // Animate threat gauge ring
                const score = data.score;
                let color = "var(--severity-success)";
                
                if (score >= 70) color = "var(--severity-critical)";
                else if (score >= 40) color = "var(--severity-high)";
                else if (score > 0) color = "var(--severity-medium)";
                
                const deg = (score / 100) * 360;
                resThreatRing.style.background = `radial-gradient(closest-side, #10162a 79%, transparent 80% 100%), conic-gradient(${color} ${deg}deg, rgba(255, 255, 255, 0.05) 0deg)`;

                // Toggle visibility cards
                lookupEmpty.style.display = "none";
                lookupResult.style.display = "block";
            })
            .catch(err => {
                console.error("Error checking IP reputation:", err);
            });
    }

    checkBtn.addEventListener("click", () => {
        const ip = ipInput.value.trim();
        performLookup(ip);
    });

    ipInput.addEventListener("keypress", (e) => {
        if (e.key === "Enter") {
            const ip = ipInput.value.trim();
            performLookup(ip);
        }
    });

    // Run setup
    loadBlacklistFeed();
});
