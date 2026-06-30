document.addEventListener("DOMContentLoaded", () => {
    // Sliders
    const sshBfAttempts = document.getElementById("slider-ssh-bf-attempts");
    const valSshBfAttempts = document.getElementById("val-ssh-bf-attempts");
    
    const sshBfWindow = document.getElementById("slider-ssh-bf-window");
    const valSshBfWindow = document.getElementById("val-ssh-bf-window");
    
    const webBfAttempts = document.getElementById("slider-web-bf-attempts");
    const valWebBfAttempts = document.getElementById("val-web-bf-attempts");
    
    const webBfWindow = document.getElementById("slider-web-bf-window");
    const valWebBfWindow = document.getElementById("val-web-bf-window");
    
    const webScanThreshold = document.getElementById("slider-web-scan-threshold");
    const valWebScanThreshold = document.getElementById("val-web-scan-threshold");
    
    const webScanWindow = document.getElementById("slider-web-scan-window");
    const valWebScanWindow = document.getElementById("val-web-scan-window");
    
    const dosRateLimit = document.getElementById("slider-dos-rate-limit");
    const valDosRateLimit = document.getElementById("val-dos-rate-limit");

    // Buttons & Toast alerts
    const saveBtn = document.getElementById("save-settings-btn");
    const saveToast = document.getElementById("settings-save-toast");

    // 1. Sync labels with slider values on change
    function setupSliderSync(slider, label, suffix = "") {
        slider.addEventListener("input", (e) => {
            label.innerText = e.target.value + suffix;
        });
    }

    setupSliderSync(sshBfAttempts, valSshBfAttempts);
    setupSliderSync(sshBfWindow, valSshBfWindow, "m");
    setupSliderSync(webBfAttempts, valWebBfAttempts);
    setupSliderSync(webBfWindow, valWebBfWindow, "m");
    setupSliderSync(webScanThreshold, valWebScanThreshold);
    setupSliderSync(webScanWindow, valWebScanWindow, "m");
    setupSliderSync(dosRateLimit, valDosRateLimit);

    // 2. Fetch Active Configurations on load
    function loadConfig() {
        fetch("/api/config")
            .then(res => res.json())
            .then(config => {
                // Set slider inputs
                sshBfAttempts.value = config.ssh_bf_attempts;
                valSshBfAttempts.innerText = config.ssh_bf_attempts;
                
                sshBfWindow.value = config.ssh_bf_window_min;
                valSshBfWindow.innerText = config.ssh_bf_window_min + "m";
                
                webBfAttempts.value = config.web_bf_attempts;
                valWebBfAttempts.innerText = config.web_bf_attempts;
                
                webBfWindow.value = config.web_bf_window_min;
                valWebBfWindow.innerText = config.web_bf_window_min + "m";
                
                webScanThreshold.value = config.web_scan_threshold;
                valWebScanThreshold.innerText = config.web_scan_threshold;
                
                webScanWindow.value = config.web_scan_window_min;
                valWebScanWindow.innerText = config.web_scan_window_min + "m";
                
                dosRateLimit.value = config.dos_rate_limit;
                valDosRateLimit.innerText = config.dos_rate_limit;
            })
            .catch(err => console.error("Error loading configs:", err));
    }

    // 3. Post Configurations to Flask
    saveBtn.addEventListener("click", () => {
        const payload = {
            ssh_bf_attempts: parseInt(sshBfAttempts.value),
            ssh_bf_window_min: parseInt(sshBfWindow.value),
            web_bf_attempts: parseInt(webBfAttempts.value),
            web_bf_window_min: parseInt(webBfWindow.value),
            web_scan_threshold: parseInt(webScanThreshold.value),
            web_scan_window_min: parseInt(webScanWindow.value),
            dos_rate_limit: parseInt(dosRateLimit.value)
        };

        fetch("/api/config", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(payload)
        })
        .then(res => res.json())
        .then(data => {
            if (data.status === "success") {
                // Show saved toast banner
                saveToast.style.display = "block";
                window.scrollTo({ top: 0, behavior: 'smooth' });
                
                // Fade out after 3.5 seconds
                setTimeout(() => {
                    saveToast.style.display = "none";
                }, 3500);
            }
        })
        .catch(err => console.error("Error saving updated configs:", err));
    });

    // Run setup
    loadConfig();
});
