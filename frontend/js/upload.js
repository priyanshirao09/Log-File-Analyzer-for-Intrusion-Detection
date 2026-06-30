document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("file-input");
    const browseBtn = document.getElementById("browse-btn");
    const formatSelect = document.getElementById("log-format-select");
    
    const feedbackCard = document.getElementById("upload-feedback-card");
    const feedbackTitle = document.getElementById("feedback-title");
    const feedbackDesc = document.getElementById("feedback-desc");
    
    const genApacheBtn = document.getElementById("gen-apache-btn");
    const genSshBtn = document.getElementById("gen-ssh-btn");

    // 1. Drag and Drop Actions
    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("dragover");
    });

    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        
        if (e.dataTransfer.files.length > 0) {
            handleFileUpload(e.dataTransfer.files[0]);
        }
    });

    browseBtn.addEventListener("click", () => {
        fileInput.click();
    });

    fileInput.addEventListener("change", (e) => {
        if (e.target.files.length > 0) {
            handleFileUpload(e.target.files[0]);
        }
    });

    // 2. Handle Upload to Flask API
    function handleFileUpload(file) {
        // Validation check
        if (file.size > 5 * 1024 * 1024) {
            showFeedback(false, "File Too Large", "Log files must not exceed 5MB in size.");
            return;
        }

        const formData = new FormData();
        formData.append("file", file);
        formData.append("log_type", formatSelect.value);

        feedbackTitle.innerText = "Analyzing log file...";
        feedbackDesc.innerText = "Scanning structures and evaluating signatures...";
        feedbackCard.style.display = "block";
        feedbackCard.style.borderLeftColor = "var(--severity-info)";

        fetch("/api/upload", {
            method: "POST",
            body: formData
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === "success") {
                showFeedback(
                    true, 
                    "Logs Parsed Successfully", 
                    `Analyzed "${data.filename}". Parsed ${data.total_parsed} lines and detected ${data.total_alerts} security threat indicators.`
                );
            } else {
                showFeedback(false, "Parsing Failed", data.error || "An unknown parsing error occurred.");
            }
        })
        .catch(err => {
            showFeedback(false, "Network Error", "Failed to connect to the intrusion detection server API.");
            console.error(err);
        });
    }

    // 3. Simulated Logs Generator API Calls
    function triggerSimulation(type) {
        feedbackTitle.innerText = "Synthesizing attack indicators...";
        feedbackDesc.innerText = `Simulating a realistic sequence of ${type.toUpperCase()} log traffic...`;
        feedbackCard.style.display = "block";
        feedbackCard.style.borderLeftColor = "var(--severity-info)";

        fetch("/api/generate-samples", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ type: type })
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === "success") {
                showFeedback(
                    true, 
                    "Simulation Logs Injected", 
                    `Generated "${data.filename}" on localhost. Parsed ${data.total_parsed} lines and detected ${data.total_alerts} security anomalies.`
                );
            } else {
                showFeedback(false, "Simulation Failed", data.error || "Could not synthesize log files.");
            }
        })
        .catch(err => {
            showFeedback(false, "Network Error", "Could not connect to simulation server endpoint.");
            console.error(err);
        });
    }

    genApacheBtn.addEventListener("click", () => triggerSimulation("apache"));
    genSshBtn.addEventListener("click", () => triggerSimulation("ssh"));

    // 4. Show Feedback card helper
    function showFeedback(isSuccess, title, message) {
        feedbackCard.style.display = "block";
        feedbackTitle.innerText = title;
        feedbackDesc.innerText = message;
        
        if (isSuccess) {
            feedbackCard.style.borderLeftColor = "var(--severity-success)";
        } else {
            feedbackCard.style.borderLeftColor = "var(--severity-critical)";
        }
    }
});
