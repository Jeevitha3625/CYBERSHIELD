
/* =====================================================
   CYBERSHIELD - PHISHING AND SCAM DETECTION
   Spring Boot + Browser Email Classifier
   ===================================================== */

let selectedType = "url";
let emailClassifierPromise = null;


/* =====================================================
   LOAD EMAIL CLASSIFIER
   ===================================================== */

async function getEmailClassifier() {

    if (!emailClassifierPromise) {

        emailClassifierPromise = import(
            "https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.7.2"
        ).then(async (transformers) => {

            return await transformers.pipeline(
                "text-classification",
                "Project-Bastion/phishing-email-classifier",
                { dtype: "q8" }
            );

        }).catch(error => {

            console.error("Classifier loading failed:", error);

            emailClassifierPromise = null;

            throw error;

        });

    }

    return emailClassifierPromise;
}


/* =====================================================
   ANALYZE EMAIL USING CLASSIFIER
   ===================================================== */

async function analyzeEmailWithAI(content) {

    const classifier = await getEmailClassifier();

    const output = await classifier(content);

    console.log("Email classifier output:", output);

    if (!Array.isArray(output) || output.length === 0) {
        throw new Error("Invalid classifier response.");
    }

    const predictions = output[0].label
        ? output
        : output[0];

    if (!Array.isArray(predictions)) {
        throw new Error("Classifier predictions are unavailable.");
    }

    const phishing = predictions.find(item =>
        /phish|label_1/i.test(item.label)
    );

    const legitimate = predictions.find(item =>
        /legitimate|label_0/i.test(item.label)
    );

    if (phishing && typeof phishing.score === "number") {
        return phishing.score;
    }

    if (legitimate && typeof legitimate.score === "number") {
        return 1 - legitimate.score;
    }

    throw new Error("Could not identify phishing prediction.");
}


/* =====================================================
   SELECT DETECTION TYPE
   ===================================================== */

function selectType(type) {

    selectedType = type;

    document.querySelectorAll(".type-button").forEach(button => {

        button.classList.remove("active");

        if (button.dataset.type === type) {
            button.classList.add("active");
        }

    });

    const input = document.getElementById("contentInput");

    if (!input) return;

    if (type === "url") {

        input.placeholder =
            "Enter the suspicious website URL...";

    } else if (type === "email") {

        input.placeholder =
            "Paste the suspicious email content...";

    } else {

        input.placeholder =
            "Paste the suspicious SMS or message...";

    }

    updateCharacterCount();
}


/* =====================================================
   CHARACTER COUNT
   ===================================================== */

function updateCharacterCount() {

    const input = document.getElementById("contentInput");

    const counter = document.getElementById("characterCount");

    if (!input || !counter) return;

    counter.textContent = `${input.value.length} characters`;
}


/* =====================================================
   ANALYZE CONTENT
   ===================================================== */

async function analyzeContent() {

    const input = document.getElementById("contentInput");

    const button = document.getElementById("analyzeButton");

    const buttonText = document.getElementById("buttonText");

    const buttonIcon = document.getElementById("buttonIcon");

    const loading = document.getElementById("loading");

    const resultContainer = document.getElementById("resultContainer");

    if (!input) return;

    const content = input.value.trim();

    if (!content) {

        alert("Please enter a URL, email or message.");

        input.focus();

        return;
    }

    if (content.length < 5) {

        alert("Please enter more content for analysis.");

        input.focus();

        return;
    }

    if (resultContainer) {
        resultContainer.style.display = "none";
    }

    if (button) button.disabled = true;

    if (loading) loading.style.display = "block";

    if (buttonText) buttonText.textContent = "Analyzing...";

    if (buttonIcon) buttonIcon.textContent = "⏳";

    try {

        // STEP 1: JAVA BACKEND

        const response = await fetch(
            "https://cybershield-8yju.onrender.com/api/analyze",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    type: selectedType,
                    content: content
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error ||
                data.message ||
                "Backend analysis failed."
            );

        }

        if (
            typeof data.riskScore !== "number" ||
            !data.result ||
            !data.message ||
            !Array.isArray(data.indicators)
        ) {

            console.error("Unexpected backend response:", data);

            throw new Error("Invalid backend response.");

        }

        // STEP 2: EMAIL CLASSIFIER

        if (selectedType === "email") {

            const javaScore = data.riskScore;

            try {

                if (buttonText) {
                    buttonText.textContent =
                        "Checking email classifier...";
                }

                const aiProbability =
                    await analyzeEmailWithAI(content);

                const aiScore = Math.round(
                    aiProbability * 100
                );

                // STEP 3: COMBINED SCORE

                const combinedScore = Math.round(
                    (javaScore * 0.70) +
                    (aiScore * 0.30)
                );

                data.riskScore = Math.min(
                    100,
                    combinedScore
                );

                // STEP 4: UPDATE RISK LEVEL

                if (data.riskScore >= 65) {

                    data.result = "DANGEROUS";

                    data.riskLevel = "HIGH";

                    data.message =
                        "High-risk signals detected. Avoid suspicious links and never share sensitive information.";

                } else if (data.riskScore >= 30) {

                    data.result = "SUSPICIOUS";

                    data.riskLevel = "MEDIUM";

                    data.message =
                        "Suspicious signals detected. Verify the sender before taking action.";

                } else {

                    data.result = "NO OBVIOUS THREAT";

                    data.riskLevel = "LOW";

                    data.message =
                        "No strong phishing signals detected. This does not guarantee safety.";

                }

                data.indicators.push(
                    "Java detection score: " + javaScore + "%"
                );

                data.indicators.push(
                    "Email classifier score: " + aiScore + "%"
                );

                data.indicators.push(
                    "Combined score: 70% Java + 30% classifier"
                );

            } catch (aiError) {

                console.error(
                    "Email classifier error:",
                    aiError
                );

                data.indicators.push(
                    "Email classifier unavailable. Java backend result displayed."
                );

            }

        }

        // STEP 5: DISPLAY RESULT

        displayResult(data);

    } catch (error) {

        console.error("Detection error:", error);

        if (error instanceof TypeError) {

            alert(
                "Cannot connect to backend. Make sure Spring Boot is running at https://cybershield-8yju.onrender.com."
            );

        } else {

            alert(
                error.message ||
                "Something went wrong during analysis."
            );

        }

    } finally {

        if (loading) loading.style.display = "none";

        if (button) button.disabled = false;

        if (buttonText) {
            buttonText.textContent = "Analyze for Threats";
        }

        if (buttonIcon) {
            buttonIcon.textContent = "🔍";
        }

    }

}


/* =====================================================
   DISPLAY RESULT
   ===================================================== */

function displayResult(data) {

    const resultContainer =
        document.getElementById("resultContainer");

    const resultTitle =
        document.getElementById("resultTitle");

    const riskScore =
        document.getElementById("riskScore");

    const riskProgress =
        document.getElementById("riskProgress");

    const resultMessage =
        document.getElementById("resultMessage");

    const indicatorsList =
        document.getElementById("indicatorsList");

    const resultIcon =
        document.getElementById("resultIcon");

    if (!resultContainer) return;

    resultContainer.style.display = "block";

    // SCORE ANIMATION

    if (riskScore) {

        animateNumber(
            riskScore,
            0,
            data.riskScore,
            700
        );

    }

    // PROGRESS BAR

    if (riskProgress) {

        riskProgress.style.width = "0%";

        setTimeout(() => {

            riskProgress.style.width =
                data.riskScore + "%";

        }, 100);

    }

    // RESULT TITLE

    if (resultTitle) {
        resultTitle.textContent = data.result;
    }

    // RESULT MESSAGE

    if (resultMessage) {
        resultMessage.textContent = data.message;
    }

    // RESULT ICON

    if (resultIcon) {

        if (data.riskScore >= 65) {

            resultIcon.textContent = "🚨";

        } else if (data.riskScore >= 30) {

            resultIcon.textContent = "⚠️";

        } else {

            resultIcon.textContent = "🛡️";

        }

    }

    updateRiskStyle(data.riskScore);

    // INDICATORS WITH DYNAMIC SYMBOLS AND COLORS

    // DYNAMIC INDICATORS

if (indicatorsList) {

    indicatorsList.innerHTML = "";

    let icon = "🔰";
    let statusClass = "safe-indicator";

    if (data.riskScore >= 65) {
        icon = "🚨";
        statusClass = "danger-indicator";
    } 
    else if (data.riskScore >= 30) {
        icon = "⚠️";
        statusClass = "warning-indicator";
    }

    data.indicators.forEach(indicator => {

        const li = document.createElement("li");
        li.className = statusClass;

        const symbol = document.createElement("span");
        symbol.className = "indicator-icon";
        symbol.textContent = icon;

        const message = document.createElement("span");
        message.textContent = indicator;

        li.appendChild(symbol);
        li.appendChild(message);

        indicatorsList.appendChild(li);

    });

    if (data.riskScore < 30 && data.indicators.length === 0) {

        const li = document.createElement("li");
        li.className = "safe-indicator";
        li.textContent = "🔰 No obvious threats detected";

        indicatorsList.appendChild(li);
    }
}
}

/* =====================================================
   UPDATE RISK COLORS
   ===================================================== */


function updateRiskStyle(score) {

    const resultTitle =
        document.getElementById("resultTitle");

    const resultIcon =
        document.getElementById("resultIcon");

    if (!resultTitle) return;

    // Keep title background transparent
    resultTitle.style.backgroundColor = "transparent";
    resultTitle.style.padding = "";
    resultTitle.style.borderRadius = "";
    resultTitle.style.display = "";

    if (score >= 65) {

        resultTitle.style.color = "#ef4444";

    } else if (score >= 30) {

        resultTitle.style.color = "#f59e0b";

    } else {

        resultTitle.style.color = "#4ade80";

    }

    if (resultIcon) {
        resultIcon.style.background = "transparent";
    }
}



/* =====================================================
   ANIMATE RISK SCORE
   ===================================================== */

function animateNumber(element, start, end, duration) {

    const startTime = performance.now();

    function update(currentTime) {

        const elapsed = currentTime - startTime;

        const progress = Math.min(
            elapsed / duration,
            1
        );

        const value = Math.floor(
            start + (end - start) * progress
        );

        element.textContent = value;

        if (progress < 1) {
            requestAnimationFrame(update);
        }

    }

    requestAnimationFrame(update);

}


/* =====================================================
   RESET DETECTOR
   ===================================================== */

function resetDetector() {

    const input =
        document.getElementById("contentInput");

    const resultContainer =
        document.getElementById("resultContainer");

    const riskProgress =
        document.getElementById("riskProgress");

    const riskScore =
        document.getElementById("riskScore");

    if (input) {
        input.value = "";
    }

    if (resultContainer) {
        resultContainer.style.display = "none";
    }

    if (riskProgress) {
        riskProgress.style.width = "0%";
    }

    if (riskScore) {
        riskScore.textContent = "0";
    }

    updateCharacterCount();

    if (input) {
        input.focus();
    }

    window.scrollTo({
        top: 0,
        behavior: "smooth"
    });

}


/* =====================================================
   PAGE INITIALIZATION
   ===================================================== */

document.addEventListener("DOMContentLoaded", function () {

    updateCharacterCount();

    const input =
        document.getElementById("contentInput");

    if (input) {

        input.addEventListener(
            "input",
            updateCharacterCount
        );

        input.addEventListener(
            "keydown",
            function (event) {

                if (
                    event.ctrlKey &&
                    event.key === "Enter"
                ) {

                    analyzeContent();

                }

            }
        );

    }

});

/* =====================================================
   CYBERSHIELD - DASHBOARD INTERACTIONS
   Add this section at the bottom of script.js
   ===================================================== */


/* ---------- SIDEBAR COLLAPSE ---------- */

function toggleSidebar() {

    const sidebar = document.getElementById("sidebar");
    const toggle = document.getElementById("sidebarToggle");

    if (!sidebar || !toggle) return;

    sidebar.classList.toggle("collapsed");

    const collapsed = sidebar.classList.contains("collapsed");

    toggle.textContent = collapsed ? "▶" : "◀";
    toggle.title = collapsed ? "Expand sidebar" : "Collapse sidebar";
}


/* ---------- DASHBOARD NAVIGATION ---------- */

function showDashboardView(viewName) {

    document.querySelectorAll(".dashboard-view").forEach(view => {
        view.classList.remove("active");
    });

    const selectedView = document.getElementById("view-" + viewName);

    if (selectedView) {
        selectedView.classList.add("active");
    }

    document.querySelectorAll(".menu-item").forEach(item => {
        item.classList.toggle(
            "active",
            item.dataset.view === viewName
        );
    });

    const headings = {
        overview: "Security Overview",
        scan: "Threat Analysis Center",
        qr: "QR Code Scanner",
        phone: "Phone Number Checker",
        history: "Scan History",
        analytics: "Threat Analytics",
        notifications: "Notifications",
        reports: "PDF Security Reports",
        settings: "Dashboard Settings"
    };

    const heading = document.getElementById("pageHeading");
    const breadcrumb = document.getElementById("breadcrumb");

    if (heading) {
        heading.textContent = headings[viewName] || "CYBERSHIELD";
    }

    if (breadcrumb) {
        breadcrumb.textContent = viewName.toUpperCase();
    }

    if (viewName === "overview") {
        updateDashboardStats();
        renderRecentScans();
    }

    if (viewName === "history") {
        renderScanHistory();
    }

    if (viewName === "analytics") {
        renderAnalytics();
    }

    if (viewName === "notifications") {
        renderNotifications();
    }
}


/* ---------- OPEN SCAN PAGE ---------- */



    function openScanView(type) {

    showDashboardView("scan");

    selectedType = type;

    // Highlight the selected sidebar item
    document.querySelectorAll(".menu-item").forEach(item => {
        item.classList.toggle("active", item.dataset.view === type);
    });

    const scannerDetails = {
        url: {
            title: "Scan Website URL",
            description: "Check suspicious website links for phishing threats.",
            label: "Enter suspicious website URL",
            placeholder: "Enter the suspicious website URL..."
        },
        email: {
            title: "Scan Email",
            description: "Analyze email content for phishing and scam indicators.",
            label: "Enter suspicious email content",
            placeholder: "Paste the suspicious email content..."
        },
        message: {
            title: "Scan Message",
            description: "Check SMS and messages for possible scam indicators.",
            label: "Enter suspicious message",
            placeholder: "Paste the suspicious SMS or message..."
        }
    };

    const details = scannerDetails[type];

    if (!details) return;

    const pageTitle = document.querySelector("#view-scan .page-intro h1");
    const pageDescription = document.querySelector("#view-scan .page-intro p");
    const inputLabel = document.querySelector("#view-scan .label-row label");
    const input = document.getElementById("contentInput");

    const typeButtons = document.querySelector(".type-buttons");

    if (typeButtons) {
        typeButtons.style.display = "none";
    }

    if (pageTitle) pageTitle.textContent = details.title;
    if (pageDescription) pageDescription.textContent = details.description;
    if (inputLabel) inputLabel.textContent = details.label;

    if (input) {
        input.value = "";
        input.placeholder = details.placeholder;
        updateCharacterCount();
        input.focus();
    }

    const result = document.getElementById("resultContainer");
    const loading = document.getElementById("loading");

    if (result) result.style.display = "none";
    if (loading) loading.style.display = "none";

    const heading = document.getElementById("pageHeading");

    if (heading) {
        heading.textContent = details.title;
    }
}

/* ---------- SCAN HISTORY STORAGE ---------- */

const CYBER_HISTORY_KEY = "cybershield_scan_history";
const CYBER_NOTIFICATION_KEY = "cybershield_notifications";


function getScanHistory() {

    try {
        return JSON.parse(
            localStorage.getItem(CYBER_HISTORY_KEY) || "[]"
        );
    } catch (error) {
        console.error("Could not load scan history:", error);
        return [];
    }
}


function saveScanHistory(history) {

    localStorage.setItem(
        CYBER_HISTORY_KEY,
        JSON.stringify(history)
    );
}


function getNotifications() {

    try {
        return JSON.parse(
            localStorage.getItem(CYBER_NOTIFICATION_KEY) || "[]"
        );
    } catch (error) {
        console.error("Could not load notifications:", error);
        return [];
    }
}


function saveNotifications(notifications) {

    localStorage.setItem(
        CYBER_NOTIFICATION_KEY,
        JSON.stringify(notifications)
    );
}


/* ---------- RECORD COMPLETED SCANS ---------- */

function recordCyberScan(data) {

    const input = document.getElementById("contentInput");

    const content = input ? input.value.trim() : "";

    const score = Number(data.riskScore) || 0;

    const record = {
        id: Date.now(),
        type: typeof selectedType !== "undefined"
            ? selectedType
            : "unknown",
        content: content,
        riskScore: score,
        result: data.result || data.riskLevel || "Unknown",
        message: data.message || "",
        date: new Date().toLocaleString()
    };

    const history = getScanHistory();

    history.unshift(record);

    saveScanHistory(history.slice(0, 500));

    if (score >= 30) {

        const notifications = getNotifications();

        notifications.unshift({
            id: record.id,
            title: "Potential Threat Detected",
            message: record.type.toUpperCase() +
                " scan returned a risk score of " + score + "/100.",
            date: record.date
        });

        saveNotifications(notifications.slice(0, 100));
    }

    updateDashboardStats();
    renderRecentScans();
}


/* ---------- CONNECT TO EXISTING DETECTION ---------- */

// Keep the original detection-result function.
// Add history recording after it displays the result.

if (typeof window.displayResult === "function") {

    const originalCyberDisplayResult = window.displayResult;

    window.displayResult = function(data) {

        originalCyberDisplayResult.apply(this, arguments);

        recordCyberScan(data);
    };
}


/* ---------- DASHBOARD STATISTICS ---------- */

function updateDashboardStats() {

    const history = getScanHistory();

    const total = history.length;

    const threats = history.filter(item =>
        Number(item.riskScore) >= 30
    ).length;

    const safe = history.filter(item =>
        Number(item.riskScore) < 30
    ).length;

    const sevenDaysAgo = Date.now() - (7 * 24 * 60 * 60 * 1000);

    const recent = history.filter(item =>
        Number(item.id) >= sevenDaysAgo
    ).length;

    const totalElement = document.getElementById("totalScans");
    const threatElement = document.getElementById("threatScans");
    const safeElement = document.getElementById("safeScans");
    const recentElement = document.getElementById("recentScans");

    if (totalElement) totalElement.textContent = total;
    if (threatElement) threatElement.textContent = threats;
    if (safeElement) safeElement.textContent = safe;
    if (recentElement) recentElement.textContent = recent;
    renderOverviewChart();
}


/* ---------- RECENT SCANS ---------- */

function renderRecentScans() {

    const container = document.getElementById("recentScanList");

    if (!container) return;

    const history = getScanHistory().slice(0, 5);

    if (history.length === 0) {

        container.innerHTML = `
            <div class="empty-state">
                <span>🔍</span>
                <p>No scans performed yet.</p>
            </div>
        `;

        return;
    }

    container.innerHTML = history.map(item => {

        const score = Number(item.riskScore) || 0;

        const status = score >= 65
            ? "Dangerous"
            : score >= 30
                ? "Suspicious"
                : "Safe";

        const color = score >= 65
            ? "#ff647c"
            : score >= 30
                ? "#ffc45c"
                : "#36df9a";

        return `
            <div class="recent-scan-item"
                style="display:flex;justify-content:space-between;
                align-items:center;gap:10px;padding:12px 0;
                border-bottom:1px solid #203950;">

                <div>
                    <strong style="font-size:12px;">
                        ${escapeCyberText(item.type.toUpperCase())}
                    </strong>
                    <p style="font-size:10px;color:#8da6c2;margin-top:5px;">
                        ${escapeCyberText(item.content.slice(0, 35))}
                    </p>
                </div>

                <span style="color:${color};font-size:11px;">
                    ${status} · ${score}/100
                </span>

            </div>
        `;
    }).join("");
}


/* ---------- SCAN HISTORY TABLE ---------- */

function renderScanHistory() {

    const tbody = document.getElementById("historyTableBody");

    if (!tbody) return;

    const history = getScanHistory();

    if (history.length === 0) {

        tbody.innerHTML = `
            <tr>
                <td colspan="5">No scan history available.</td>
            </tr>
        `;

        return;
    }

    tbody.innerHTML = history.map(item => {

        const score = Number(item.riskScore) || 0;

        const status = score >= 65
            ? "Dangerous"
            : score >= 30
                ? "Suspicious"
                : "Safe";

        return `
            <tr>
                <td>${escapeCyberText(item.type.toUpperCase())}</td>
                <td>${escapeCyberText(item.content.slice(0, 45))}</td>
                <td>${score}/100</td>
                <td>${status}</td>
                <td>${escapeCyberText(item.date)}</td>
            </tr>
        `;
    }).join("");
}


/* ---------- ANALYTICS ---------- */

function renderAnalytics() {

    const history = getScanHistory();

    const summary = document.getElementById("analyticsSummary");
    const chart = document.getElementById("analyticsChart");

    if (!summary || !chart) return;

    const dangerous = history.filter(item =>
        Number(item.riskScore) >= 65
    ).length;

    const suspicious = history.filter(item =>
        Number(item.riskScore) >= 30 &&
        Number(item.riskScore) < 65
    ).length;

    const safe = history.filter(item =>
        Number(item.riskScore) < 30
    ).length;

    summary.innerHTML = `
        <p>Total scans: <strong>${history.length}</strong></p>
        <p>Dangerous: <strong>${dangerous}</strong></p>
        <p>Suspicious: <strong>${suspicious}</strong></p>
        <p>Safe: <strong>${safe}</strong></p>
    `;

    const maximum = Math.max(dangerous, suspicious, safe, 1);

    const bars = [
        { label: "Dangerous", value: dangerous, color: "#ff647c" },
        { label: "Suspicious", value: suspicious, color: "#ffc45c" },
        { label: "Safe", value: safe, color: "#36df9a" }
    ];

    chart.innerHTML = bars.map(item => {

        const height = (item.value / maximum) * 100;

        return `
            <div style="margin:18px 0;">
                <div style="display:flex;justify-content:space-between;
                    color:#b7cce1;font-size:12px;">
                    <span>${item.label}</span>
                    <strong>${item.value}</strong>
                </div>

                <div style="height:12px;background:#20354b;
                    border-radius:10px;margin-top:8px;overflow:hidden;">

                    <div style="width:${height}%;height:100%;
                        background:${item.color};border-radius:10px;">
                    </div>

                </div>
            </div>
        `;
    }).join("");
}

/* ---------- OVERVIEW ACTIVITY GRAPH ---------- */

function renderOverviewChart() {

    const container = document.getElementById("overviewChartBars");

    if (!container) return;

    const history = getScanHistory();

    if (history.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <span>📊</span>
                <p>No scan activity yet.</p>
            </div>
        `;
        return;
    }

    // Count scans from the last 7 days
    const days = [];

    for (let i = 6; i >= 0; i--) {

        const date = new Date();

        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - i);

        days.push({
            label: date.toLocaleDateString("en-US", {
                weekday: "short"
            }),
            start: date.getTime(),
            end: date.getTime() + 86400000,
            count: 0
        });
    }

    history.forEach(item => {

        const scanDate = Number(item.id);

        const day = days.find(day =>
            scanDate >= day.start && scanDate < day.end
        );

        if (day) day.count++;

    });

    const maximum = Math.max(...days.map(day => day.count), 1);

    container.innerHTML = days.map(day => {

        const height = day.count === 0
            ? 3
            : Math.max(8, (day.count / maximum) * 100);

        return `
            <div style="
                display:flex;
                flex-direction:column;
                align-items:center;
                justify-content:flex-end;
                height:100%;
                flex:1;
                gap:6px;
            ">
                <span style="font-size:10px;color:#b7cce1;">
                    ${day.count}
                </span>

                <div class="chart-bar"
                    style="height:${height}%;width:65%;min-height:3px;">
                </div>

                <span style="font-size:10px;color:#8da6c2;">
                    ${day.label}
                </span>
            </div>
        `;
    }).join("");
}


/* ---------- NOTIFICATIONS ---------- */

function renderNotifications() {

    const container = document.getElementById("notificationList");

    if (!container) return;

    const notifications = getNotifications();

    if (notifications.length === 0) {

        container.innerHTML = `
            <div class="empty-state">
                <span>🔔</span>
                <p>No notifications yet.</p>
            </div>
        `;

        return;
    }

    container.innerHTML = notifications.map(item => `
        <div class="panel" style="margin:0;">
            <strong style="color:#ff9b9b;">
                🚨 ${escapeCyberText(item.title)}
            </strong>

            <p style="color:#a9bfd8;font-size:12px;margin-top:8px;">
                ${escapeCyberText(item.message)}
            </p>

            <small style="color:#7894b3;">
                ${escapeCyberText(item.date)}
            </small>
        </div>
    `).join("");
}


/* ---------- SAFE TEXT DISPLAY ---------- */

function escapeCyberText(value) {

    return String(value || "").replace(/[&<>"']/g, character => {

        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        };

        return entities[character];
    });
}


/* ---------- CLEAR SCAN HISTORY ---------- */

const clearHistoryButton =
    document.getElementById("clearHistoryButton");

if (clearHistoryButton) {

    clearHistoryButton.addEventListener("click", function() {

        const confirmed = confirm(
            "Are you sure you want to clear all scan history?"
        );

        if (!confirmed) return;

        saveScanHistory([]);

        updateDashboardStats();
        renderScanHistory();
        renderRecentScans();
        renderAnalytics();
    });
}


/* ---------- PDF SECURITY REPORT ---------- */

const generateReportButton =
    document.getElementById("generateReportButton");

if (generateReportButton) {

    generateReportButton.addEventListener("click", function() {

        const history = getScanHistory();

        const reportWindow = window.open("", "_blank");

        if (!reportWindow) {

            alert("Please allow pop-ups to generate the report.");
            return;
        }

        const rows = history.map(item => `
            <tr>
                <td>${escapeCyberText(item.type)}</td>
                <td>${escapeCyberText(item.content)}</td>
                <td>${Number(item.riskScore) || 0}/100</td>
                <td>${escapeCyberText(item.result)}</td>
                <td>${escapeCyberText(item.date)}</td>
            </tr>
        `).join("");

        reportWindow.document.write(`
            <!DOCTYPE html>
            <html>
            <head>
                <title>CYBERSHIELD Security Report</title>

                <style>
                    body {
                        font-family: Arial, sans-serif;
                        padding: 30px;
                        color: #17263a;
                    }

                    h1 { color: #087fca; }

                    table {
                        width: 100%;
                        border-collapse: collapse;
                        margin-top: 25px;
                    }

                    th, td {
                        border: 1px solid #ccd5df;
                        padding: 10px;
                        text-align: left;
                        font-size: 11px;
                        word-break: break-word;
                    }

                    th {
                        background: #eaf4fc;
                    }

                    @media print {
                        button { display: none; }
                    }
                </style>
            </head>

            <body>

                <h1>🛡️ CYBERSHIELD</h1>
                <h2>Security Scan Report</h2>

                <p>Generated: ${escapeCyberText(new Date().toLocaleString())}</p>
                <p>Total scans: ${history.length}</p>

                <table>
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Content</th>
                            <th>Risk Score</th>
                            <th>Result</th>
                            <th>Date</th>
                        </tr>
                    </thead>

                    <tbody>
                        ${rows || '<tr><td colspan="5">No scans recorded.</td></tr>'}
                    </tbody>
                </table>

                <br>
                <button onclick="window.print()">Print / Save as PDF</button>

            </body>
            </html>
        `);

        reportWindow.document.close();
    });
}


/* ---------- INITIALIZE DASHBOARD ---------- */

document.addEventListener("DOMContentLoaded", function() {

    updateDashboardStats();
    renderRecentScans();

    const toggle = document.getElementById("sidebarToggle");

    if (toggle) {
        toggle.textContent = "◀";
    }

});


/* =========================================
   CYBERSHIELD LOGIN - BACKEND CONNECTION
========================================= */

document.addEventListener("DOMContentLoaded", function () {

    const loginForm = document.getElementById("loginForm");

    if (loginForm) {

        loginForm.addEventListener("submit", async function (event) {

            event.preventDefault();

            const email = document.getElementById("loginEmail").value.trim();
            const password = document.getElementById("loginPassword").value;
            const rememberMe = document.getElementById("rememberMe").checked;
            const message = document.getElementById("loginMessage");
            const loginButton = loginForm.querySelector(".login-button");

            message.textContent = "Signing in...";
            message.style.color = "#ffffff";

            loginButton.disabled = true;

            try {

                const response = await fetch(
                    "https://cybershield-8yju.onrender.com/api/auth/login",
                    {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify({
                            email: email,
                            password: password
                        })
                    }
                );

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(
                        data.message || "Invalid email or password."
                    );
                }

                if (rememberMe) {

                    localStorage.setItem(
                        "cybershieldLoggedIn", "true"
                    );

                    sessionStorage.removeItem(
                        "cybershieldLoggedIn"
                    );

                } else {

                    sessionStorage.setItem(
                        "cybershieldLoggedIn", "true"
                    );

                    localStorage.removeItem(
                        "cybershieldLoggedIn"
                    );
                }
                const savedName = localStorage.getItem(
    "cybershield_user_" + email.toLowerCase()
);

if (savedName) {
    localStorage.setItem("cybershieldCurrentUser", savedName);
}
                window.location.href = "dashboard.html";

            } catch (error) {

                message.textContent =
                    error.message || "Unable to connect to the server.";

                message.style.color = "#ff7777";

            } finally {

                loginButton.disabled = false;

            }

        });

        const forgotPassword =
    document.getElementById("forgotPassword");

if (forgotPassword) {

    forgotPassword.addEventListener("click", function (event) {

        event.preventDefault();

        const email = document.getElementById("loginEmail").value.trim();

        if (!email) {
            alert("Please enter your registered email address first.");
            return;
        }

        alert("Password reset functionality is not configured yet. Please contact the administrator.");

    });
}
    }


    /* DASHBOARD ACCESS CHECK */

    if (
        document.body.classList.contains("dashboard-page") ||
        document.body.classList.contains("cyber-dashboard")
    ) {

        const loggedIn =
            sessionStorage.getItem("cybershieldLoggedIn") === "true" ||
            localStorage.getItem("cybershieldLoggedIn") === "true";

        if (!loggedIn) {
            window.location.replace("index.html");
        }
    }

});


/* =========================================
   CYBERSHIELD LOGOUT
========================================= */

function cyberLogout() {

    sessionStorage.removeItem("cybershieldLoggedIn");
    localStorage.removeItem("cybershieldLoggedIn");

    window.location.href = "index.html";
}

/* =========================================
   CYBERSHIELD REGISTRATION - BACKEND
========================================= */

document.addEventListener("DOMContentLoaded", function () {

    const registerForm = document.getElementById("registerForm");

    if (!registerForm) return;

    registerForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const fullName = document.getElementById("registerName").value.trim();
        const email = document.getElementById("registerEmail").value.trim();
        const password = document.getElementById("registerPassword").value;
        const confirmPassword = document.getElementById("confirmPassword").value;

        const message = document.getElementById("registerMessage");
        const button = registerForm.querySelector(".login-button");

        if (password.length < 8) {
            message.textContent = "Password must contain at least 8 characters.";
            message.style.color = "#ff7777";
            return;
        }

        if (password !== confirmPassword) {
            message.textContent = "Passwords do not match.";
            message.style.color = "#ff7777";
            return;
        }

        button.disabled = true;
        message.textContent = "Creating your account...";
        message.style.color = "#ffffff";

        try {

            const response = await fetch(
                "https://cybershield-8yju.onrender.com/api/auth/register",
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        fullName: fullName,
                        email: email,
                        password: password
                    })
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.message || "Registration failed.");
            }
            localStorage.setItem(
    "cybershield_user_" + email.toLowerCase(),
    fullName
);
            message.textContent = "Account created successfully!";

message.style.color = "#4ade80";

registerForm.reset();

window.location.replace("index.html");

        } catch (error) {

            message.textContent =
                error.message || "Unable to connect to the server.";

            message.style.color = "#ff7777";

        } finally {

            button.disabled = false;

        }

    });

});

/* =========================================
   CYBERSHIELD - QR CODE SCANNER
========================================= */

document.addEventListener("DOMContentLoaded", function () {

    const qrInput = document.getElementById("qrImageInput");
    const qrCanvas = document.getElementById("qrCanvas");
    const qrResult = document.getElementById("qrResult");

    if (!qrInput || !qrCanvas || !qrResult) return;

    const ctx = qrCanvas.getContext("2d");

    qrInput.addEventListener("change", async function () {

        const file = qrInput.files[0];

        if (!file) return;

        if (!file.type.startsWith("image/")) {
            alert("Please select a valid image.");
            return;
        }

        qrResult.textContent = "Reading QR code...";

        const image = new Image();
        const imageURL = URL.createObjectURL(file);

        image.onload = async function () {

            try {

                qrCanvas.width = image.naturalWidth;
                qrCanvas.height = image.naturalHeight;

                ctx.drawImage(image, 0, 0);

                const imageData = ctx.getImageData(
                    0,
                    0,
                    qrCanvas.width,
                    qrCanvas.height
                );

                if (typeof jsQR !== "function") {
                    throw new Error("QR decoder library could not load.");
                }

                const decoded = jsQR(
                    imageData.data,
                    imageData.width,
                    imageData.height,
                    { inversionAttempts: "attemptBoth" }
                );

                if (!decoded) {
                    throw new Error("No QR code found in this image.");
                }

                const content = decoded.data.trim();

                URL.revokeObjectURL(imageURL);

                await analyzeQrContent(content);

            } catch (error) {

                qrResult.textContent = error.message;

            } finally {

                URL.revokeObjectURL(imageURL);

            }

        };

        image.onerror = function () {

            URL.revokeObjectURL(imageURL);
            qrResult.textContent = "Unable to read this image.";

        };

        image.src = imageURL;

    });


async function analyzeQrContent(content) {

    qrResult.innerHTML = "";

    // QR CONTENT
    const contentHeading = document.createElement("h3");
    contentHeading.textContent = "QR CODE CONTENT";

    const extracted = document.createElement("p");
    extracted.className = "qr-extracted-content";
    extracted.textContent = content;

    qrResult.appendChild(contentHeading);
    qrResult.appendChild(extracted);

    // CHECK WHETHER CONTENT IS A WEBSITE URL
    let parsedURL;

    try {
        parsedURL = new URL(content);
    } catch (error) {
        parsedURL = null;
    }

    if (
        !parsedURL ||
        !["http:", "https:"].includes(parsedURL.protocol)
    ) {
        const message = document.createElement("p");
        message.className = "result-message";
        message.textContent =
            "This QR code does not contain a standard website URL. Its content has been displayed but not opened.";

        qrResult.appendChild(message);
        return;
    }

    const status = document.createElement("p");
    status.textContent = "Analyzing website security...";
    qrResult.appendChild(status);

    try {

        const response = await fetch(
            "https://cybershield-8yju.onrender.com/api/analyze",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    type: "url",
                    content: content
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.message || "QR URL analysis failed."
            );
        }

        if (
            typeof data.riskScore !== "number" ||
            !data.result ||
            !data.message ||
            !Array.isArray(data.indicators)
        ) {
            throw new Error("Invalid backend response.");
        }

        const score = Math.max(
            0,
            Math.min(100, data.riskScore)
        );

        // SELECT RISK COLOUR AND ICON
        let riskColor = "#4ade80";
        let riskIcon = "🔰";
        let riskClass = "safe";

        if (score >= 65) {
            riskColor = "#ef4444";
            riskIcon = "🚨";
            riskClass = "danger";
        } else if (score >= 30) {
            riskColor = "#f59e0b";
            riskIcon = "⚠️";
            riskClass = "warning";
        }

        // ANALYSIS RESULT HEADER
        const header = document.createElement("div");
        header.className = "result-header";

        const icon = document.createElement("div");
        icon.className = "result-icon";
        icon.textContent = riskIcon;

        const headerText = document.createElement("div");

        const label = document.createElement("span");
        label.className = "result-label";
        label.textContent = "ANALYSIS RESULT";

        const title = document.createElement("h2");
        title.textContent = data.result;
        title.style.color = riskColor;

        headerText.appendChild(label);
        headerText.appendChild(title);

        header.appendChild(icon);
        header.appendChild(headerText);

        qrResult.appendChild(header);

        // RISK SCORE AND PROGRESS BAR
        const riskSection = document.createElement("div");
        riskSection.className = "risk-section";

        const riskTop = document.createElement("div");
        riskTop.className = "risk-top";

        const riskLabel = document.createElement("span");
        riskLabel.textContent = "Risk Score";

        const scoreValue = document.createElement("strong");
        scoreValue.textContent = score + "/100";
        scoreValue.style.color = riskColor;

        riskTop.appendChild(riskLabel);
        riskTop.appendChild(scoreValue);

        const progressBar = document.createElement("div");
        progressBar.className = "progress-bar";

        const progressFill = document.createElement("div");
        progressFill.className = "progress-fill";
        progressFill.style.width = score + "%";
        progressFill.style.backgroundColor = riskColor;

        progressBar.appendChild(progressFill);

        const riskLabels = document.createElement("div");
        riskLabels.className = "risk-labels";

        ["Safe", "Suspicious", "Dangerous"].forEach(text => {
            const span = document.createElement("span");
            span.textContent = text;
            riskLabels.appendChild(span);
        });

        riskSection.appendChild(riskTop);
        riskSection.appendChild(progressBar);
        riskSection.appendChild(riskLabels);

        qrResult.appendChild(riskSection);

        // SECURITY ASSESSMENT
        const assessment = document.createElement("div");
        assessment.className = "result-message";

        const assessmentTitle = document.createElement("strong");
        assessmentTitle.textContent = "Security Assessment";

        const explanation = document.createElement("p");
        explanation.textContent = data.message;

        assessment.appendChild(assessmentTitle);
        assessment.appendChild(explanation);

        qrResult.appendChild(assessment);

        // DETECTED INDICATORS
        const indicatorsSection = document.createElement("div");
        indicatorsSection.className = "indicators-section";

        const indicatorsTitle = document.createElement("div");
        indicatorsTitle.className = "indicators-title";
        indicatorsTitle.textContent = "⚠️ Detected Indicators";

        const list = document.createElement("ul");

        let indicatorIcon = "🔰";
        let indicatorClass = "safe-indicator";

        if (score >= 65) {
            indicatorIcon = "🚨";
            indicatorClass = "danger-indicator";
        } else if (score >= 30) {
            indicatorIcon = "⚠️";
            indicatorClass = "warning-indicator";
        }

        const indicators = data.indicators.length > 0
            ? data.indicators
            : ["No obvious suspicious patterns detected"];

        indicators.forEach(item => {

            const li = document.createElement("li");
            li.className = indicatorClass;

            const symbol = document.createElement("span");
            symbol.className = "indicator-icon";
            symbol.textContent = indicatorIcon;

            const text = document.createElement("span");
            text.textContent = item;

            li.appendChild(symbol);
            li.appendChild(text);

            list.appendChild(li);
        });

        indicatorsSection.appendChild(indicatorsTitle);
        indicatorsSection.appendChild(list);

        qrResult.appendChild(indicatorsSection);

        // SCAN ANOTHER BUTTON
        const scanAgain = document.createElement("button");
        scanAgain.className = "scan-again-button";
        scanAgain.textContent = "🔄 Scan Another";

        scanAgain.addEventListener("click", function () {
            qrInput.value = "";
            qrResult.innerHTML = "";
            qrInput.click();
        });

        qrResult.appendChild(scanAgain);

        // SAVE QR SCAN HISTORY
        saveQrScanHistory(content, data);

    } catch (error) {

        status.textContent =
            error.message ||
            "Unable to connect to the detection backend.";

    }
}

    function saveQrScanHistory(content, data) {

        const history = getScanHistory();

        const record = {
            id: Date.now(),
            type: "qr",
            content: content,
            riskScore: data.riskScore,
            result: data.result,
            message: data.message,
            date: new Date().toLocaleString()
        };

        history.unshift(record);

        saveScanHistory(history.slice(0, 500));

        if (data.riskScore >= 30) {

            const notifications = getNotifications();

            notifications.unshift({
                id: record.id,
                title: "Potential QR Threat Detected",
                message:
                    "QR scan returned a risk score of " +
                    data.riskScore + "/100.",
                date: record.date
            });

            saveNotifications(notifications.slice(0, 100));
        }

        updateDashboardStats();
        renderRecentScans();

    }

});
const userAvatar = document.getElementById("userAvatar");
const currentUser = localStorage.getItem("cybershieldCurrentUser");

if (userAvatar && currentUser) {
    userAvatar.textContent = currentUser;
    userAvatar.title = currentUser;
}