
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
            "http://localhost:8080/api/analyze",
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
                "Cannot connect to backend. Make sure Spring Boot is running at http://localhost:8080."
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
