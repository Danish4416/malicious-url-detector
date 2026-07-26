const API_URL = "https://malicious-url-detector-tql9.onrender.com/predict";

const urlInput = document.getElementById("urlInput");
const scanBtn = document.getElementById("scanBtn");
const errorMsg = document.getElementById("errorMsg");
const scanline = document.getElementById("scanline");
const resultCard = document.getElementById("resultCard");
const verdictDot = document.getElementById("verdictDot");
const verdictLabel = document.getElementById("verdictLabel");
const confidenceText = document.getElementById("confidenceText");
const probBars = document.getElementById("probBars");
const explanationEl = document.getElementById("explanation");

const CLASS_COLORS = {
  benign: "var(--accent)",
  phishing: "var(--danger)",
  malware: "var(--danger-strong)",
  defacement: "var(--warn)",
};

async function scan() {
  const url = urlInput.value.trim();
  errorMsg.textContent = "";

  if (!url) {
    errorMsg.textContent = "Enter a URL first.";
    return;
  }

  setLoading(true);

  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url }),
    });

    if (!res.ok) {
      throw new Error(`Server responded ${res.status}`);
    }

    const data = await res.json();
    renderResult(data);

  } catch (err) {
    console.error(err);
    errorMsg.textContent =
      "Unable to reach the scanner. Please try again in a moment.";
  } finally {
    setLoading(false);
  }
}

function setLoading(isLoading) {
  scanBtn.disabled = isLoading;
  scanBtn.textContent = isLoading ? "Scanning…" : "Scan";
  scanline.classList.toggle("active", isLoading);
}

function renderResult(data) {
  resultCard.hidden = false;

  const color = CLASS_COLORS[data.prediction] || "var(--muted)";

  verdictDot.style.background = color;
  verdictLabel.textContent = data.display_label || data.prediction;
  verdictLabel.style.color = color;
  verdictLabel.style.textTransform = "none";

  confidenceText.textContent =
    `${(data.confidence * 100).toFixed(1)}% confidence`;

  probBars.innerHTML = "";

  const sorted = Object.entries(data.all_probabilities || {})
    .sort((a, b) => b[1] - a[1]);

  for (const [cls, prob] of sorted) {
    const row = document.createElement("div");
    row.className = "prob-row";

    row.innerHTML = `
      <span class="prob-name">${cls}</span>
      <span class="prob-track">
        <span
          class="prob-fill"
          style="width:${prob * 100}%; background:${CLASS_COLORS[cls] || "var(--muted)"}">
        </span>
      </span>
      <span class="prob-pct">${(prob * 100).toFixed(1)}%</span>
    `;

    probBars.appendChild(row);
  }

  explanationEl.innerHTML = formatExplanation(data.explanation);
  resultCard.scrollIntoView({
    behavior: "smooth",
    block: "nearest",
  });
}

// Converts backend markdown (**headers**, - bullets) into HTML
function formatExplanation(text) {
  if (!text || text.trim().startsWith("✅")) {
    return `<p class="all-clear">${text || "No red flags detected."}</p>`;
  }

  const lines = text.split("\n");
  let html = "";
  let inList = false;

  for (const line of lines) {
    const trimmed = line.trim();

    if (!trimmed) continue;

    if (trimmed.startsWith("**") && trimmed.endsWith("**")) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      html += `<h4>${trimmed.replaceAll("**", "")}</h4>`;
    } else if (trimmed.startsWith("-")) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${trimmed.slice(1).trim()}</li>`;
    }
  }

  if (inList) html += "</ul>";

  return html;
}

scanBtn.addEventListener("click", scan);

urlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    scan();
  }
});
