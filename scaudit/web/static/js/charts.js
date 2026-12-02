(function () {
  "use strict";
  if (typeof Chart === "undefined") return;

  const overviewScript = document.getElementById("overview-chart-data");
  if (overviewScript) {
    const payload = JSON.parse(overviewScript.textContent || "{}");
    const sevCtx = document.getElementById("chart-severity");
    if (sevCtx) {
      const s = payload.severity || {};
      new Chart(sevCtx, {
        type: "doughnut",
        data: {
          labels: ["Critical", "High", "Medium", "Low", "Info"],
          datasets: [{
            data: [s.critical || 0, s.high || 0, s.medium || 0, s.low || 0, s.info || 0],
            backgroundColor: ["#ef4444", "#f97316", "#eab308", "#3b82f6", "#64748b"],
          }],
        },
        options: { responsive: true, maintainAspectRatio: false },
      });
    }

    const owaspCtx = document.getElementById("chart-owasp");
    if (owaspCtx) {
      const owasp = payload.owasp || {};
      new Chart(owaspCtx, {
        type: "bar",
        data: {
          labels: Object.keys(owasp),
          datasets: [{ label: "Findings", data: Object.values(owasp), backgroundColor: "#38bdf8" }],
        },
        options: { indexAxis: "y", responsive: true, maintainAspectRatio: false },
      });
    }

    const langCtx = document.getElementById("chart-languages");
    if (langCtx) {
      const langs = payload.languages || {};
      new Chart(langCtx, {
        type: "bar",
        data: {
          labels: Object.keys(langs),
          datasets: [{ label: "Files", data: Object.values(langs), backgroundColor: "#22c55e" }],
        },
        options: { responsive: true, maintainAspectRatio: false },
      });
    }

    const toolCtx = document.getElementById("chart-tools");
    if (toolCtx) {
      const cons = payload.consensus || {};
      new Chart(toolCtx, {
        type: "doughnut",
        data: {
          labels: Object.keys(cons),
          datasets: [{
            data: Object.values(cons),
            backgroundColor: ["#64748b", "#38bdf8"],
          }],
        },
        options: { responsive: true, maintainAspectRatio: false },
      });
    }
  }

  const trendScript = document.getElementById("history-trend-data");
  if (trendScript) {
    const trend = JSON.parse(trendScript.textContent || "{}");
    const trendCtx = document.getElementById("chart-history-trend");
    if (trendCtx) {
      new Chart(trendCtx, {
        type: "line",
        data: {
          labels: trend.labels || [],
          datasets: [{
            label: "Security Score (0-100)",
            data: trend.scores || [],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.2)",
            fill: true,
            tension: 0.2,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: { y: { min: 0, max: 100 } },
        },
      });
    }
  }
})();
