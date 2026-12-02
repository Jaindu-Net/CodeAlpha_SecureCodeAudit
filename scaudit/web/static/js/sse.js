(function () {
  "use strict";

  const root = document.getElementById("live-progress-root");
  if (!root) return;

  const jobId = root.getAttribute("data-job-id");
  const statusEl = document.getElementById("live-status-text");
  const filesEl = document.getElementById("live-files-count");
  const toolsBody = document.getElementById("live-tools-body");
  const errBox = document.getElementById("live-error-box");

  const toolRows = new Map();

  function setToolRow(tool, status, count, durationMs) {
    if (!toolsBody) return;
    let tr = toolRows.get(tool);
    if (!tr) {
      tr = document.createElement("tr");
      const tdTool = document.createElement("td");
      tdTool.className = "mono";
      tdTool.textContent = tool;
      const tdSt = document.createElement("td");
      tdSt.className = "st";
      const tdCnt = document.createElement("td");
      tdCnt.className = "cnt";
      tdCnt.textContent = "0";
      const tdDur = document.createElement("td");
      tdDur.className = "dur";
      tdDur.textContent = "-";
      tr.append(tdTool, tdSt, tdCnt, tdDur);
      toolsBody.appendChild(tr);
      toolRows.set(tool, tr);
    }
    tr.querySelector(".st").textContent = status;
    if (typeof count === "number") tr.querySelector(".cnt").textContent = String(count);
    if (typeof durationMs === "number") tr.querySelector(".dur").textContent = `${durationMs} ms`;
  }

  const es = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/events`);
  es.onmessage = (ev) => {
    const data = JSON.parse(ev.data);
    if (data.event === "started") {
      statusEl.textContent = "Building file tree & inventory...";
    } else if (data.event === "inventory_ready") {
      filesEl.textContent = `${data.total_files} supported files (${data.total_loc} LOC, ${data.skipped_count} skipped)`;
      statusEl.textContent = "Running static analyzers in parallel...";
    } else if (data.event === "tool_started") {
      setToolRow(data.tool, "running", 0);
    } else if (data.event === "tool_completed") {
      setToolRow(data.tool, data.status, data.finding_count, data.duration_ms);
    } else if (data.event === "normalizing") {
      statusEl.textContent = `Normalizing & deduplicating ${data.raw_count} raw findings...`;
    } else if (data.event === "scoring") {
      statusEl.textContent = "Applying CWE/OWASP enrichment and scoring...";
    } else if (data.event === "done") {
      es.close();
      statusEl.textContent = "Scan complete! Redirecting to overview...";
      window.location.href = `/scans/${encodeURIComponent(data.scan_id)}`;
    } else if (data.event === "failed") {
      es.close();
      statusEl.textContent = "Scan failed.";
      if (errBox) {
        errBox.textContent = data.error || "Unknown error.";
        errBox.classList.remove("hidden");
      }
    }
  };
})();
