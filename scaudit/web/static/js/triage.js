(function () {
  "use strict";

  const singleForm = document.getElementById("single-triage-form");
  if (singleForm) {
    singleForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fid = singleForm.getAttribute("data-finding-id");
      const status = document.getElementById("triage-status").value;
      const comment = document.getElementById("triage-comment").value;
      const msgEl = document.getElementById("triage-feedback");

      const resp = await fetch(`/api/findings/${encodeURIComponent(fid)}/triage`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.scauditCsrfToken(),
        },
        body: JSON.stringify({ status, comment }),
      });
      const data = await resp.json();
      if (msgEl) {
        msgEl.textContent = resp.ok ? `Saved (${data.status}).` : (data.detail || "Triage update failed.");
        msgEl.className = resp.ok ? "alert-ok" : "alert-err";
        msgEl.classList.remove("hidden");
      }
    });
  }

  const selectAll = document.getElementById("select-all-findings");
  const bulkBtn = document.getElementById("bulk-triage-apply");
  if (selectAll) {
    selectAll.addEventListener("change", () => {
      document.querySelectorAll(".finding-check").forEach((cb) => {
        cb.checked = selectAll.checked;
      });
    });
  }

  if (bulkBtn) {
    bulkBtn.addEventListener("click", async () => {
      const ids = Array.from(document.querySelectorAll(".finding-check:checked")).map((cb) => cb.value);
      if (!ids.length) return;
      const status = document.getElementById("bulk-triage-status").value;
      const comment = document.getElementById("bulk-triage-comment").value;
      const resp = await fetch("/api/findings/bulk-triage", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.scauditCsrfToken(),
        },
        body: JSON.stringify({ finding_ids: ids, status, comment }),
      });
      if (resp.ok) {
        window.location.reload();
      }
    });
  }
})();
