(function () {
  "use strict";

  const root = document.documentElement;
  const darkSheet = document.getElementById("pygments-dark-css");
  const lightSheet = document.getElementById("pygments-light-css");
  const toggleBtn = document.getElementById("theme-toggle");

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    if (darkSheet && lightSheet) {
      darkSheet.disabled = theme !== "dark";
      lightSheet.disabled = theme !== "light";
    }
    if (toggleBtn) {
      toggleBtn.textContent = theme === "dark" ? "Light Mode" : "Dark Mode";
    }
  }

  const saved = localStorage.getItem("scaudit_theme") || "dark";
  applyTheme(saved);

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      localStorage.setItem("scaudit_theme", next);
      applyTheme(next);
    });
  }

  window.scauditCsrfToken = function () {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  };
})();
