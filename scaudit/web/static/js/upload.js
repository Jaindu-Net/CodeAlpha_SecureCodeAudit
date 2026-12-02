(function () {
  "use strict";

  const dropzone = document.getElementById("upload-dropzone");
  if (!dropzone) return;

  const fileInput = document.getElementById("file-picker-input");
  const folderInput = document.getElementById("folder-picker-input");
  const btnFiles = document.getElementById("btn-select-files");
  const btnFolder = document.getElementById("btn-select-folder");
  const localForm = document.getElementById("local-path-form");
  const statusBox = document.getElementById("upload-status");
  const offlineCheck = document.getElementById("opt-offline");

  const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"]);

  function showStatus(msg, isError) {
    if (!statusBox) return;
    statusBox.textContent = msg;
    statusBox.className = isError ? "alert-err" : "alert-ok";
    statusBox.classList.remove("hidden");
  }

  function selectedTools() {
    const boxes = document.querySelectorAll('input[name="tool_opt"]:checked');
    return Array.from(boxes).map((b) => b.value);
  }

  async function uploadEntries(items, projectName) {
    if (!items.length) {
      showStatus("No supported files selected.", true);
      return;
    }
    showStatus(`Uploading ${items.length} item(s) for static analysis...`, false);

    const form = new FormData();
    form.append("project_name", projectName || "uploaded-project");
    form.append("tools", selectedTools().join(","));
    form.append("offline", offlineCheck && offlineCheck.checked ? "true" : "false");

    for (const item of items) {
      form.append("files", item.file, item.file.name);
      if (item.relPath) {
        form.append("relative_paths", item.relPath);
      }
    }

    try {
      const resp = await fetch("/api/scans/upload", {
        method: "POST",
        headers: { "X-CSRF-Token": window.scauditCsrfToken() },
        body: form,
      });
      const data = await resp.json();
      if (!resp.ok) {
        showStatus(data.detail || "Upload failed.", true);
        return;
      }
      window.location.href = data.live_url;
    } catch (err) {
      showStatus(`Network error: ${err}`, true);
    }
  }

  async function collectFromDirectoryHandle(dirHandle, prefix, out) {
    for await (const [name, handle] of dirHandle.entries()) {
      if (handle.kind === "directory") {
        if (SKIP_DIRS.has(name)) continue;
        await collectFromDirectoryHandle(handle, prefix ? `${prefix}/${name}` : name, out);
      } else if (handle.kind === "file") {
        const file = await handle.getFile();
        out.push({ file, relPath: prefix ? `${prefix}/${name}` : name });
      }
    }
  }

  async function collectFromWebkitEntry(entry, prefix, out) {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      out.push({ file, relPath: prefix ? `${prefix}/${entry.name}` : entry.name });
    } else if (entry.isDirectory) {
      if (SKIP_DIRS.has(entry.name)) return;
      const reader = entry.createReader();
      const readBatch = () =>
        new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      while (true) {
        const batch = await readBatch();
        if (!batch.length) break;
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        for (const child of batch) {
          await collectFromWebkitEntry(child, nextPrefix, out);
        }
      }
    }
  }

  if (btnFiles && fileInput) {
    btnFiles.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      const files = Array.from(fileInput.files || []);
      if (!files.length) return;
      const items = files.map((f) => ({ file: f, relPath: f.name }));
      uploadEntries(items, files.length === 1 ? files[0].name : "uploaded-files");
    });
  }

  if (btnFolder && folderInput) {
    btnFolder.addEventListener("click", async () => {
      if ("showDirectoryPicker" in window) {
        try {
          const handle = await window.showDirectoryPicker({ mode: "read" });
          const collected = [];
          await collectFromDirectoryHandle(handle, "", collected);
          await uploadEntries(collected, handle.name || "folder-scan");
          return;
        } catch (err) {
          if (err && err.name === "AbortError") return;
        }
      }
      folderInput.click();
    });

    folderInput.addEventListener("change", () => {
      const files = Array.from(folderInput.files || []);
      if (!files.length) return;
      const items = [];
      let rootName = "folder-scan";
      for (const f of files) {
        const rel = f.webkitRelativePath || f.name;
        const parts = rel.split("/");
        if (parts.length > 1) rootName = parts[0];
        if (parts.some((p) => SKIP_DIRS.has(p))) continue;
        items.push({ file: f, relPath: rel });
      }
      uploadEntries(items, rootName);
    });
  }

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("drag-over");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
  dropzone.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");

    const dtItems = e.dataTransfer ? Array.from(e.dataTransfer.items || []) : [];
    const collected = [];
    let inferredName = "dropped-project";

    if (dtItems.length && dtItems[0].webkitGetAsEntry) {
      for (const dtItem of dtItems) {
        const entry = dtItem.webkitGetAsEntry();
        if (!entry) continue;
        if (dtItems.length === 1) inferredName = entry.name;
        await collectFromWebkitEntry(entry, "", collected);
      }
    } else if (e.dataTransfer && e.dataTransfer.files) {
      for (const f of Array.from(e.dataTransfer.files)) {
        collected.push({ file: f, relPath: f.name });
      }
      if (collected.length === 1) inferredName = collected[0].file.name;
    }

    await uploadEntries(collected, inferredName);
  });

  if (localForm) {
    localForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pathInput = document.getElementById("local-path-input");
      const pathVal = pathInput ? pathInput.value.trim() : "";
      if (!pathVal) {
        showStatus("Enter a local file, folder, or archive path.", true);
        return;
      }
      showStatus("Starting local static scan...", false);
      try {
        const resp = await fetch("/api/scans/local-path", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.scauditCsrfToken(),
          },
          body: JSON.stringify({
            path: pathVal,
            tools: selectedTools(),
            offline: Boolean(offlineCheck && offlineCheck.checked),
          }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showStatus(data.detail || "Failed to start local scan.", true);
          return;
        }
        window.location.href = data.live_url;
      } catch (err) {
        showStatus(`Network error: ${err}`, true);
      }
    });
  }
})();
