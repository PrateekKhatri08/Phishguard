(() => {
  const CIRCUMFERENCE = 326.7;
  const $ = (id) => document.getElementById(id);
  const form = $("scan-form"), input = $("url-input"), btn = $("scan-btn"), errorBox = $("error");
  const result = $("result");

  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
    result.hidden = true;
  }

  function fill(listEl, items, build) {
    listEl.replaceChildren();
    items.forEach((item) => listEl.appendChild(build(item)));
  }

  function render(data) {
    errorBox.hidden = true;
    result.dataset.level = data.level;
    $("score").textContent = data.score;
    $("level").textContent = data.level + " risk";
    $("scanned-url").textContent = data.url; // text only: never turned into a link
    $("gauge-fill").style.strokeDashoffset = CIRCUMFERENCE * (1 - data.score / 100);

    if (data.reasons.length === 0) {
      fill($("reasons"), [null], () => {
        const li = document.createElement("li");
        li.textContent = "No warning signs from the rules were found.";
        return li;
      });
    } else {
      fill($("reasons"), data.reasons, (r) => {
        const li = document.createElement("li");
        const pts = document.createElement("span");
        pts.className = "points";
        pts.textContent = "+" + r.points;
        const txt = document.createElement("span");
        txt.textContent = r.detail;
        li.append(pts, txt);
        return li;
      });
    }
    fill($("advice"), data.recommendations, (t) => {
      const li = document.createElement("li");
      li.textContent = t;
      return li;
    });
    $("disclaimer").textContent = data.disclaimer;
    fill($("breakdown"), data.breakdown || [], (b) => {
      const span = document.createElement("span");
      span.className = "seg-" + b.part;
      span.textContent = b.text; // text only, so a hostile URL can never inject markup
      return span;
    });
    result.hidden = false;
  }

  async function loadHistory() {
    const list = $("history");
    if (!list) return;
    try {
      const res = await fetch("/api/history");
      const { history } = await res.json();
      $("history-empty").hidden = history.length > 0;
      fill(list, history, (h) => {
        const li = document.createElement("li");
        li.dataset.level = h.level;
        const u = document.createElement("span");
        u.className = "h-url";
        u.textContent = h.url;
        const lv = document.createElement("span");
        lv.className = "h-level";
        lv.textContent = h.level + " (" + h.score + ")";
        const tm = document.createElement("span");
        tm.className = "h-time";
        tm.textContent = new Date(h.scanned_at).toLocaleString();
        li.append(u, lv, tm);
        return li;
      });
    } catch (e) { /* history is optional; ignore failures */ }
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    btn.disabled = true;
    btn.textContent = "Scanning...";
    form.setAttribute("aria-busy", "true");
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: input.value }),
      });
      const data = await res.json();
      if (!res.ok) { showError(data.error || "Something went wrong. Try again."); return; }
      render(data);
      loadHistory();
    } catch (e) {
      showError("Could not reach the PhishGuard server. Check that it is running.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Scan URL";
      form.removeAttribute("aria-busy");
    }
  });

  const clearBtn = $("clear-btn");
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      await fetch("/api/history/clear", { method: "POST" });
      loadHistory();
    });
  }

  // ---------------------------------------------------------------- bulk scan
  const bulkBtn = $("bulk-btn"), csvBtn = $("csv-btn"), bulkInput = $("bulk-input");
  let lastBulk = [];

  function bulkError(msg) {
    const box = $("bulk-error");
    box.textContent = msg;
    box.hidden = !msg;
  }

  // Stop spreadsheet programs from running a cell that starts with = + - @ as a formula.
  function csvCell(value) {
    let text = String(value == null ? "" : value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  }

  function downloadCsv() {
    const rows = [["url", "score", "level", "rules", "error"]];
    lastBulk.forEach((r) => rows.push([r.url || r.input, r.score == null ? "" : r.score, r.level, r.rules.join("; "), r.error]));
    const blob = new Blob([rows.map((r) => r.map(csvCell).join(",")).join("\r\n")], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "phishguard_bulk_results.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function renderBulk(data) {
    lastBulk = data.results.slice().sort((a, b) => (b.score == null ? -1 : b.score) - (a.score == null ? -1 : a.score));
    const body = $("bulk-body");
    body.replaceChildren();
    lastBulk.forEach((r) => {
      const tr = document.createElement("tr");
      tr.dataset.level = r.level || "Invalid";
      const cells = [r.url || r.input, r.score == null ? "-" : r.score, r.error ? "Invalid" : r.level, r.error || r.rules.join(", ") || "none"];
      cells.forEach((text, i) => {
        const td = document.createElement("td");
        td.textContent = text;
        if (i === 0) td.className = "h-url";
        if (i === 2) td.className = "h-level";
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    const c = data.counts;
    const summary = $("bulk-summary");
    summary.textContent = `Scanned ${data.results.length}: ${c.High} high, ${c.Medium} medium, ${c.Low} low, ${c.Invalid} invalid.`;
    summary.hidden = false;
    $("bulk-wrap").hidden = false;
    csvBtn.hidden = false;
  }

  bulkBtn.addEventListener("click", async () => {
    const urls = bulkInput.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    bulkError("");
    if (urls.length === 0) { bulkError("Paste at least one URL, one per line."); return; }
    if (urls.length > 50) { bulkError("Please scan at most 50 URLs at a time."); return; }
    bulkBtn.disabled = true;
    bulkBtn.textContent = "Scanning...";
    try {
      const res = await fetch("/api/bulk", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls }),
      });
      const data = await res.json();
      if (!res.ok) { bulkError(data.error || "Something went wrong. Try again."); return; }
      renderBulk(data);
      loadHistory();
    } catch (e) {
      bulkError("Could not reach the PhishGuard server. Check that it is running.");
    } finally {
      bulkBtn.disabled = false;
      bulkBtn.textContent = "Scan all";
    }
  });
  csvBtn.addEventListener("click", downloadCsv);
  loadHistory();
})();
