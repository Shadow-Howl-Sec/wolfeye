const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[char]));
const canEnrichIocs = ["analyst", "admin"].includes(document.body.dataset.userRole);

async function loadIocs() {
  const body = document.getElementById("iocs-table");
  const colspan = canEnrichIocs ? 7 : 6;
  try {
    const response = await fetch("/api/iocs?per_page=100");
    if (!response.ok) throw new Error(`IOC request failed (${response.status})`);
    const result = await response.json();
    body.innerHTML = result.data.length
      ? result.data.map(i => `<tr>
          <td class="font-monospace text-break">${escapeHtml(i.value)}</td>
          <td>${escapeHtml(i.type)}</td>
          <td>${escapeHtml(i.source)}</td>
          <td>${i.risk_score == null ? "—" : Number(i.risk_score).toFixed(2)}</td>
          <td><span class="badge bg-secondary">${escapeHtml(i.status)}</span></td>
          <td>${escapeHtml(new Date(i.first_seen).toLocaleString())}</td>
          ${canEnrichIocs ? `<td><button class="btn btn-sm btn-outline-info" type="button" data-enrich-id="${i.id}">Live lookup</button></td>` : ""}
        </tr>`).join("")
      : `<tr><td colspan="${colspan}" class="text-center text-muted py-5">No indicators found.</td></tr>`;
    applyIocSearch();
  } catch (error) {
    body.innerHTML = `<tr><td colspan="${colspan}" class="text-center text-danger py-5">Unable to load indicators.</td></tr>`;
    console.error(error);
  }
}

function applyIocSearch() {
  const search = document.getElementById("ioc-search")?.value.toLowerCase() || "";
  document.querySelectorAll("#iocs-table tr").forEach(row => {
    row.style.display = row.textContent.toLowerCase().includes(search) ? "" : "none";
  });
}

document.getElementById("ioc-search")?.addEventListener("input", applyIocSearch);

document.getElementById("iocs-table")?.addEventListener("click", async event => {
  const button = event.target.closest("[data-enrich-id]");
  if (!button) return;
  const status = document.getElementById("ioc-status");
  button.disabled = true;
  status.textContent = "Queueing live lookup…";
  try {
    const queued = await fetch(`/api/iocs/${button.dataset.enrichId}/enrich`, {method: "POST"});
    const payload = await queued.json();
    if (!queued.ok) throw new Error(payload.error || `Lookup request failed (${queued.status})`);
    status.textContent = "Live lookup running…";
    for (let attempt = 0; attempt < 40; attempt += 1) {
      await new Promise(resolve => setTimeout(resolve, 1500));
      const response = await fetch(`/api/iocs/enrichment-jobs/${payload.job.id}`);
      const job = await response.json();
      if (!response.ok) throw new Error(job.error || "Unable to read lookup status");
      if (job.status === "succeeded") {
        status.textContent = job.result?.enriched
          ? "Lookup complete; indicators refreshed."
          : "Lookup finished without new provider data; verify provider credentials and IOC type.";
        await loadIocs();
        return;
      }
      if (job.status === "failed") throw new Error(job.error || "Live lookup failed");
    }
    status.textContent = "Lookup is still queued or running; refresh this page shortly.";
  } catch (error) {
    status.textContent = error.message || "Live lookup failed.";
    console.error(error);
  } finally {
    button.disabled = false;
  }
});

loadIocs();
