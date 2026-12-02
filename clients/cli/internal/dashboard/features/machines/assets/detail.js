import {request, host, machine} from "./api.js";
let detail;
export function current() { return detail; }
// workFirst lists repositories off the default branch or with changes first,
// keeping manifest order within each group, as the CLI's open picker does.
function workFirst(repositories) {
  const busy = repo => repo.present && (repo.changed > 0 || (repo.branch && repo.branch !== "master" && repo.branch !== "main"));
  return [...repositories.filter(busy), ...repositories.filter(repo => !busy(repo))];
}
function text(id, value) { document.getElementById(id).textContent = value; }
function link(id, url) {
  const node = document.getElementById(id);
  node.removeAttribute("href");
  if (url && /^https?:\/\//.test(url)) node.href = url;
}
function renderDefinitionList(list, entries) {
  list.replaceChildren();
  entries.forEach(([name, value]) => {
    const term = document.createElement("dt"), definition = document.createElement("dd");
    term.textContent = name; definition.textContent = value; list.append(term, definition);
  });
}
function ensureProvenanceDisclosure(metadata) {
  let details = document.getElementById("provenance-details");
  let list = document.getElementById("provenance-metadata");
  if (!details) {
    details = document.createElement("details");
    details.id = "provenance-details";
    details.className = "provenance-details";
    const summary = document.createElement("summary");
    summary.textContent = "Base & provenance details";
    list = document.createElement("dl");
    list.id = "provenance-metadata";
    details.append(summary, list);
    metadata.after(details);
  }
  return {details, list};
}
export async function refresh() {
  detail = await request("");
  const item = detail.machine;
  const guest = detail.guest;
  const metadata = document.getElementById("metadata");
  const primary = {State: item.state, Provider: item.provider, "Somewhere version": item.sw_version || "unknown",
    Source: detail.source || "unknown", "Configured CPUs": detail.cpu_limit || "profile default",
    "Configured memory": detail.memory_limit || "profile default"};
  const provenance = {};
  const bytes = value => value == null ? "unknown" : (value / 1024 ** 3).toFixed(1) + " GiB";
  if (item.resources) {
    const r = item.resources;
    Object.assign(primary, {"Measured host memory": bytes(r.measured_memory_bytes), "Runtime memory limit": bytes(r.limit_bytes),
      "Runtime reservation": bytes(r.reservation_bytes)});
    Object.assign(provenance, {"Snapshot reservation": bytes(r.snapshot_reservation_bytes),
      "Saved state logical": bytes(r.saved_state_bytes), "Saved state physical": bytes(r.saved_state_physical_bytes),
      "Observed": r.observed_at, "Observation reason": r.reason || r.error_code || (r.measured_memory_bytes == null ? "memory measurement unavailable" : "available")});
  }
  if (item.clone_source) {
    Object.assign(provenance, {"Original base publication": item.clone_source.publication_id,
      "Copied disk generation": item.clone_source.generation_id, "Copied seal": item.clone_source.seal_id});
  }
  if (item.base_summary) {
    const base = item.base_summary;
    primary["Base freshness"] = base.state;
    Object.assign(provenance, {"Selected base generation": base.generation_id, "Base source": base.source_kind,
      "Last remote check": base.checked_at || "not checked",
      "Last successful remote check": base.last_successful_check || "unknown", "Last refresh outcome": base.refresh_outcome || "unknown",
      "Retained refresh operation": base.operation_id || "none",
      "Observation expires": base.expires_at || "unknown", "Code refreshed": base.refreshed_at || "unknown",
      "Repositories": base.repository_count, "Changes available": base.changed, "Unavailable repositories": base.unavailable,
      "Base Somewhere version": base.sw_version || "unknown", "Database policy": base.database_policy || "unknown",
      "Original data load": base.data_loaded_at || "unknown", "Local data capture": base.data_captured_at || "unknown"});
  }
  renderDefinitionList(metadata, Object.entries(primary));
  const provenanceEntries = Object.entries(provenance);
  const {details: provenanceDetails, list: provenanceList} = ensureProvenanceDisclosure(metadata);
  renderDefinitionList(provenanceList, provenanceEntries);
  provenanceDetails.hidden = provenanceEntries.length === 0;
  const remote = detail.ssh || "";
  text("terminal", remote ? "ssh " + (!detail.local && host ? "-J " + host + " " : "") + remote : "SSH destination unavailable");
  const editor = document.getElementById("editor");
  editor.removeAttribute("href");
  editor.textContent = detail.local ? "Open VS Code" : "Remote editor: configure ProxyJump first";
  if (detail.local && remote && /^[a-zA-Z0-9_.@:-]+$/.test(remote)) {
    editor.href = "vscode://vscode-remote/ssh-remote+" + remote + "/home/" + encodeURIComponent(item.username) + "/stack";
  }
  text("connect-command", detail.local ? "Local guests do not require forwards; use their guest URLs if reachable from this device." : "sw connect '" + machine + "' --host '" + host + "' --wake");
  document.getElementById("connect").disabled=detail.local;
  document.getElementById("disconnect").disabled=detail.local;
  const progress = detail.progress;
  text("progress", progress ? progress.operation + ": " + progress.stage + " · " + progress.elapsed +
    (progress.running && guest?.provision_stage ? " · guest: " + guest.provision_stage : "") + (progress.failure ? " · " + progress.failure : "") : "No lifecycle record yet.");
  const phases = document.getElementById("phases"); phases.replaceChildren();
  (progress?.phases || []).forEach(phase => {const row = document.createElement("li"); row.textContent = phase.name + " · " + (phase.elapsed || "in progress"); phases.append(row);});
  text("database", guest ? guest.database.mode + " · local slice marker " + (guest.database.ready ? "ready" : guest.database.known ? "missing/incomplete" : "unverified") +
    " · fetched " + (guest.database.fetched || "unknown") + " · age " + (guest.database.age || "unknown") : "Unavailable while sleeping or guest Somewhere is out of date.");
  const rows = document.getElementById("repositories"); rows.replaceChildren();
  workFirst(guest?.repositories || []).forEach(repo => {
    const row = document.createElement("tr");
    [repo.path, repo.present ? repo.branch : "missing", (repo.commit || "").slice(0, 12), repo.changed].forEach(value => {
      const cell = document.createElement("td"); cell.textContent = value; row.append(cell);
    }); rows.append(row);
  });
  const components = guest?.status?.components || [];
  link("api", components.find(c => c.name === "api")?.url);
  link("frontend", components.find(c => c.name === "web")?.url);
  const services = document.getElementById("services"); services.replaceChildren();
  ["api", "web", "db", "cache"].forEach(name => {
    const row = document.createElement("p"), status = components.find(c => c.name === name);
    row.textContent = name + " · " + (status ? status.running ? "up " : "down " : "status unavailable ");
    ["start", "stop", "restart"].forEach(action => {
      // The visible label is the action; the accessible name says which service.
      const button = document.createElement("button"); button.type = "button"; button.textContent = action;
      button.setAttribute("aria-label", action + " " + name);
      button.dataset.component = name; button.dataset.action = action;
      button.disabled = item.state !== "running"; row.append(button);
    }); services.append(row);
  });
  // Waking is offered only to a machine that is not already running.
  const wakeButton = document.getElementById("wake");
  wakeButton.hidden = item.state === "running";
  if (!wakeButton.classList.contains("armed")) {
    text("status", detail.error || item.state);
  }
}
export async function resources() {
  const report = await request("/resources");
  // Same form as the fleet page: used / total GiB for memory and storage.
  const gib = value => (value / 1024 ** 3).toFixed(1);
  const parts = [];
  if (report.total_mib) parts.push("memory " + gib((report.total_mib - report.available_mib) * 1024 ** 2) + " / " + gib(report.total_mib * 1024 ** 2) + " GiB used");
  if (report.storage_total) parts.push("storage " + gib(report.storage_used) + " / " + gib(report.storage_total) + " GiB used");
  if (report.runtime) {
    const r = report.runtime;
    parts.push("runtime " + r.machine_count + " machines including builders/test guests: " + gib(r.configured_memory_bytes) + " GiB configured, " +
      gib(r.measured_memory_bytes) + " GiB measured subtotal (" + r.unknown_memory_count + " unknown), " + gib(r.reservation_bytes) +
      " GiB reserved, saved " + gib(r.saved_state_bytes) + " GiB logical / " + gib(r.saved_state_physical_bytes) + " GiB physical (" + r.unknown_saved_state_count + " unknown)");
  }
  if (report.runtime_error) parts.push("runtime observations unavailable: " + report.runtime_error);
  text("capacity", parts.length ? "Host " + parts.join(" · ") + (report.warning ? ". " + report.warning : "") : "Host capacity unavailable");
  return report;
}
