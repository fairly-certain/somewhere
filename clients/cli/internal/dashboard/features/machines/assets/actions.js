import {request, message} from "./api.js";
import {refresh, resources, current} from "./detail.js";
export function actions() {
  document.getElementById("services").addEventListener("click", async event => {
    const button = event.target.closest("button[data-component]"); if (!button) return;
    button.disabled = true;
    try { await request("/components/" + button.dataset.component + "/" + button.dataset.action, true); await refresh(); }
    catch (error) { message(error.message); button.disabled = false; }
  });
  document.getElementById("wake").addEventListener("click", async event => {
    const button = event.currentTarget; button.disabled = true;
    try {
      let report;
      try { report = await resources(); } catch { report = {warning: "Host capacity could not be checked."}; }
      const limit = current()?.memory_limit || "";
      const match = /^(\d+)(MiB|GiB)$/.exec(limit);
      const required = match ? Number(match[1]) * (match[2] === "GiB" ? 1024 : 1) : 12288;
      const warning = current()?.machine?.provider === "firecracker" ? (report.warning || (report.available_mib < required + 2048 ? "This VM may exhaust the host memory currently available." : "")) : "";
      if (warning && !confirm(warning + " Continue waking this VM?")) return;
      await request("/wake", true); await refresh();
    } catch (error) { message(error.message); } finally { button.disabled = false; }
  });
  document.getElementById("copy-terminal").addEventListener("click", () => {
    navigator.clipboard?.writeText(document.getElementById("terminal").textContent).catch(error => message(error.message));
  });
}
