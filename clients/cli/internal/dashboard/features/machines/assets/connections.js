import {request, message} from "./api.js";
function render(session) {
  const list = document.getElementById("connections"); list.replaceChildren();
  if (!session.running) return;
  const localViewer = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(location.hostname);
  (session.ports || []).forEach(port => {
    const row = document.createElement("li");
    const address = "127.0.0.1:" + port.local;
    row.textContent = port.label + ": " + address + " (dashboard device)";
    if (localViewer && ["api", "web"].includes(port.label)) {
      const link = document.createElement("a"); link.textContent = " Open"; link.target = "_blank"; link.rel = "noopener";
      link.href = "http://" + address + "/"; row.append(link);
    } list.append(row);
  });
}
export function connections() {
  [["connect", "start"], ["disconnect", "stop"]].forEach(([id, action]) => {
    document.getElementById(id).addEventListener("click", async event => {
      const button = event.currentTarget; button.disabled = true;
      try { render(await request("/connect/" + action, true)); message("Connection " + action + " completed on dashboard device."); }
      catch (error) { message(error.message); } finally { button.disabled = false; }
    });
  });
  request("/connect").then(render).catch(() => {});
}
