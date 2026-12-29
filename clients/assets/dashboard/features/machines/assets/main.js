import {refresh, resources} from "./detail.js";
import {actions} from "./actions.js";
import {connections} from "./connections.js";
import {message} from "./api.js";
import {logs} from "/static/logs/client.js";
actions(); connections(); logs();
let timer;
async function poll() {
  clearTimeout(timer);
  if (document.hidden) return;
  try { await refresh(); } catch (error) { message(error.message); }
  timer = setTimeout(poll, 10000);
}
document.addEventListener("visibilitychange", poll);
window.addEventListener("pagehide", () => clearTimeout(timer));
resources().catch(() => {});
poll();
