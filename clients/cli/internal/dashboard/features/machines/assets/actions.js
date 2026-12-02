import {request, message} from "./api.js";
import {refresh, resources, current} from "./detail.js";

const ARM_SECONDS = 5;

export function actions(options = {}) {
  const armSeconds = options.armSeconds ?? ARM_SECONDS;
  const copyFlashMs = options.copyFlashMs ?? 900;

  let wakeTick = null;
  let wakeExpire = null;
  let wakeOriginalLabel = "";
  let copyTimer = null;

  const wakeButton = document.getElementById("wake");

  const disarmWake = () => {
    if (wakeTick !== null) { clearInterval(wakeTick); wakeTick = null; }
    if (wakeExpire !== null) { clearTimeout(wakeExpire); wakeExpire = null; }
    if (wakeButton) {
      wakeButton.classList.remove("armed");
      wakeButton.removeAttribute("aria-pressed");
      if (wakeOriginalLabel) { wakeButton.textContent = wakeOriginalLabel; }
    }
  };

  const armWake = warning => {
    disarmWake();
    wakeOriginalLabel = wakeButton.textContent || "Wake machine";
    let remaining = armSeconds;
    wakeButton.classList.add("armed");
    wakeButton.setAttribute("aria-pressed", "true");
    wakeButton.textContent = "Confirm wake (" + remaining + "s)";
    message(warning + " Click again within " + armSeconds + "s to confirm wake.");
    wakeTick = setInterval(() => {
      remaining -= 1;
      if (remaining > 0) {
        wakeButton.textContent = "Confirm wake (" + remaining + "s)";
      }
    }, 1000);
    wakeExpire = setTimeout(() => { disarmWake(); }, armSeconds * 1000);
  };

  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && wakeButton?.classList.contains("armed")) {
      disarmWake();
      message("Wake cancelled.");
    }
  });

  document.getElementById("services").addEventListener("click", async event => {
    const button = event.target.closest("button[data-component]"); if (!button) return;
    button.disabled = true;
    try { await request("/components/" + button.dataset.component + "/" + button.dataset.action, true); await refresh(); }
    catch (error) { message(error.message); button.disabled = false; }
  });

  wakeButton.addEventListener("click", async event => {
    const button = event.currentTarget;
    if (button.classList.contains("armed")) {
      disarmWake();
      button.disabled = true;
      message("Waking machine…");
      try { await request("/wake", true); await refresh(); }
      catch (error) { message(error.message); } finally { button.disabled = false; }
      return;
    }
    button.disabled = true;
    try {
      let report;
      try { report = await resources(); } catch { report = {warning: "Host capacity could not be checked."}; }
      const limit = current()?.memory_limit || "";
      const match = /^(\d+)(MiB|GiB)$/.exec(limit);
      const required = match ? Number(match[1]) * (match[2] === "GiB" ? 1024 : 1) : 12288;
      const warning = current()?.machine?.provider === "firecracker" ? (report.warning || (report.available_mib < required + 2048 ? "This VM may exhaust the host memory currently available." : "")) : "";
      if (warning) {
        armWake(warning);
        return;
      }
      message("Waking machine…");
      await request("/wake", true); await refresh();
    } catch (error) { message(error.message); } finally { button.disabled = false; }
  });

  document.getElementById("copy-terminal").addEventListener("click", event => {
    const button = event.currentTarget;
    const text = document.getElementById("terminal").textContent;
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(() => {
      const original = button.dataset.label || button.textContent;
      button.dataset.label = original;
      button.classList.add("copied");
      button.textContent = "Copied";
      if (copyTimer !== null) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        copyTimer = null;
        button.classList.remove("copied");
        button.textContent = original;
      }, copyFlashMs);
    }).catch(error => message(error.message));
  });
}
