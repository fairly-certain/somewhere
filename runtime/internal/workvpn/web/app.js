"use strict";
const $ = (id) => document.getElementById(id);
const labels = {
  connected: ["Connected", "ok"], connecting: ["Connecting", "warn"], authenticating: ["Checking the code", "warn"],
  reconnecting: ["Reconnecting", "warn"], "needs-code": ["Needs a fresh code", "bad"],
  "authentication-failed": ["Code rejected", "bad"], "manual-renewal-required": ["Manual renewal needed", "bad"],
  disconnected: ["Disconnected", "bad"],
};
let attempt = "";
let healthAt = 0;

function show(text, tone = "ok") {
  $("message").textContent = text;
  $("message").className = "message " + tone;
  $("message").hidden = !text;
}

function busy(button, label) {
  button.disabled = Boolean(label);
  button.setAttribute("aria-busy", label ? "true" : "false");
  if (label) { button.dataset.label = button.textContent; button.textContent = label; }
  else if (button.dataset.label) button.textContent = button.dataset.label;
}

// Calls the app contract (contract/openapi.yaml). GET without a body; POST with an optional
// JSON body and the header that blocks cross-site requests.
async function api(method, path, body) {
  const options = { method, headers: method === "POST" ? { "X-Sw-VPN": "1" } : {} };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  // Contract errors are {contract_version, error: {code, message}}; pairing errors are {error}.
  const message = (data.error && data.error.message) || (typeof data.error === "string" && data.error) || "request failed";
  if (response.status === 401) { pairView(); throw new Error(message); }
  if (!response.ok) { const error = new Error(message); error.code = data.error && data.error.code; error.vpn = data.error && data.error.vpn; throw error; }
  return data;
}

function pairView() {
  $("status").hidden = true;
  $("pair").hidden = false;
  $("pair-code").focus();
}

function render(vpn) {
  $("pair").hidden = true;
  $("status").hidden = false;
  const [label, tone] = labels[vpn.state] || [vpn.state || "Unknown", "warn"];
  $("state").textContent = label;
  $("state").className = "state " + tone;
  $("state-icon").className = "status-icon " + tone;
  const paused = vpn.state === "disconnected" && !vpn.desired_connected;
  $("detail").textContent = vpn.problem || (paused ? "Paused deliberately." : "Checked " + new Date().toLocaleTimeString());
  const needsCode = vpn.state === "needs-code" && vpn.attempt_id;
  if (needsCode && vpn.attempt_id !== attempt) { $("code").value = ""; }
  attempt = needsCode ? vpn.attempt_id : "";
  const wasHidden = $("code-form").hidden;
  $("code-form").hidden = !needsCode;
  if (needsCode && wasHidden) $("code").focus();
  $("connect-card").hidden = !["disconnected", "authentication-failed"].includes(vpn.state);
}

function renderHealth(health) {
  $("health").replaceChildren();
  if (!health) { $("health").textContent = "Not available."; return; }
  if (health.ok) {
    $("health").textContent = "All checks pass. Work DNS through the VPN: " + health.vpn_dns + ".";
    return;
  }
  const list = document.createElement("ul");
  for (const p of health.problems) { const li = document.createElement("li"); li.textContent = p; list.append(li); }
  $("health").append(list);
}

function unreachable(error) {
  $("state").textContent = error && error.code === "gateway-unreachable" ? "Gateway service not answering" : "Cannot reach the gateway";
  $("state").className = "state bad";
  $("state-icon").className = "status-icon bad";
  $("detail").textContent = "Check that Tailscale is connected on this device.";
}

async function refresh() {
  try {
    if (Date.now() - healthAt > 60000) {
      const gateway = await api("GET", "/v1/gateway");
      healthAt = Date.now();
      renderHealth(gateway.health);
      if (gateway.vpn) { render(gateway.vpn); return; }
    }
    render(await api("GET", "/v1/vpn"));
  } catch (error) {
    if (!$("pair").hidden) return;
    unreachable(error);
  }
}

// Show the pairing code as XXXXX-XXXXX while typing or pasting. The server ignores the dash.
$("pair-code").addEventListener("input", () => {
  const raw = $("pair-code").value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10);
  $("pair-code").value = raw.length > 5 ? raw.slice(0, 5) + "-" + raw.slice(5) : raw;
  $("pair-code").removeAttribute("aria-invalid");
});

$("code").addEventListener("input", () => {
  $("code").value = $("code").value.replace(/\s/g, "");
  $("code").removeAttribute("aria-invalid");
});

$("pair-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if ($("pair-code").value.replace("-", "").length !== 10) {
    $("pair-code").setAttribute("aria-invalid", "true");
    show("The pairing code has 10 characters.", "bad");
    return;
  }
  busy($("pair-button"), "Pairing…");
  try {
    const data = await api("POST", "/api/pair", { code: $("pair-code").value });
    $("pair-code").value = "";
    show("Paired as " + data.device + ".");
    history.replaceState(null, "", "/");
    healthAt = 0;
    refresh();
  } catch (error) {
    $("pair-code").setAttribute("aria-invalid", "true");
    show(error.message, "bad");
  }
  busy($("pair-button"), "");
});

$("code-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const code = $("code").value;
  if (!code) { $("code").setAttribute("aria-invalid", "true"); $("code").focus(); return; }
  $("code").value = "";
  busy($("code-button"), "Sending…");
  try {
    // Read the current attempt first, so an old page cannot answer a superseded request.
    const current = await api("GET", "/v1/vpn");
    if (current.state !== "needs-code" || current.attempt_id !== attempt) {
      render(current);
      show("That request has ended. Check the status before sending another code.", "bad");
      return;
    }
    render(await api("POST", "/v1/vpn/connect", { attempt_id: attempt, code }));
    show("Code sent.");
  } catch (error) {
    if (error.vpn) render(error.vpn);
    show(error.message, "bad");
  } finally { busy($("code-button"), ""); }
});

$("connect").addEventListener("click", async () => {
  busy($("connect"), "Connecting…");
  try { render(await api("POST", "/v1/vpn/connect")); show(""); } catch (error) { show(error.message, "bad"); }
  busy($("connect"), "");
});

if (location.pathname === "/pair") pairView(); else refresh();
setInterval(() => { if ($("pair").hidden) refresh(); }, 5000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && $("pair").hidden) refresh(); });
