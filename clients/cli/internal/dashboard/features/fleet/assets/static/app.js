// Polls the fleet fragment and swaps it in place. No framework: the server
// renders HTML, this file only schedules refreshes and handles copy-to-clipboard.
(function () {
  "use strict";
  var body = document.body;
  var fleet = document.getElementById("fleet");
  var generated = document.getElementById("generated");
  var button = document.getElementById("refresh");
  var interval = parseInt(body.getAttribute("data-refresh-ms"), 10) || 10000;
  var timer = null;
  var busy = false;

  function stamp(root) {
    var when = root.querySelector(".fleet");
    var at = when ? when.getAttribute("data-generated") : "";
    generated.textContent = at ? "updated " + at : (root.querySelector(".error") ? "refresh failed" : "Loading fleet…");
  }

  function refresh(force) {
    if (busy) { return; }
    busy = true;
    if (button) { button.disabled = true; }
    fetch("/fragment/fleet" + (force ? "?refresh=1" : ""), { headers: { Accept: "text/html" } })
      .then(function (response) { if (!response.ok) { throw new Error("Refresh failed"); } return response.text(); })
      .then(function (html) { fleet.innerHTML = html; stamp(fleet); })
      .catch(function () { generated.textContent = "refresh failed; retrying"; })
      .then(function () { busy = false; if (button) { button.disabled = false; } schedule(); });
  }

  function schedule() {
    if (timer) { clearTimeout(timer); }
    if (document.hidden) { return; }
    var current = fleet.querySelector(".fleet");
    var updating = current && current.getAttribute("data-refreshing") === "true";
    timer = setTimeout(function () { refresh(false); }, updating ? 1000 : interval);
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) { refresh(false); }
  });

  if (button) { button.addEventListener("click", function () { refresh(true); }); }

  function copy(node) {
    var text = node.getAttribute("data-copy");
    if (!text || !navigator.clipboard) { return; }
    navigator.clipboard.writeText(text).then(function () {
      node.classList.add("copied");
      setTimeout(function () { node.classList.remove("copied"); }, 900);
    });
  }
  fleet.addEventListener("click", function (event) {
    var node = event.target.closest(".copy");
    if (node) { copy(node); }
  });
  fleet.addEventListener("keydown", function (event) {
    if (event.key !== "Enter" && event.key !== " ") { return; }
    var node = event.target.closest(".copy");
    if (node) { event.preventDefault(); copy(node); }
  });

  function act(button) {
    var host = button.getAttribute("data-host");
    var machine = button.getAttribute("data-machine");
    var action = button.getAttribute("data-action");
    var status = document.getElementById("action-status");
    button.disabled = true;
    if (status) { status.textContent = action + " " + machine + " on " + host + "…"; }
    fetch("/api/hosts/" + encodeURIComponent(host) + "/machines/" + encodeURIComponent(machine) + "/" + encodeURIComponent(action), {
      method: "POST",
      headers: { "X-Sw-Action": "1", Accept: "application/json" }
    })
      .then(function (response) { return response.json().then(function (body) { return { ok: response.ok, body: body }; }); })
      .then(function (result) {
        var s = document.getElementById("action-status");
        if (!s) { return; }
        if (result.ok) {
          s.textContent = machine + ": " + (result.body.changed ? (result.body.state || (action === "wake" ? "running" : "stopped")) : (result.body.detail || "no change"));
        } else {
          s.textContent = machine + ": " + (result.body.error || "failed");
        }
      })
      .catch(function () {
        var s = document.getElementById("action-status");
        if (s) { s.textContent = machine + ": request failed"; }
      })
      .then(function () { refresh(true); });
  }
  fleet.addEventListener("click", function (event) {
    var button = event.target.closest("button.action");
    if (button) { act(button); return; }
    var kill = event.target.closest("button.kill");
    if (kill) { armOrKill(kill); }
  });

  // Killing needs two clicks within a few seconds: the first arms the button
  // (no blocking confirm dialog), the second sends SIGTERM.
  function armOrKill(button) {
    if (!button.classList.contains("armed")) {
      button.classList.add("armed");
      button.textContent = "Confirm kill";
      setTimeout(function () { button.classList.remove("armed"); button.textContent = "Kill"; }, 5000);
      return;
    }
    var host = button.getAttribute("data-host");
    var machine = button.getAttribute("data-machine");
    var pid = button.getAttribute("data-pid");
    var label = button.getAttribute("data-label") || pid;
    var status = document.getElementById("action-status");
    button.disabled = true;
    if (status) { status.textContent = "kill " + label + " (" + pid + ") in " + machine + "…"; }
    fetch("/api/hosts/" + encodeURIComponent(host) + "/machines/" + encodeURIComponent(machine) + "/kill/" + encodeURIComponent(pid), {
      method: "POST",
      headers: { "X-Sw-Action": "1", Accept: "application/json" }
    })
      .then(function (response) { return response.json().then(function (body) { return { ok: response.ok, body: body }; }); })
      .then(function (result) {
        var s = document.getElementById("action-status");
        if (s) { s.textContent = machine + ": " + (result.ok ? (result.body.detail || "signal sent") : (result.body.error || "kill failed")); }
      })
      .catch(function () {
        var s = document.getElementById("action-status");
        if (s) { s.textContent = machine + ": request failed"; }
      })
      .then(function () { refresh(true); });
  }

  document.addEventListener("forge:fleet-refresh", function () { refresh(true); });

  stamp(fleet);
  schedule();
})();
