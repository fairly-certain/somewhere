// Polls the fleet fragment and swaps it in place. No framework: the server
// renders HTML, this file only schedules refreshes and handles copy-to-clipboard.
(function () {
  "use strict";
  var body = document.body;
  var fleet = document.getElementById("fleet");
  var generated = document.getElementById("generated");
  var button = document.getElementById("refresh");
  var interval = parseInt(body.getAttribute("data-refresh-ms"), 10) || 10000;
  var ARM_SECONDS = 5;
  var timer = null;
  var busy = false;
  var deferredRefresh = false;
  var deferredForce = false;
  var armedTimers = new Map();
  var lastETag = readETag(fleet);
  var pageSource = body.getAttribute("data-source") || "";
  var activeWorkspace = "";

  function readETag(root) {
    var node = root ? root.querySelector(".fleet") : null;
    return node ? (node.getAttribute("data-etag") || "") : "";
  }

  function readHeader(response, name) {
    if (!response || !response.headers || typeof response.headers.get !== "function") {
      return null;
    }
    return response.headers.get(name);
  }

  function setActionStatus(text, flash) {
    var status = document.getElementById("action-status");
    if (!status) { return; }
    status.textContent = text;
    if (flash) {
      status.classList.remove("flash");
      void status.offsetWidth;
      status.classList.add("flash");
    }
  }

  function hasArmed() {
    return armedTimers.size > 0 || !!fleet.querySelector(".armed");
  }

  function flushDeferredRefresh() {
    if (!deferredRefresh || hasArmed()) { return; }
    var force = deferredForce;
    deferredRefresh = false;
    deferredForce = false;
    refresh(force);
  }

  function disarm(btn, skipFlush) {
    var state = armedTimers.get(btn);
    if (state) {
      clearInterval(state.tick);
      clearTimeout(state.expire);
      armedTimers.delete(btn);
      btn.textContent = state.label;
    }
    btn.classList.remove("armed");
    btn.removeAttribute("aria-pressed");
    if (!skipFlush) { flushDeferredRefresh(); }
  }

  function disarmAll() {
    Array.from(armedTimers.keys()).forEach(function (btn) { disarm(btn); });
  }

  function captureState() {
    var scrolls = {};
    fleet.querySelectorAll("section.host").forEach(function (section, index) {
      var wrap = section.querySelector(".table-wrap");
      if (!wrap) { return; }
      var key = section.getAttribute("aria-labelledby") || String(index);
      scrolls[key] = { left: wrap.scrollLeft, top: wrap.scrollTop };
    });

    var openDetails = {};
    fleet.querySelectorAll("details.procs-disclosure[open]").forEach(function (details) {
      var key = (details.getAttribute("data-host") || "") + "\0" + (details.getAttribute("data-machine") || "");
      openDetails[key] = true;
    });

    var active = document.activeElement;
    var focus = null;
    if (active && fleet.contains(active)) {
      if (active.matches && active.matches("button.action")) {
        focus = {
          kind: "action",
          host: active.getAttribute("data-host"),
          machine: active.getAttribute("data-machine"),
          action: active.getAttribute("data-action")
        };
      } else if (active.matches && active.matches("button.kill")) {
        focus = {
          kind: "kill",
          host: active.getAttribute("data-host"),
          machine: active.getAttribute("data-machine"),
          pid: active.getAttribute("data-pid")
        };
      } else if (active.matches && active.matches(".copy")) {
        focus = { kind: "copy", copy: active.getAttribute("data-copy") };
      } else if (active.matches && active.matches("details.procs-disclosure > summary")) {
        var parent = active.parentElement;
        focus = {
          kind: "procs-summary",
          host: parent.getAttribute("data-host"),
          machine: parent.getAttribute("data-machine")
        };
      } else if (active.matches && active.matches("button.filter-pill")) {
        focus = { kind: "filter-pill", workspace: active.getAttribute("data-workspace-filter") || "" };
      } else if (active.matches && active.matches("a[href]")) {
        focus = { kind: "link", href: active.getAttribute("href"), text: active.textContent };
      }
    }
    return { scrolls: scrolls, openDetails: openDetails, focus: focus };
  }

  function findFocusTarget(focus) {
    if (!focus) { return null; }
    var nodes;
    var i;
    if (focus.kind === "action") {
      nodes = fleet.querySelectorAll("button.action");
      for (i = 0; i < nodes.length; i += 1) {
        if (nodes[i].getAttribute("data-host") === focus.host &&
            nodes[i].getAttribute("data-machine") === focus.machine &&
            nodes[i].getAttribute("data-action") === focus.action) {
          return nodes[i];
        }
      }
    } else if (focus.kind === "kill") {
      nodes = fleet.querySelectorAll("button.kill");
      for (i = 0; i < nodes.length; i += 1) {
        if (nodes[i].getAttribute("data-host") === focus.host &&
            nodes[i].getAttribute("data-machine") === focus.machine &&
            nodes[i].getAttribute("data-pid") === focus.pid) {
          return nodes[i];
        }
      }
    } else if (focus.kind === "copy") {
      nodes = fleet.querySelectorAll(".copy");
      for (i = 0; i < nodes.length; i += 1) {
        if (nodes[i].getAttribute("data-copy") === focus.copy) { return nodes[i]; }
      }
    } else if (focus.kind === "procs-summary") {
      nodes = fleet.querySelectorAll("details.procs-disclosure");
      for (i = 0; i < nodes.length; i += 1) {
        if (nodes[i].getAttribute("data-host") === focus.host &&
            nodes[i].getAttribute("data-machine") === focus.machine) {
          return nodes[i].querySelector("summary");
        }
      }
    } else if (focus.kind === "filter-pill") {
      nodes = fleet.querySelectorAll("button.filter-pill");
      for (i = 0; i < nodes.length; i += 1) {
        if ((nodes[i].getAttribute("data-workspace-filter") || "") === focus.workspace) {
          return nodes[i];
        }
      }
    } else if (focus.kind === "link") {
      nodes = fleet.querySelectorAll("a[href]");
      for (i = 0; i < nodes.length; i += 1) {
        if (nodes[i].getAttribute("href") === focus.href && nodes[i].textContent === focus.text) {
          return nodes[i];
        }
      }
    }
    return null;
  }

  function restoreState(state) {
    fleet.querySelectorAll("details.procs-disclosure").forEach(function (details) {
      var key = (details.getAttribute("data-host") || "") + "\0" + (details.getAttribute("data-machine") || "");
      if (state.openDetails[key]) { details.open = true; }
    });

    fleet.querySelectorAll("section.host").forEach(function (section, index) {
      var wrap = section.querySelector(".table-wrap");
      if (!wrap) { return; }
      var key = section.getAttribute("aria-labelledby") || String(index);
      var pos = state.scrolls[key];
      if (pos) {
        wrap.scrollLeft = pos.left;
        wrap.scrollTop = pos.top;
      }
    });

    var target = findFocusTarget(state.focus);
    if (target && typeof target.focus === "function") {
      try { target.focus({ preventScroll: true }); } catch (_) { target.focus(); }
    }
  }

  function stamp(root) {
    var when = root.querySelector(".fleet");
    var at = when ? when.getAttribute("data-generated") : "";
    generated.textContent = at ? "updated " + at : (root.querySelector(".error") ? "refresh failed" : "Loading fleet…");
  }

  function applyWorkspaceFilter() {
    var pills = fleet.querySelectorAll("button.filter-pill");
    if (activeWorkspace && pills.length > 0) {
      var found = false;
      pills.forEach(function (pill) {
        if ((pill.getAttribute("data-workspace-filter") || "") === activeWorkspace) { found = true; }
      });
      if (!found) { activeWorkspace = ""; }
    }
    pills.forEach(function (pill) {
      var val = pill.getAttribute("data-workspace-filter") || "";
      var selected = val === activeWorkspace;
      pill.classList.toggle("active", selected);
      pill.setAttribute("aria-pressed", selected ? "true" : "false");
    });
    fleet.querySelectorAll("section.host").forEach(function (section) {
      var rows = section.querySelectorAll("tbody tr[data-context]");
      if (rows.length === 0) {
        section.hidden = false;
        return;
      }
      var visible = 0;
      rows.forEach(function (tr) {
        var ctx = tr.getAttribute("data-context") || "default";
        var show = !activeWorkspace || ctx === activeWorkspace;
        tr.hidden = !show;
        if (show) { visible += 1; }
      });
      section.hidden = !!(activeWorkspace && visible === 0);
    });
    var attention = fleet.querySelector("section.attention");
    if (attention) {
      var items = attention.querySelectorAll(".attention-list li");
      var shown = 0;
      items.forEach(function (li) {
        var ctx = li.getAttribute("data-context") || "";
        var show = !activeWorkspace || !ctx || ctx === activeWorkspace;
        li.hidden = !show;
        if (show) { shown += 1; }
      });
      var badge = attention.querySelector(".attention-head .badge");
      if (badge) { badge.textContent = String(shown); }
      attention.hidden = shown === 0;
    }
  }

  function swapFragment(html) {
    var state = captureState();
    fleet.innerHTML = html;
    applyWorkspaceFilter();
    restoreState(state);
    stamp(fleet);
  }

  function refresh(force) {
    if (hasArmed()) {
      deferredRefresh = true;
      deferredForce = deferredForce || !!force;
      schedule();
      return;
    }
    if (busy) { return; }
    busy = true;
    if (button) { button.disabled = true; }
    var reqHeaders = { Accept: "text/html" };
    if (lastETag) { reqHeaders["If-None-Match"] = lastETag; }
    fetch("/fragment/fleet" + (force ? "?refresh=1" : ""), { headers: reqHeaders })
      .then(function (response) {
        var nextSource = readHeader(response, "X-Data-Source");
        if (pageSource && nextSource && nextSource !== pageSource) {
          if (typeof window !== "undefined" && window.location && typeof window.location.reload === "function") {
            window.location.reload();
          }
          return { skip: true };
        }
        var hdrETag = readHeader(response, "ETag");
        if (response.status === 304) {
          if (hdrETag) { lastETag = hdrETag; }
          var hdrAt = readHeader(response, "X-Fleet-Generated-At");
          if (hdrAt && generated) { generated.textContent = "updated " + hdrAt; }
          return { skip: true };
        }
        if (!response.ok) { throw new Error("Refresh failed"); }
        return response.text().then(function (html) { return { skip: false, html: html, etag: hdrETag }; });
      })
      .then(function (payload) {
        if (!payload || payload.skip) { return; }
        if (hasArmed()) {
          deferredRefresh = true;
          deferredForce = deferredForce || !!force;
          return;
        }
        swapFragment(payload.html);
        var nextETag = payload.etag || readETag(fleet);
        if (nextETag) { lastETag = nextETag; }
      })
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

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && hasArmed()) {
      disarmAll();
      setActionStatus("Kill confirmation cancelled", false);
    }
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

  function act(btn) {
    var host = btn.getAttribute("data-host");
    var machine = btn.getAttribute("data-machine");
    var action = btn.getAttribute("data-action");
    var targetContext = btn.getAttribute("data-context") || "";
    var headers = { "X-Sw-Action": "1", Accept: "application/json" };
    if (targetContext && targetContext !== "default") {
      headers["X-Sw-Context"] = targetContext;
    }
    btn.disabled = true;
    setActionStatus(action + " " + machine + " on " + host + "…", false);
    fetch("/api/hosts/" + encodeURIComponent(host) + "/machines/" + encodeURIComponent(machine) + "/" + encodeURIComponent(action), {
      method: "POST",
      headers: headers
    })
      .then(function (response) { return response.json().then(function (body) { return { ok: response.ok, body: body }; }); })
      .then(function (result) {
        if (result.ok) {
          setActionStatus(machine + ": " + (result.body.changed ? (result.body.state || (action === "wake" ? "running" : "stopped")) : (result.body.detail || "no change")), true);
        } else {
          setActionStatus(machine + ": " + (result.body.error || "failed"), true);
        }
      })
      .catch(function () {
        setActionStatus(machine + ": request failed", true);
      })
      .then(function () {
        btn.disabled = false;
        refresh(true);
      });
  }
  fleet.addEventListener("click", function (event) {
    var filterBtn = event.target.closest("button.filter-pill");
    if (filterBtn) {
      activeWorkspace = filterBtn.getAttribute("data-workspace-filter") || "";
      applyWorkspaceFilter();
      return;
    }
    var actionBtn = event.target.closest("button.action");
    if (actionBtn) { act(actionBtn); return; }
    var kill = event.target.closest("button.kill");
    if (kill) { armOrKill(kill); }
  });

  // Killing needs two clicks within a few seconds: the first arms the button
  // (no blocking confirm dialog), the second sends SIGTERM.
  function armOrKill(btn) {
    if (!btn.classList.contains("armed")) {
      var originalLabel = btn.textContent || "Kill";
      var remaining = ARM_SECONDS;
      btn.classList.add("armed");
      btn.setAttribute("aria-pressed", "true");
      btn.textContent = "Confirm kill (" + remaining + "s)";
      var tick = setInterval(function () {
        remaining -= 1;
        if (remaining > 0) {
          btn.textContent = "Confirm kill (" + remaining + "s)";
        }
      }, 1000);
      var expire = setTimeout(function () { disarm(btn); }, ARM_SECONDS * 1000);
      armedTimers.set(btn, { tick: tick, expire: expire, label: originalLabel });
      return;
    }
    disarm(btn, true);
    var host = btn.getAttribute("data-host");
    var machine = btn.getAttribute("data-machine");
    var pid = btn.getAttribute("data-pid");
    var label = btn.getAttribute("data-label") || pid;
    var targetContext = btn.getAttribute("data-context") || "";
    var headers = { "X-Sw-Action": "1", Accept: "application/json" };
    if (targetContext && targetContext !== "default") {
      headers["X-Sw-Context"] = targetContext;
    }
    btn.disabled = true;
    setActionStatus("kill " + label + " (" + pid + ") in " + machine + "…", false);
    fetch("/api/hosts/" + encodeURIComponent(host) + "/machines/" + encodeURIComponent(machine) + "/kill/" + encodeURIComponent(pid), {
      method: "POST",
      headers: headers
    })
      .then(function (response) { return response.json().then(function (body) { return { ok: response.ok, body: body }; }); })
      .then(function (result) {
        setActionStatus(machine + ": " + (result.ok ? (result.body.detail || "signal sent") : (result.body.error || "kill failed")), true);
      })
      .catch(function () {
        setActionStatus(machine + ": request failed", true);
      })
      .then(function () {
        btn.disabled = false;
        refresh(true);
      });
  }

  applyWorkspaceFilter();
  stamp(fleet);
  schedule();
})();
