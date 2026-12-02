const MAX_LOG_CHARS = 131072;
const DEFAULT_HIDDEN_GRACE_MS = 45000;
const DEFAULT_BASE_BACKOFF_MS = 1000;
const DEFAULT_MAX_BACKOFF_MS = 30000;
const DEFAULT_MAX_ATTEMPTS = 6;

export function logs(options = {}) {
  const hiddenGraceMs = options.hiddenGraceMs ?? DEFAULT_HIDDEN_GRACE_MS;
  const baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
  const maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;

  let stream;
  let activeUrl = null;
  let lastUrl = null;
  let hideTimer = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  let pausedByHidden = false;
  let waitingForVisible = false;
  let bufferLength = 0;

  const status = document.getElementById("log-status");
  const output = document.getElementById("logs");

  const clearTimers = () => {
    if (hideTimer !== null) { clearTimeout(hideTimer); hideTimer = null; }
    if (reconnectTimer !== null) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  };

  const trimOutput = () => {
    while (bufferLength > MAX_LOG_CHARS && output.firstChild) {
      const first = output.firstChild;
      const text = first.textContent || "";
      const excess = bufferLength - MAX_LOG_CHARS;
      if (text.length <= excess) {
        output.removeChild(first);
        bufferLength -= text.length;
      } else {
        first.textContent = text.slice(excess);
        bufferLength -= excess;
      }
    }
  };

  const appendText = text => {
    if (!text) return;
    output.appendChild(document.createTextNode(text));
    bufferLength += text.length;
    trimOutput();
  };

  const appendSeparator = label => {
    if (bufferLength === 0) return;
    const prefix = output.textContent.endsWith("\n") ? "" : "\n";
    const stamp = new Date().toLocaleTimeString([], { hour12: false });
    const sep = document.createElement("span");
    sep.className = "log-separator";
    const line = prefix + "--- " + label + " (" + stamp + ") ---\n";
    sep.textContent = line;
    output.appendChild(sep);
    bufferLength += line.length;
    trimOutput();
  };

  const closeStream = () => {
    stream?.close();
    stream = undefined;
  };

  const stop = (message = "Stopped") => {
    clearTimers();
    closeStream();
    activeUrl = null;
    reconnectAttempts = 0;
    pausedByHidden = false;
    waitingForVisible = false;
    status.textContent = message;
  };

  const openStream = (url, { reconnect = false, reason = "reconnected" } = {}) => {
    clearTimers();
    closeStream();
    activeUrl = url;
    lastUrl = url;
    pausedByHidden = false;
    waitingForVisible = false;

    if (reconnect) {
      appendSeparator(reason);
    }

    const es = new EventSource(url);
    stream = es;
    status.textContent = reconnect
      ? "Reconnecting… (opening stream)"
      : "Following (maximum session 10 minutes)";

    es.onopen = () => {
      if (stream !== es) return;
      reconnectAttempts = 0;
      status.textContent = "Following (maximum session 10 minutes)";
    };

    es.addEventListener("logs", event => {
      if (stream !== es) return;
      reconnectAttempts = 0;
      status.textContent = "Following (maximum session 10 minutes)";
      const batch = JSON.parse(event.data);
      const lines = (Array.isArray(batch) ? batch : []).map(line => line.component + " | " + line.message);
      if (lines.length) appendText(lines.join("\n") + "\n");
    });

    es.addEventListener("failure", event => {
      if (stream !== es) return;
      let errMsg = "Stream failed";
      try { errMsg = JSON.parse(event.data).error || errMsg; } catch (_) {}
      stop(errMsg);
    });

    es.onerror = () => {
      if (stream !== es) return;
      closeStream();
      if (!activeUrl) return;
      if (reconnectAttempts >= maxAttempts) {
        const msg = "Connection ended after " + maxAttempts + " retries. Click Follow to reconnect.";
        activeUrl = null;
        reconnectAttempts = 0;
        status.textContent = msg;
        return;
      }
      const delay = Math.min(baseBackoffMs * Math.pow(2, reconnectAttempts), maxBackoffMs);
      reconnectAttempts += 1;
      const secs = Math.max(1, Math.round(delay / 1000));
      if (document.hidden) {
        waitingForVisible = true;
        status.textContent = "Connection interrupted — waiting for tab to resume (reconnecting…)";
        return;
      }
      status.textContent = "Connection interrupted — reconnecting… (attempt " + reconnectAttempts + "/" + maxAttempts + " in " + secs + "s)";
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!activeUrl) return;
        if (document.hidden) {
          waitingForVisible = true;
          return;
        }
        openStream(activeUrl, { reconnect: true, reason: "reconnected" });
      }, delay);
    };
  };

  document.getElementById("log-stop").addEventListener("click", () => stop("Stopped"));

  document.getElementById("log-form").addEventListener("submit", event => {
    event.preventDefault();
    const host = encodeURIComponent(document.body.dataset.host);
    const machine = encodeURIComponent(document.body.dataset.machine);
    const query = new URLSearchParams({
      components: document.getElementById("log-components").value,
      filter: document.getElementById("log-filter").value
    });
    const url = "/api/workbench/" + host + "/" + machine + "/logs?" + query;
    const sameStream = url === lastUrl && bufferLength > 0;
    if (!sameStream) {
      output.textContent = "";
      bufferLength = 0;
    }
    reconnectAttempts = 0;
    openStream(url, { reconnect: sameStream, reason: "reconnected" });
  });

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (!stream || hideTimer !== null) return;
      hideTimer = setTimeout(() => {
        hideTimer = null;
        if (!document.hidden || !stream) return;
        closeStream();
        pausedByHidden = true;
        status.textContent = "Paused while tab was hidden";
      }, hiddenGraceMs);
      return;
    }
    if (hideTimer !== null) {
      clearTimeout(hideTimer);
      hideTimer = null;
    }
    if ((pausedByHidden || waitingForVisible) && activeUrl && !stream) {
      openStream(activeUrl, { reconnect: true, reason: pausedByHidden ? "resumed" : "reconnected" });
    }
  });

  window.addEventListener("pagehide", () => stop("Stopped"));
}
