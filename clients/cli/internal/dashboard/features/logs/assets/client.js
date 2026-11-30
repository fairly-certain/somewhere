export function logs() {
  let stream;
  const status = document.getElementById("log-status"), output = document.getElementById("logs");
  const stop = () => { stream?.close(); stream = undefined; status.textContent = "Stopped"; };
  document.getElementById("log-stop").addEventListener("click", stop);
  document.getElementById("log-form").addEventListener("submit", event => {
    event.preventDefault(); stop(); output.textContent = "";
    const host = encodeURIComponent(document.body.dataset.host), machine = encodeURIComponent(document.body.dataset.machine);
    const query = new URLSearchParams({components: document.getElementById("log-components").value, filter: document.getElementById("log-filter").value});
    stream = new EventSource("/api/workbench/" + host + "/" + machine + "/logs?" + query);
    status.textContent = "Following (maximum session 10 minutes)";
    stream.addEventListener("logs", event => {
      const batch = JSON.parse(event.data);
      const lines = (Array.isArray(batch) ? batch : []).map(line => line.component + " | " + line.message);
      output.textContent = (output.textContent + lines.join("\n") + (lines.length ? "\n" : "")).slice(-131072);
    });
    stream.addEventListener("failure", event => { stop(); status.textContent = JSON.parse(event.data).error; });
    stream.onerror = () => { stop(); status.textContent = "Connection ended. Click Follow to reconnect."; };
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); });
  window.addEventListener("pagehide", stop);
}
