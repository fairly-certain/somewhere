export const host = document.body.dataset.host;
export const machine = document.body.dataset.machine;
export const base = "/api/workbench/" + encodeURIComponent(host) + "/" + encodeURIComponent(machine);
export function message(text) { document.getElementById("status").textContent = text; }
export async function request(path, action = false) {
  const response = await fetch(base + path, { method: action ? "POST" : "GET", headers: action ? {"X-Sw-Action": "1"} : {} });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}
