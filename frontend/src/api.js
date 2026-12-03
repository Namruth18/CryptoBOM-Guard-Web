async function parse(res) {
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (!res.ok) {
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : d ? JSON.stringify(d) : `${res.status} ${res.statusText}`);
  }
  return data ?? text;
}

export const postJSON = (url, body, headers = {}) =>
  fetch(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) }).then(parse);
export const postForm = (url, form) => fetch(url, { method: "POST", body: form }).then(parse);
export const getText = (url) => fetch(url).then(parse);

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"];
export const SEV_COLOR = {
  CRITICAL: "var(--crit)", HIGH: "var(--high)", MEDIUM: "var(--med)", LOW: "var(--low)", SAFE: "var(--safe)",
};
