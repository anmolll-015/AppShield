// M-5: Maximum upload size enforced client-side before the POST is started.
// Must stay in sync with APPSHIELD_MAX_UPLOAD_MB (default 100).
const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;

const form = document.querySelector("#scanForm"),
      input = document.querySelector("#apk"),
      btn = document.querySelector("#scanBtn"),
      zone = document.querySelector("#dropzone"),
      fileNameEl = document.querySelector("#fileName"),
      errEl = document.querySelector("#error");

input.addEventListener("change", () => {
  fileNameEl.textContent = input.files[0]?.name || "No file selected";
});

zone.addEventListener("dragover", e => { e.preventDefault(); zone.style.borderColor = "#4bd4d0"; });
zone.addEventListener("dragleave", () => { zone.style.borderColor = ""; });
zone.addEventListener("drop", e => {
  e.preventDefault();
  zone.style.borderColor = "";
  const files = e.dataTransfer.files;
  if (!files.length) return;
  // L-4: Validate the dropped file has an .apk extension before assigning it.
  // The <input accept=".apk"> attribute is not enforced by browsers on drag-drop.
  if (!files[0].name.toLowerCase().endsWith(".apk")) {
    errEl.textContent = "Only .apk files are accepted. Please drop an APK file.";
    return;
  }
  input.files = files;
  input.dispatchEvent(new Event("change"));
});

form.addEventListener("submit", async e => {
  e.preventDefault();
  errEl.textContent = "";
  const file = input.files[0];
  if (!file) { errEl.textContent = "Select an APK file first."; return; }

  // M-5: Reject oversized files client-side to avoid wasting bandwidth.
  if (file.size > MAX_UPLOAD_BYTES) {
    errEl.textContent = `File is too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Maximum is ${MAX_UPLOAD_BYTES / 1024 / 1024} MB.`;
    return;
  }

  btn.disabled = true;
  btn.textContent = "Analyzing package…";
  try {
    const fd = new FormData();
    fd.append("file", file);
    const res = await fetch("/api/scan", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Scan failed");
    render(data);
  } catch (ex) {
    errEl.textContent = ex.message;
  } finally {
    btn.disabled = false;
    btn.innerHTML = 'Run security scan <span>→</span>';
  }
});

function render(d) {
  document.querySelector("#results").classList.remove("hidden");
  document.querySelector("#resultTitle").textContent = d.filename;
  document.querySelector("#resultSummary").textContent = d.summary;
  document.querySelector("#riskBadge").textContent = d.risk_level.toUpperCase() + " RISK";
  document.querySelector("#riskBadge").className = "risk-badge " + d.risk_level;
  document.querySelector("#score").innerHTML = d.risk_score + '<span>/100</span>';
  document.querySelector("#meter").style.width = d.risk_score + "%";
  document.querySelector("#package").textContent = d.package;
  document.querySelector("#hash").textContent = d.sha256;
  document.querySelector("#size").textContent = (d.size_bytes / 1024 / 1024).toFixed(2) + " MB";
  document.querySelector("#findingCount").textContent = "(" + d.findings.length + ")";

  const list = document.querySelector("#findings");
  list.replaceChildren();
  d.findings.forEach(f => {
    const el = document.createElement("article");
    el.className = "finding";
    const top = document.createElement("div");
    top.className = "finding-top";
    const title = document.createElement("b");
    // XSS-safe: textContent never interprets HTML.
    title.textContent = f.title;
    const sev = document.createElement("span");
    sev.className = "severity " + f.severity;
    sev.textContent = f.severity;
    top.append(title, sev);
    const p = document.createElement("p");
    p.textContent = f.detail + (f.evidence ? " · Evidence: " + f.evidence : "");
    el.append(top, p);
    list.append(el);
  });

  const perms = document.querySelector("#permissions");
  perms.replaceChildren();
  if (!d.permissions.length) {
    perms.textContent = "No permissions could be extracted from the manifest.";
  } else {
    d.permissions.forEach(p => {
      const el = document.createElement("span");
      el.className = "permission";
      el.textContent = p;
      perms.append(el);
    });
  }
  document.querySelector("#results").scrollIntoView({ behavior: "smooth" });
}
