const $ = (id) => document.getElementById(id);

let packets = [];
let stats = { total_packets: 0, packets_per_sec: 0, protocols: {}, alerts: [], top_talkers: [] };
let pollTimer = null;
let protocolChart = null;
let ppsChart = null;
let ppsSeries = [];
let currentSession = ""; // "" => live



/* Ribbon */
$("dismissRibbon").addEventListener("click", () => { document.getElementById("ribbon").style.display = "none"; });

/* Tour */
const tourModal = new bootstrap.Modal(document.getElementById("tourModal"));
$("helpBtn").addEventListener("click", () => tourModal.show());
$("tourBtn").addEventListener("click", () => tourModal.show());
$("tourHighlightBtn").addEventListener("click", () => {
  tourModal.hide();
  ["ifaceGroup","uploadCard","bpfGroup","analyticsCard","tableCard","kpiCard"]
    .map((id)=>$(id)).forEach((el,i)=> el && setTimeout(()=>{el.classList.add("tour-highlight"); setTimeout(()=>el.classList.remove("tour-highlight"),2200);}, i*120));
});

/* Interfaces and sessions */
async function fetchInterfaces() {
  const res = await fetch("/interfaces");
  const data = await res.json();
  const sel = $("iface");
  sel.innerHTML = "";
  if (!Array.isArray(data)) return;
  data.forEach((it) => {
    const opt = document.createElement("option");
    const label = [it.name, it.ip ? `(${it.ip})` : null, it.recommended ? "• recommended" : null].filter(Boolean).join(" ");
    opt.value = JSON.stringify({ name: it.name, ip: it.ip || null });
    opt.textContent = label;
    if (it.recommended) opt.selected = true;
    sel.appendChild(opt);
  });
  if (sel.options.length && sel.selectedIndex < 0) sel.selectedIndex = 0;
}
async function fetchSessions() {
  const res = await fetch("/sessions");
  const list = await res.json();
  const sel = $("sessionSelect");
  const keepLive = '<option value="">Live</option>';
  sel.innerHTML = keepLive + list.map(s => `<option value="${s.id}">${s.name} (${s.count})</option>`).join("");
  if (currentSession && ![...sel.options].some(o => o.value === currentSession)) currentSession = "";
  sel.value = currentSession;
}
fetchInterfaces(); fetchSessions();

/* Filters */
function getProtocolFilters() { return ["TCP","UDP","ICMP","OTHER"].filter(p => $(`proto${p}`).checked); }
function filterPackets(list) {
  const allowed = new Set(getProtocolFilters());
  const ip = $("searchIp").value.trim();
  return list.filter(p => allowed.has(p.proto) && (!ip || (`${p.src||""} ${p.dst||""}`).includes(ip)));
}

/* Rendering */
function renderPackets() {
  const tbody = $("packetTable");
  const filtered = filterPackets(packets);
  const rows = filtered.slice(-500).reverse().map(p => {
    const ts = new Date(p.ts * 1000).toLocaleTimeString();
    const badgeClass = p.proto === "TCP" ? "primary" : p.proto === "UDP" ? "success" : p.proto === "ICMP" ? "warning" : "secondary";
    return `<tr><td>${ts}</td><td>${p.src ?? ""}</td><td>${p.dst ?? ""}</td><td><span class="badge text-bg-${badgeClass}">${p.proto}</span></td><td>${p.len}</td></tr>`;
  }).join("");
  tbody.innerHTML = rows;
  $("emptyState").classList.toggle("d-none", filtered.length > 0);
}
function renderTalkers() {
  const body = $("talkersTable");
  if (!body) return;
  const items = (stats.top_talkers || []).slice(0, 8);
  body.innerHTML = items.length
    ? items.map(([ip, count]) => `<tr><td>${ip || "(unknown)"}</td><td class="text-end">${count.toLocaleString()}</td></tr>`).join("")
    : `<tr><td colspan="2" class="text-center text-muted">No data</td></tr>`;
}
function renderStats() {
  $("statTotal").textContent = (stats.total_packets ?? 0).toLocaleString();
  $("statPps").textContent = (stats.packets_per_sec ?? 0).toFixed(2);

  ppsSeries.push(stats.packets_per_sec || 0); if (ppsSeries.length > 60) ppsSeries.shift();
  const cs = getComputedStyle(document.body);
  const grid = cs.getPropertyValue("--border").trim() || "#e5e7eb";
  const label = cs.getPropertyValue("--muted").trim() || "#6b7280";

  if (!ppsChart) {
    const ctx = document.getElementById("ppsChart");
    ppsChart = new Chart(ctx, {
      type: "line",
      data: { labels: Array.from({length: ppsSeries.length}, (_, i) => i + 1), datasets: [{ data: ppsSeries, tension: 0.3, pointRadius: 0 }] },
      options: { responsive: true, plugins: { legend: { display: false } }, scales: { x: { display: false, grid: { color: grid } }, y: { display: false, grid: { color: grid } } } }
    });
  } else {
    ppsChart.data.labels = Array.from({length: ppsSeries.length}, (_, i) => i + 1);
    ppsChart.data.datasets[0].data = ppsSeries;
    ppsChart.options.scales.x.grid.color = grid;
    ppsChart.options.scales.y.grid.color = grid;
    ppsChart.update();
  }

  const proto = stats.protocols || {};
  const labels = Object.keys(proto).length ? Object.keys(proto) : ["TCP", "UDP", "ICMP", "OTHER"];
  const values = labels.map(k => proto[k] || 0);
  if (!protocolChart) {
    const ctx = document.getElementById("protocolChart");
    protocolChart = new Chart(ctx, {
      type: "doughnut",
      data: { labels, datasets: [{ data: values }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "68%",
        plugins: { legend: { position: "bottom", labels: { color: label } } },
        layout: { padding: 6 }
      }
    });
  } else {
    protocolChart.data.labels = labels;
    protocolChart.data.datasets[0].data = values;
    protocolChart.options.plugins.legend.labels.color = label;
    protocolChart.update();
  }
}
function refreshChartTheme() {
  if (protocolChart || ppsChart) renderStats();
}

/* Export CSV */
function exportCSV() {
  const rows = [["time","src","dst","proto","len"]];
  const visible = filterPackets(packets);
  for (const p of visible) rows.push([new Date(p.ts*1000).toISOString(), p.src||"", p.dst||"", p.proto||"", String(p.len||0)]);
  const encode = (v) => `"${String(v).replace(/"/g,'""')}"`;
  const csv = rows.map(r => r.map(encode).join(",")).join("\r\n");
  const blob = new Blob(["\ufeff", csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `packets-${new Date().toISOString().replace(/[:.]/g,"-")}.csv`;
  document.body.appendChild(a);
  a.click();
  setTimeout(()=>{ document.body.removeChild(a); URL.revokeObjectURL(url); },0);
}

/* Live controls */
async function startCapture() {
  stopPolling();
  const sel = $("iface");
  if (!sel.value) { alert("Select a network interface"); return; }
  const chosen = JSON.parse(sel.value);
  const bpf = $("bpf").value || null;
  const res = await fetch("/start", { method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ interface: chosen.name, ip: chosen.ip, filter: bpf }) });
  const out = await res.json();
  if (!res.ok || out.error) { alert(out.error || "Failed to start capture"); return; }
  currentSession = ""; $("sessionSelect").value = "";
  if ($("autoRefresh").checked) startPolling();
}
async function stopCapture() { stopPolling(); await fetch("/stop", { method:"POST" }); }
$("probeBtn").addEventListener("click", async () => {
  const sel = $("iface"); if (!sel.value) { alert("Select an interface to probe"); return; }
  const chosen = JSON.parse(sel.value);
  const res = await fetch("/probe", { method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ interface: chosen.name, ip: chosen.ip }) });
  const out = await res.json();
  if (out.ok) alert(`Probe OK on ${out.interface}${out.ip ? " ("+out.ip+")" : ""}`);
  else alert(`Probe failed on ${out.interface || "(unknown)"}: ${out.error || "unknown error"}\nTip: Windows needs Npcap and Admin terminal.`);
});

/* Upload */
$("uploadBtn").addEventListener("click", async () => {
  const f = $("pcapFile").files[0];
  if (!f) { alert("Choose a PCAP/PCAPNG file"); return; }
  const fd = new FormData(); fd.append("pcap", f);
  const res = await fetch("/upload", { method:"POST", body: fd });
  const out = await res.json();
  if (!res.ok || out.error || !out.ok) { alert(out.error || "Upload failed"); return; }
  await fetchSessions();
  currentSession = out.session.id; $("sessionSelect").value = currentSession;
  if ($("autoRefresh").checked) { stopPolling(); startPolling(); }
});

/* Session switch */
$("sessionSelect").addEventListener("change", () => {
  currentSession = $("sessionSelect").value || "";
  stopPolling(); if ($("autoRefresh").checked) startPolling();
});

/* Clear */
function clearData() {
  packets = []; stats = { total_packets: 0, packets_per_sec: 0, protocols: {}, alerts: [], top_talkers: [] };
  renderPackets(); renderTalkers(); renderStats();
}

/* Polling */
function startPolling() {
  if (pollTimer) return;
  pollTimer = setInterval(async () => {
    const q = currentSession ? `?session=${encodeURIComponent(currentSession)}` : "";
    const [dRes, sRes] = await Promise.all([fetch("/data"+q), fetch("/stats"+q)]);
    packets = await dRes.json(); stats = await sRes.json();
    renderPackets(); renderTalkers(); renderStats();
  }, 1000);
}
function stopPolling() { if (!pollTimer) return; clearInterval(pollTimer); pollTimer = null; }

/* Events */
document.querySelectorAll(".proto").forEach(el => el.addEventListener("change", renderPackets));
$("searchIp").addEventListener("input", renderPackets);
$("startBtn").addEventListener("click", startCapture);
$("stopBtn").addEventListener("click", stopCapture);
$("clearBtn").addEventListener("click", clearData);
$("exportBtn").addEventListener("click", exportCSV);
$("autoRefresh").addEventListener("change", (e) => { if (e.target.checked) startPolling(); else stopPolling(); });

/* Init */
renderPackets(); renderTalkers(); renderStats();
if ($("autoRefresh").checked) startPolling();

/* Auto theme */
if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) $("themeBtn").click();