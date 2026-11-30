/* Biểu đồ Admin Dashboard (Chart.js) + tự làm mới số liệu mỗi 30 giây. */
(function () {
  "use strict";
  var dataEl = document.getElementById("dashboard-data");
  if (!dataEl) { return; }
  var data = JSON.parse(dataEl.textContent);
  var statsUrl = dataEl.getAttribute("data-url");

  if (typeof window.Chart === "undefined") {
    // Không tải được Chart.js (máy lab không có Internet) -> hiển thị thông báo thay biểu đồ
    document.querySelectorAll(".chart-box").forEach(function (box) { box.classList.add("no-chart"); });
    return;
  }

  var C = {
    primary: "#3b82f6", success: "#22c55e", danger: "#ef4444", warning: "#f59e0b",
    critical: "#ff2d55", info: "#38bdf8", purple: "#a78bfa", grid: "rgba(127,147,191,.12)", text: "#9fb0d6"
  };
  Chart.defaults.color = C.text;
  Chart.defaults.borderColor = C.grid;
  Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
  Chart.defaults.plugins.legend.labels.boxWidth = 12;
  Chart.defaults.maintainAspectRatio = false;

  function ctx(id) { var el = document.getElementById(id); return el ? el.getContext("2d") : null; }
  var charts = {};

  charts.timeline = new Chart(ctx("chart-timeline"), {
    type: "line",
    data: {
      labels: data.timeline.labels,
      datasets: [
        { label: "Thành công", data: data.timeline.success, borderColor: C.success, backgroundColor: "rgba(34,197,94,.12)", fill: true, tension: .35, pointRadius: 2 },
        { label: "Thất bại", data: data.timeline.failed, borderColor: C.danger, backgroundColor: "rgba(239,68,68,.12)", fill: true, tension: .35, pointRadius: 2 },
        { label: "Bị chặn", data: data.timeline.blocked, borderColor: C.warning, backgroundColor: "rgba(245,158,11,.08)", fill: true, tension: .35, pointRadius: 2 }
      ]
    },
    options: { interaction: { mode: "index", intersect: false }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
  });

  charts.ratio = new Chart(ctx("chart-ratio"), {
    type: "doughnut",
    data: { labels: data.success_vs_failed.labels, datasets: [{ data: data.success_vs_failed.values, backgroundColor: [C.success, C.danger, C.warning], borderWidth: 0 }] },
    options: { cutout: "68%", plugins: { legend: { position: "bottom" } } }
  });

  charts.detections = new Chart(ctx("chart-detections"), {
    type: "bar",
    data: { labels: data.detections.labels, datasets: [{ label: "Số sự kiện", data: data.detections.values, backgroundColor: [C.critical, C.danger, C.purple, C.warning, C.info, C.primary, "#14b8a6", "#f97316"], borderRadius: 6 }] },
    options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { autoSkip: false, maxRotation: 50, minRotation: 30 } } } }
  });

  charts.topIps = new Chart(ctx("chart-top-ips"), {
    type: "bar",
    data: { labels: data.top_ips.labels, datasets: [{ label: "Lần thất bại / bị chặn", data: data.top_ips.values, backgroundColor: C.danger, borderRadius: 6 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } }
  });

  charts.attacks = new Chart(ctx("chart-attacks"), {
    type: "bar",
    data: {
      labels: data.attacks_by_date.labels,
      datasets: [
        { label: "HIGH", data: data.attacks_by_date.high, backgroundColor: C.danger, borderRadius: 4 },
        { label: "CRITICAL", data: data.attacks_by_date.critical, backgroundColor: C.critical, borderRadius: 4 }
      ]
    },
    options: { scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } }
  });

  function update(fresh) {
    charts.timeline.data.labels = fresh.timeline.labels;
    charts.timeline.data.datasets[0].data = fresh.timeline.success;
    charts.timeline.data.datasets[1].data = fresh.timeline.failed;
    charts.timeline.data.datasets[2].data = fresh.timeline.blocked;
    charts.ratio.data.datasets[0].data = fresh.success_vs_failed.values;
    charts.detections.data.datasets[0].data = fresh.detections.values;
    charts.topIps.data.labels = fresh.top_ips.labels;
    charts.topIps.data.datasets[0].data = fresh.top_ips.values;
    charts.attacks.data.labels = fresh.attacks_by_date.labels;
    charts.attacks.data.datasets[0].data = fresh.attacks_by_date.high;
    charts.attacks.data.datasets[1].data = fresh.attacks_by_date.critical;
    Object.keys(charts).forEach(function (key) { charts[key].update("none"); });
    Object.keys(fresh.kpis).forEach(function (key) {
      var el = document.querySelector('[data-kpi="' + key + '"]');
      if (el) { el.textContent = fresh.kpis[key]; }
    });
    var stamp = document.getElementById("generated-at");
    if (stamp) { stamp.textContent = fresh.generated_at; }
  }

  setInterval(function () {
    fetch(statsUrl, { headers: { "Accept": "application/json" }, credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (fresh) { if (fresh) { update(fresh); } })
      .catch(function () {});
  }, 30000);
})();
