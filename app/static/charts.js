// Gráficos del informe. Los datos llegan como JSON en <script id="chart-data">.
(function () {
  const el = document.getElementById("chart-data");
  if (!el || typeof Chart === "undefined") return;
  const data = JSON.parse(el.textContent);

  const css = getComputedStyle(document.documentElement);
  const text = css.getPropertyValue("--muted").trim() || "#667";
  const grid = css.getPropertyValue("--border").trim() || "#ddd";
  const accent = css.getPropertyValue("--accent").trim() || "#2563eb";
  const peak = css.getPropertyValue("--sev-alta").trim() || "#dc2626";
  const palette = ["#2563eb", "#0d9488", "#d97706", "#7c3aed", "#db2777", "#65a30d", "#0891b2", "#64748b"];

  Chart.defaults.animation = false; // render inmediato: sin saltos ni capturas a medio dibujar
  Chart.defaults.color = text;
  Chart.defaults.font.family = css.getPropertyValue("--font").trim() || "system-ui, sans-serif";

  const protoCanvas = document.getElementById("protocolChart");
  if (protoCanvas && data.protocols.labels.length) {
    new Chart(protoCanvas, {
      type: "doughnut",
      data: {
        labels: data.protocols.labels,
        datasets: [{ data: data.protocols.packets, backgroundColor: palette, borderWidth: 0 }],
      },
      options: {
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "right" },
          tooltip: { callbacks: { label: (c) => ` ${c.label}: ${c.parsed.toLocaleString("es")} paquetes` } },
        },
        cutout: "62%",
      },
    });
  }

  const trafficCanvas = document.getElementById("trafficChart");
  if (trafficCanvas && data.traffic.labels.length) {
    const peaks = new Set(data.traffic.peak_labels);
    new Chart(trafficCanvas, {
      type: "bar",
      data: {
        labels: data.traffic.labels,
        datasets: [
          {
            label: "Bytes",
            data: data.traffic.bytes,
            backgroundColor: data.traffic.labels.map((l) => (peaks.has(l) ? peak : accent)),
            borderRadius: 2,
          },
        ],
      },
      options: {
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `Segundo ${items[0].label}`,
              label: (c) => ` ${c.parsed.y.toLocaleString("es")} bytes`,
            },
          },
        },
        scales: {
          x: { title: { display: true, text: "segundos desde el inicio" }, grid: { display: false }, ticks: { maxTicksLimit: 12 } },
          y: { title: { display: true, text: "bytes" }, grid: { color: grid }, beginAtZero: true },
        },
      },
    });
  }
})();
