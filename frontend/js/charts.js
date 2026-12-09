/* Pure SVG SOC Charts — Mockup Layout + Exact 8-Swatch Palette */
window.AntiQCharts = (() => {
  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function sparklineSvg(points, color, id) {
    const pts = points && points.length ? points : [24, 21, 23, 18, 19, 14, 15, 9, 11, 5];
    const w = 92;
    const h = 32;
    const step = w / Math.max(1, pts.length - 1);
    const coords = pts.map((y, i) => [Number((i * step).toFixed(1)), y]);
    const lineD = coords.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]} ${p[1]}`).join(" ");
    const areaD = `${lineD} L${w} ${h} L0 ${h} Z`;
    return `
      <svg class="kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="sp-${esc(id)}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${color}" stop-opacity="0.32" />
            <stop offset="100%" stop-color="${color}" stop-opacity="0.0" />
          </linearGradient>
        </defs>
        <path d="${areaD}" fill="url(#sp-${esc(id)})" />
        <path d="${lineD}" fill="none" stroke="${color}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
    `;
  }

  function readinessGauge(score, coverage) {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const r = 64;
    const circ = 2 * Math.PI * r;
    const dash = (clamped / 100) * circ;
    return `
      <div style="display:flex;align-items:center;justify-content:center;flex-shrink:0;">
        <svg width="166" height="166" viewBox="0 0 166 166" aria-label="Quantum Readiness Gauge">
          <defs>
            <linearGradient id="antiq-readiness-grad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#28B99A" />
              <stop offset="100%" stop-color="#36B8C8" />
            </linearGradient>
          </defs>
          <circle cx="83" cy="83" r="${r}" fill="none" stroke="#142332" stroke-width="12" />
          <circle cx="83" cy="83" r="${r}" fill="none" stroke="url(#antiq-readiness-grad)" stroke-width="12"
            stroke-linecap="round" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
            transform="rotate(-90 83 83)" />
          <text x="83" y="79" text-anchor="middle" fill="#E8EEF4" font-size="29" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${clamped.toFixed(1)}</text>
          <text x="83" y="99" text-anchor="middle" fill="#94A3B8" font-size="10.5" font-family="Inter, sans-serif" letter-spacing="0.5">/ 100 SCORE</text>
          <text x="83" y="117" text-anchor="middle" fill="#28B99A" font-size="10.5" font-family="'JetBrains Mono', ui-monospace, monospace">Cov ${Number(coverage || 0).toFixed(0)}%</text>
        </svg>
      </div>
    `;
  }

  function riskDonutChart(dist) {
    const segments = [
      { key: "critical", label: "Critical (>= 80)", color: "#E05260" },
      { key: "high", label: "High (60-79)", color: "#E9A23B" },
      { key: "medium", label: "Medium (40-59)", color: "#D4A94A" },
      { key: "low", label: "Low (20-39)", color: "#36B8C8" },
      { key: "informational", label: "Informational (< 20)", color: "#94A3B8" },
    ];
    const total = segments.reduce((acc, s) => acc + (Number(dist[s.key]) || 0), 0);
    const denom = total || 1;
    const r = 52;
    const circ = 2 * Math.PI * r;
    let offset = 0;

    const arcs = segments
      .filter((s) => (Number(dist[s.key]) || 0) > 0)
      .map((s) => {
        const val = Number(dist[s.key]) || 0;
        const len = (val / denom) * circ;
        const dashOffset = -offset;
        offset += len;
        return `<circle cx="72" cy="72" r="${r}" fill="none" stroke="${s.color}" stroke-width="18"
          stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}"
          stroke-dashoffset="${dashOffset.toFixed(2)}"
          transform="rotate(-90 72 72)" />`;
      })
      .join("");

    const legend = segments
      .map((s) => {
        const cnt = Number(dist[s.key]) || 0;
        const pct = total ? Math.round((cnt / total) * 100) : 0;
        return `
          <div class="legend-row">
            <span class="legend-left"><span class="legend-dot" style="background:${s.color};"></span>${esc(s.label)}</span>
            <span class="legend-right"><span class="legend-count">${cnt}</span><span class="legend-pct">${pct}%</span></span>
          </div>
        `;
      })
      .join("");

    return `
      <div class="donut-layout">
        <svg width="144" height="144" viewBox="0 0 144 144" aria-label="Open Findings Risk Donut" style="flex-shrink:0;">
          <circle cx="72" cy="72" r="${r}" fill="none" stroke="#142332" stroke-width="18" />
          ${arcs}
          <text x="72" y="70" text-anchor="middle" fill="#E8EEF4" font-size="22" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${total}</text>
          <text x="72" y="88" text-anchor="middle" fill="#94A3B8" font-size="11" font-family="Inter, sans-serif">Total</text>
        </svg>
        <div class="donut-legend">${legend}</div>
      </div>
    `;
  }

  function horizontalBars(items, unit = "", colorFn = null) {
    if (!items || !items.length) return `<p class="muted">No data recorded yet.</p>`;
    const maxVal = Math.max(...items.map((i) => Number(i.value) || 0), 0.0001);
    return items
      .map((item) => {
        const val = Number(item.value) || 0;
        const pct = val > 0 ? Math.max(2, (val / maxVal) * 100) : 0;
        const col = colorFn ? colorFn(item) : "linear-gradient(90deg, #36B8C8, #28B99A)";
        return `
          <div class="factor-row">
            <div class="factor-head">
              <span>${esc(item.label)}</span>
              <span class="mono" style="color:var(--text-0)">${val.toFixed(item.decimals ?? 2)} ${esc(unit)}</span>
            </div>
            <div class="bar-track">
              <div style="width:${pct.toFixed(1)}%;height:100%;background:${col};border-radius:999px;"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function riskDistributionBars(dist) {
    return riskDonutChart(dist);
  }

  return { esc, sparklineSvg, readinessGauge, riskDonutChart, horizontalBars, riskDistributionBars };
})();
