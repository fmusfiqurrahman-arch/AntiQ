/* Pure SVG SOC Charts — Zero external CDN dependencies, CSP-safe */
window.AntiQCharts = (() => {
  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function readinessGauge(score, coverage) {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const r = 64;
    const circ = 2 * Math.PI * r;
    const dash = (clamped / 100) * circ;
    const color = clamped >= 70 ? "#10b981" : clamped >= 40 ? "#f59e0b" : "#ef4444";
    return `
      <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
        <svg width="160" height="160" viewBox="0 0 160 160" aria-label="Quantum Readiness Gauge">
          <circle cx="80" cy="80" r="${r}" fill="none" stroke="#1b2742" stroke-width="14" />
          <circle cx="80" cy="80" r="${r}" fill="none" stroke="${color}" stroke-width="14"
            stroke-linecap="round" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
            transform="rotate(-90 80 80)" />
          <text x="80" y="76" text-anchor="middle" fill="#f1f5f9" font-size="28" font-weight="700" font-family="monospace">${clamped.toFixed(1)}</text>
          <text x="80" y="96" text-anchor="middle" fill="#8ea1bd" font-size="11">/ 100 SCORE</text>
          <text x="80" y="114" text-anchor="middle" fill="#22d3ee" font-size="10.5">Cov: ${Number(coverage || 0).toFixed(0)}%</text>
        </svg>
      </div>
    `;
  }

  function horizontalBars(items, unit = "", colorFn = null) {
    if (!items || !items.length) return `<p class="muted">No data recorded yet.</p>`;
    const maxVal = Math.max(...items.map((i) => Number(i.value) || 0), 0.0001);
    return items
      .map((item) => {
        const val = Number(item.value) || 0;
        const pct = Math.max(2, (val / maxVal) * 100);
        const col = colorFn ? colorFn(item) : "#22d3ee";
        return `
          <div class="factor-row">
            <div class="factor-head">
              <span>${esc(item.label)}</span>
              <span class="mono">${val.toFixed(item.decimals ?? 2)} ${esc(unit)}</span>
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
    const order = [
      { key: "critical", label: "Critical (>= 80)", color: "#ef4444" },
      { key: "high", label: "High (60-79)", color: "#f97316" },
      { key: "medium", label: "Medium (40-59)", color: "#f59e0b" },
      { key: "low", label: "Low (20-39)", color: "#3b82f6" },
      { key: "informational", label: "Informational (< 20)", color: "#64748b" },
    ];
    const total = order.reduce((acc, o) => acc + (dist[o.key] || 0), 0) || 1;
    return order
      .map((o) => {
        const cnt = dist[o.key] || 0;
        const pct = (cnt / total) * 100;
        return `
          <div class="factor-row">
            <div class="factor-head">
              <span>${o.label}</span>
              <span class="mono">${cnt} (${pct.toFixed(0)}%)</span>
            </div>
            <div class="bar-track">
              <div style="width:${cnt ? Math.max(3, pct) : 0}%;height:100%;background:${o.color};border-radius:999px;"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  return { esc, readinessGauge, horizontalBars, riskDistributionBars };
})();
