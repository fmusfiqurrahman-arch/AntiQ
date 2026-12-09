/* Pure SVG SOC Charts — Restrained Dark Research Lab Palette */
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
    const r = 62;
    const circ = 2 * Math.PI * r;
    const dash = (clamped / 100) * circ;
    const color = clamped >= 70 ? "#28B99A" : clamped >= 40 ? "#E9A23B" : "#E05260";
    return `
      <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
        <svg width="154" height="154" viewBox="0 0 160 160" aria-label="Quantum Readiness Gauge">
          <circle cx="80" cy="80" r="${r}" fill="none" stroke="#182738" stroke-width="11" />
          <circle cx="80" cy="80" r="${r}" fill="none" stroke="${color}" stroke-width="11"
            stroke-linecap="round" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
            transform="rotate(-90 80 80)" />
          <text x="80" y="76" text-anchor="middle" fill="#E8EEF4" font-size="27" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${clamped.toFixed(1)}</text>
          <text x="80" y="95" text-anchor="middle" fill="#94A3B8" font-size="10.5" font-family="Inter, sans-serif" letter-spacing="0.6">/ 100 SCORE</text>
          <text x="80" y="113" text-anchor="middle" fill="#36B8C8" font-size="10.5" font-family="'JetBrains Mono', ui-monospace, monospace">Cov: ${Number(coverage || 0).toFixed(0)}%</text>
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
        const pct = val > 0 ? Math.max(2, (val / maxVal) * 100) : 0;
        const col = colorFn ? colorFn(item) : "#36B8C8";
        return `
          <div class="factor-row">
            <div class="factor-head">
              <span>${esc(item.label)}</span>
              <span class="mono" style="color:var(--text-0)">${val.toFixed(item.decimals ?? 2)} ${esc(unit)}</span>
            </div>
            <div class="bar-track">
              <div style="width:${pct.toFixed(1)}%;height:100%;background:${col};border-radius:3px;"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function riskDistributionBars(dist) {
    const order = [
      { key: "critical", label: "Critical (>= 80)", color: "#E05260" },
      { key: "high", label: "High (60-79)", color: "#E9A23B" },
      { key: "medium", label: "Medium (40-59)", color: "#C99A49" },
      { key: "low", label: "Low (20-39)", color: "#5B8EC9" },
      { key: "informational", label: "Informational (< 20)", color: "#64748B" },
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
              <span class="mono" style="color:var(--text-0)">${cnt} <span class="muted">(${pct.toFixed(0)}%)</span></span>
            </div>
            <div class="bar-track">
              <div style="width:${cnt ? Math.max(3, pct) : 0}%;height:100%;background:${o.color};border-radius:3px;"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  return { esc, readinessGauge, horizontalBars, riskDistributionBars };
})();
