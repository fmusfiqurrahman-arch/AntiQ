/* Pure SVG SOC Charts & Graphs — Pixel-Exact Screenshot Palette (#6EB6C5, #68B69C, #C75C63, #D8A451, #99A3B6) */
window.AntiQCharts = (() => {
  const PALETTE = {
    bg: "#0A0F17",
    surface: "#141C28",
    track: "#1B2534",
    grid: "#232F40",
    cyan: "#6EB6C5",
    teal: "#68B69C",
    critical: "#C75C63",
    warning: "#D8A451",
    medium: "#C59B5F",
    muted: "#99A3B6",
    text: "#EAEEF3",
  };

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
            <stop offset="0%" stop-color="${color}" stop-opacity="0.28" />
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
        <svg width="164" height="164" viewBox="0 0 166 166" aria-label="Quantum Readiness Gauge">
          <defs>
            <linearGradient id="antiq-readiness-grad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="${PALETTE.teal}" />
              <stop offset="100%" stop-color="${PALETTE.cyan}" />
            </linearGradient>
          </defs>
          <circle cx="83" cy="83" r="${r}" fill="none" stroke="${PALETTE.track}" stroke-width="12" />
          <circle cx="83" cy="83" r="${r}" fill="none" stroke="url(#antiq-readiness-grad)" stroke-width="12"
            stroke-linecap="round" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
            transform="rotate(-90 83 83)" />
          <text x="83" y="79" text-anchor="middle" fill="${PALETTE.text}" font-size="29" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${clamped.toFixed(1)}</text>
          <text x="83" y="99" text-anchor="middle" fill="${PALETTE.muted}" font-size="10.5" font-family="Inter, sans-serif" letter-spacing="0.5">/ 100 SCORE</text>
          <text x="83" y="117" text-anchor="middle" fill="${PALETTE.teal}" font-size="10.5" font-family="'JetBrains Mono', ui-monospace, monospace">Cov ${Number(coverage || 0).toFixed(0)}%</text>
        </svg>
      </div>
    `;
  }

  function riskDonutChart(dist) {
    const segments = [
      { key: "critical", label: "Critical (>= 80)", color: PALETTE.critical },
      { key: "high", label: "High (60-79)", color: PALETTE.warning },
      { key: "medium", label: "Medium (40-59)", color: PALETTE.medium },
      { key: "low", label: "Low (20-39)", color: PALETTE.cyan },
      { key: "informational", label: "Informational (< 20)", color: PALETTE.muted },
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
          <circle cx="72" cy="72" r="${r}" fill="none" stroke="${PALETTE.track}" stroke-width="18" />
          ${arcs}
          <text x="72" y="70" text-anchor="middle" fill="${PALETTE.text}" font-size="22" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${total}</text>
          <text x="72" y="88" text-anchor="middle" fill="${PALETTE.muted}" font-size="11" font-family="Inter, sans-serif">Total</text>
        </svg>
        <div class="donut-legend">${legend}</div>
      </div>
    `;
  }

  function compactDonut(items, centerLabel = "Assets") {
    const total = items.reduce((a, b) => a + (Number(b.value) || 0), 0);
    const denom = total || 1;
    const r = 42;
    const circ = 2 * Math.PI * r;
    let offset = 0;

    const arcs = items
      .filter((it) => (Number(it.value) || 0) > 0)
      .map((it) => {
        const len = ((Number(it.value) || 0) / denom) * circ;
        const dashOffset = -offset;
        offset += len;
        return `<circle cx="58" cy="58" r="${r}" fill="none" stroke="${it.color}" stroke-width="14"
          stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}"
          stroke-dashoffset="${dashOffset.toFixed(2)}"
          transform="rotate(-90 58 58)" />`;
      })
      .join("");

    const legend = items
      .map((it) => {
        const val = Number(it.value) || 0;
        const pct = total ? Math.round((val / total) * 100) : 0;
        return `
          <div class="legend-row">
            <span class="legend-left"><span class="legend-dot" style="background:${it.color};"></span>${esc(it.label)}</span>
            <span class="legend-right"><span class="legend-count">${val}</span><span class="legend-pct">${pct}%</span></span>
          </div>
        `;
      })
      .join("");

    return `
      <div class="donut-layout" style="gap:16px;">
        <svg width="116" height="116" viewBox="0 0 116 116" style="flex-shrink:0;">
          <circle cx="58" cy="58" r="${r}" fill="none" stroke="${PALETTE.track}" stroke-width="14" />
          ${arcs}
          <text x="58" y="56" text-anchor="middle" fill="${PALETTE.text}" font-size="18" font-weight="600" font-family="'JetBrains Mono', ui-monospace, monospace">${total}</text>
          <text x="58" y="71" text-anchor="middle" fill="${PALETTE.muted}" font-size="10" font-family="Inter, sans-serif">${esc(centerLabel)}</text>
        </svg>
        <div class="donut-legend" style="min-width:140px;">${legend}</div>
      </div>
    `;
  }

  /* Crisp Vertical Column Bar Graph with Y-axis Gridlines & Data Labels */
  function verticalBarChart(items, opts = {}) {
    if (!items || !items.length) return `<p class="muted">No data available.</p>`;
    const width = opts.width || 560;
    const height = opts.height || 205;
    const padL = 34;
    const padR = 14;
    const padT = 22;
    const padB = 46;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    const maxY = opts.maxY || Math.max(...items.map((i) => Number(i.value) || 0), 1);
    const ticks = opts.ticks || [0, Math.round(maxY * 0.25), Math.round(maxY * 0.5), Math.round(maxY * 0.75), Math.round(maxY)];
    const unit = opts.unit || "";

    const gridHtml = ticks
      .map((t) => {
        const y = padT + plotH - (t / maxY) * plotH;
        return `
          <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}" stroke="${PALETTE.grid}" stroke-dasharray="${t === 0 ? "" : "3 3"}" stroke-width="1" />
          <text x="${padL - 6}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" fill="${PALETTE.muted}" font-size="9.5" font-family="'JetBrains Mono', monospace">${t}</text>
        `;
      })
      .join("");

    const colSlot = plotW / items.length;
    const barW = Math.min(34, Math.max(12, colSlot * 0.56));

    const barsHtml = items
      .map((it, idx) => {
        const val = Number(it.value) || 0;
        const barH = Math.max(2, (val / maxY) * plotH);
        const x = padL + idx * colSlot + (colSlot - barW) / 2;
        const y = padT + plotH - barH;
        const col = it.color || PALETTE.cyan;
        const maxChars = items.length >= 8 ? 9 : 12;
        const shortLbl = String(it.label || "").length > maxChars ? String(it.label).slice(0, maxChars - 1) + "…" : String(it.label || "");
        const valStr = opts.decimals !== undefined ? val.toFixed(opts.decimals) : (Number.isInteger(val) ? String(val) : val.toFixed(1));
        return `
          <g>
            <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${barH.toFixed(1)}" rx="3" fill="${col}" fill-opacity="0.88" />
            <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" text-anchor="middle" fill="${PALETTE.text}" font-size="9.5" font-family="'JetBrains Mono', monospace">${valStr}${esc(unit)}</text>
            <text x="${(x + barW / 2).toFixed(1)}" y="${(padT + plotH + 14).toFixed(1)}" text-anchor="middle" fill="${PALETTE.muted}" font-size="9.5" font-family="'JetBrains Mono', monospace">${esc(shortLbl)}</text>
            ${it.sub ? `<text x="${(x + barW / 2).toFixed(1)}" y="${(padT + plotH + 27).toFixed(1)}" text-anchor="middle" fill="#6D7A8E" font-size="8.5" font-family="Inter, sans-serif">${esc(it.sub)}</text>` : ""}
          </g>
        `;
      })
      .join("");

    return `
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;" role="img" aria-label="${esc(opts.ariaLabel || "Bar chart")}">
        ${gridHtml}
        ${barsHtml}
      </svg>
    `;
  }

  /* Smooth Area + Line Chart with Gridlines & Data Nodes */
  function areaLineChart(seriesList, labels, opts = {}) {
    if (!seriesList || !seriesList.length || !labels || !labels.length) return `<p class="muted">No trend data.</p>`;
    const width = opts.width || 540;
    const height = opts.height || 185;
    const padL = 32;
    const padR = 16;
    const padT = 18;
    const padB = 30;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    const maxY = opts.maxY || 100;
    const ticks = [0, 25, 50, 75, 100];

    const gridHtml = ticks
      .map((t) => {
        const y = padT + plotH - (t / maxY) * plotH;
        return `
          <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}" stroke="${PALETTE.grid}" stroke-dasharray="${t === 0 ? "" : "3 3"}" stroke-width="1" />
          <text x="${padL - 6}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" fill="${PALETTE.muted}" font-size="9.5" font-family="'JetBrains Mono', monospace">${t}</text>
        `;
      })
      .join("");

    const step = labels.length > 1 ? plotW / (labels.length - 1) : plotW;
    const xLabelsHtml = labels
      .map((lbl, i) => {
        const x = padL + i * step;
        return `<text x="${x.toFixed(1)}" y="${(padT + plotH + 17).toFixed(1)}" text-anchor="middle" fill="${PALETTE.muted}" font-size="9.5" font-family="'JetBrains Mono', monospace">${esc(lbl)}</text>`;
      })
      .join("");

    const defsHtml = seriesList
      .map((s, idx) => `
        <linearGradient id="alc-${idx}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${s.color}" stop-opacity="0.22" />
          <stop offset="100%" stop-color="${s.color}" stop-opacity="0.0" />
        </linearGradient>
      `)
      .join("");

    const seriesHtml = seriesList
      .map((s, idx) => {
        const pts = s.values.map((v, i) => [
          padL + i * step,
          padT + plotH - (Math.max(0, Math.min(maxY, Number(v) || 0)) / maxY) * plotH,
        ]);
        const lineD = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
        const areaD = `${lineD} L${pts[pts.length - 1][0].toFixed(1)} ${(padT + plotH).toFixed(1)} L${pts[0][0].toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
        const dots = pts
          .map((p) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3.2" fill="${PALETTE.surface}" stroke="${s.color}" stroke-width="1.8" />`)
          .join("");
        return `<path d="${areaD}" fill="url(#alc-${idx})" /><path d="${lineD}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />${dots}`;
      })
      .join("");

    return `
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
        <defs>${defsHtml}</defs>
        ${gridHtml}
        ${seriesHtml}
        ${xLabelsHtml}
      </svg>
    `;
  }

  function horizontalBars(items, unit = "", colorFn = null) {
    if (!items || !items.length) return `<p class="muted">No data recorded yet.</p>`;
    const maxVal = Math.max(...items.map((i) => Number(i.value) || 0), 0.0001);
    return items
      .map((item) => {
        const val = Number(item.value) || 0;
        const pct = val > 0 ? Math.max(2, (val / maxVal) * 100) : 0;
        const col = colorFn ? colorFn(item) : `linear-gradient(90deg, ${PALETTE.cyan}, ${PALETTE.teal})`;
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

  return {
    PALETTE,
    esc,
    sparklineSvg,
    readinessGauge,
    riskDonutChart,
    compactDonut,
    verticalBarChart,
    areaLineChart,
    horizontalBars,
    riskDistributionBars,
  };
})();
