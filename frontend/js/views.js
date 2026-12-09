/* AntiQ SOC Dashboard Views — Strict CSP (zero inline JS handlers), Observed/Inferred discipline */
window.AntiQViews = (() => {
  const api = window.AntiQApi;
  const charts = window.AntiQCharts;
  const esc = charts.esc;

  function riskBadge(cls) {
    const c = (cls || "informational").toLowerCase();
    return `<span class="badge badge-${esc(c)}">${esc(c.toUpperCase())}</span>`;
  }

  function evBadge(ev) {
    const e = (ev || "observed").toLowerCase();
    return `<span class="badge badge-${e === "observed" ? "observed" : "inferred"}">${e.toUpperCase()}</span>`;
  }

  function provenanceBadge(isDemo, evidenceType = "observed") {
    if (isDemo) {
      return `<span class="badge badge-demo" title="Seeded demonstration record — not a live wire scan">DEMO</span>`;
    }
    return evBadge(evidenceType);
  }

  function kexBadge(cls, grp) {
    const c = (cls || "unknown").toLowerCase();
    const style = c === "hybrid" || c === "pqc" ? "badge-emerald" : c === "classical" ? "badge-high" : "badge-informational";
    return `<span class="badge ${style} mono">${esc(grp || cls || "unknown")}</span>`;
  }

  function factorBarsHtml(factors) {
    if (!factors || !factors.length) return `<p class="muted">No factor breakdown.</p>`;
    return factors
      .map((f) => {
        const pct = Math.min(100, (Number(f.contribution) / Math.max(1, Number(f.weight))) * 100);
        const cls = pct >= 80 ? "danger" : pct <= 30 ? "emerald" : "";
        return `
          <div class="factor-row">
            <div class="factor-head">
              <span>${esc(f.name.replace(/_/g, " "))} <span class="muted">(input ${f.input} × w=${f.weight})</span></span>
              <span class="mono">${Number(f.contribution).toFixed(1)} / ${f.weight}</span>
            </div>
            <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct.toFixed(1)}%"></div></div>
          </div>
        `;
      })
      .join("");
  }

  // -------------------------------------------------------------------------
  // 1. OVERVIEW & QUANTUM READINESS (FR-090, FR-093, FR-094)
  // -------------------------------------------------------------------------
  async function renderOverview(root, ctx) {
    const [data, assetsRes] = await Promise.all([
      api.get("/dashboard/overview"),
      api.get("/assets?page_size=50"),
    ]);
    const r = data.readiness;
    const c = data.counts;
    const mp = data.migration_progress;
    const totalMig = Object.values(mp).reduce((a, b) => a + b, 0) || 1;
    const doneMig = (mp.done || 0) + (mp.validated || 0);
    const migPct = Math.round((doneMig / totalMig) * 100);
    const P = charts.PALETTE;

    // Build real live Asset Risk Bar Graph items sorted by risk score desc
    const assetBars = (assetsRes.items || [])
      .slice()
      .sort((a, b) => (b.max_risk_score || 0) - (a.max_risk_score || 0))
      .slice(0, 9)
      .map((a) => {
        const s = Number(a.max_risk_score) || 0;
        const shortName = (a.hostname || a.ip_address).split(".")[0];
        const col = s >= 80 ? P.critical : s >= 60 ? P.warning : s >= 40 ? P.medium : P.teal;
        return { label: shortName, sub: a.key_exchange_class === "hybrid" ? "Hybrid" : (a.tls_version || ""), value: s, color: col };
      });

    // Build real Exposure Mix donut data from live assets
    const expCounts = { internet: 0, partner: 0, internal: 0 };
    (assetsRes.items || []).forEach((a) => {
      if (a.exposure in expCounts) expCounts[a.exposure] += 1;
    });

    // Build real Protocol Version Vertical Bar Chart data
    const protoBars = Object.entries(data.protocol_versions || {}).map(([ver, cnt]) => ({
      label: ver,
      value: cnt,
      color: ver === "TLSv1.3" ? P.cyan : ver === "TLSv1.2" ? P.warning : P.critical,
    }));

    const hybridCnt = (data.kex_classes.hybrid || 0) + (data.kex_classes.pqc || 0);
    const classicalCnt = data.kex_classes.classical || 0;
    const kexTot = hybridCnt + classicalCnt || 1;
    const hybridShare = Math.round((hybridCnt / kexTot) * 100);
    const classicalShare = 100 - hybridShare;

    function sevDotHtml(sev) {
      const s = (sev || "informational").toLowerCase();
      const label = s === "informational" ? "Info" : s.charAt(0).toUpperCase() + s.slice(1);
      return `<span class="sev-pill sev-${esc(s)}"><span class="sev-dot"></span>${esc(label)}</span>`;
    }

    // Real historical scan series for sparklines (Gap 5 — zero fabricated arrays)
    const histSeries = data.scan_history_series || [];
    function realSparkHtml(values, color, id, fallbackLabel) {
      if (values.length < 2) {
        return `<span class="badge badge-informational mono" title="Requires >= 2 completed scans for trend line">${esc(fallbackLabel)}</span>`;
      }
      const maxV = Math.max(...values, 1);
      const minV = Math.min(...values, 0);
      const span = Math.max(1, maxV - minV);
      // Map real numbers cleanly into SVG Y coordinates (26 bottom .. 5 top)
      const ys = values.map((v) => Math.round(26 - ((v - minV) / span) * 20));
      return charts.sparklineSvg(ys, color, id);
    }
    const prov = data.provenance_summary || { demo_assets: 0, live_observed_assets: c.total_assets, has_demo_data: false };

    root.innerHTML = `
      ${prov.has_demo_data ? `
        <div class="info-strip mb-2" style="margin-top:0;border-color:var(--amber-border);">
          <div class="info-strip-left">
            <span class="badge badge-demo">DEMO MODE</span>
            <span>Inventory currently includes <b>${prov.demo_assets} seeded demo asset(s)</b> and <b>${prov.live_observed_assets} live wire-observed asset(s)</b>. Every record is tagged <code>DEMO</code>, <code>OBSERVED</code>, or <code>INFERRED</code>.</span>
          </div>
          <button class="btn-link" data-goto="scanner" style="white-space:nowrap;">Run Live Scan &rarr;</button>
        </div>
      ` : ""}
      <div class="grid grid-4 mb-2">
        <div class="kpi-card">
          <div class="kpi-top">
            <svg class="kpi-icon" style="color:var(--cyan)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2l8.5 4.9v9.8L12 21.6l-8.5-4.9V6.9L12 2z"/><path d="M12 21.6V12M20.5 6.9L12 12 3.5 6.9"/></svg>
            <span class="kpi-label">Active CBOM Assets</span>
          </div>
          <div class="kpi-middle">
            <div class="kpi-value-group">
              <div class="kpi-value">${c.total_assets}</div>
              <span class="kpi-delta">${c.hybrid_ready_assets} PQC</span>
            </div>
            ${realSparkHtml(histSeries.map((h) => h.cumulative_observed), P.cyan, "assets", `${histSeries.length} scan${histSeries.length === 1 ? "" : "s"}`)}
          </div>
          <div class="kpi-sub">${prov.live_observed_assets} live observed · ${prov.demo_assets} demo · ${c.certificates} certs</div>
        </div>

        <div class="kpi-card kpi-critical">
          <div class="kpi-top">
            <svg class="kpi-icon" style="color:var(--red)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
            <span class="kpi-label">Open Critical / High</span>
          </div>
          <div class="kpi-middle">
            <div class="kpi-value-group">
              <div class="kpi-value" style="color:var(--red)">${c.open_critical} <span style="font-size:20px;color:var(--amber);">/ ${c.open_high}</span></div>
            </div>
            ${realSparkHtml(histSeries.map((h) => Math.max(0, h.results - h.hybrid_observed)), P.critical, "crit", "Current")}
          </div>
          <div class="kpi-sub">${c.open_findings} total open cryptographic findings</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-top">
            <svg class="kpi-icon" style="color:var(--teal)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2L4 6v6c0 5.25 3.4 9.75 8 11 4.6-1.25 8-5.75 8-11V6l-8-4z"/><path d="M9 12l2 2 4-4"/></svg>
            <span class="kpi-label">Approved Scopes</span>
          </div>
          <div class="kpi-middle">
            <div class="kpi-value-group">
              <div class="kpi-value">${c.active_scopes}</div>
            </div>
            ${realSparkHtml(histSeries.map((h) => h.hybrid_observed), P.teal, "scopes", "Enforced")}
          </div>
          <div class="kpi-sub">Defense-in-depth scope enforcement active</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-top">
            <svg class="kpi-icon" style="color:var(--cyan)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9" stroke-dasharray="40 16"/><path d="M12 7v5l3 2"/></svg>
            <span class="kpi-label">Migration Progress</span>
          </div>
          <div class="kpi-middle" style="align-items:center;">
            <div class="kpi-value" style="color:var(--cyan)">${migPct}%</div>
            <div class="kpi-inline-bar"><div class="kpi-inline-fill" style="width:${Math.max(5, migPct)}%"></div></div>
          </div>
          <div class="kpi-sub">${mp.in_progress} in progress · ${mp.blocked} blocked · ${mp.done} done</div>
        </div>
      </div>

      <!-- Row 2: Readiness Gauge + Risk Donut Chart -->
      <div class="grid grid-readiness mb-2">
        <div class="card">
          <div class="card-header">
            <div class="card-title-wrap">
              <svg class="card-icon" style="color:var(--cyan)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2L4 6v6c0 5.25 3.4 9.75 8 11 4.6-1.25 8-5.75 8-11V6l-8-4z"/><path d="M9 12l2 2 4-4"/></svg>
              <h3 class="card-title">Quantum Readiness Score (SRS 14.3.3)</h3>
            </div>
            <span class="badge badge-teal"><span class="status-dot" style="width:6px;height:6px;"></span> Coverage ${r.coverage_percent}%</span>
          </div>
          <div style="display:flex;gap:22px;align-items:center;flex-wrap:wrap;">
            ${charts.readinessGauge(r.readiness_score, r.coverage_percent)}
            <div style="flex:1;min-width:230px;">
              ${charts.horizontalBars([
                { label: "Hybrid/PQC Key Exchange (50% wt)", value: r.components.hybrid_kex_weighted_pct, decimals: 1 },
                { label: "Auth Migration Plan Recorded (20% wt)", value: r.components.auth_plan_weighted_pct, decimals: 1 },
                { label: "Assessed Inventory Coverage (20% wt)", value: r.components.inventory_coverage_pct, decimals: 1 },
                { label: "Remediated High/Critical (10% wt)", value: r.components.remediated_high_crit_pct, decimals: 1 },
              ], "%")}
            </div>
          </div>
          <div class="info-strip">
            <div class="info-strip-left">
              <svg width="15" height="15" style="color:var(--cyan);flex-shrink:0;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
              <span>${esc(r.disclaimer)} AntiQ never emits an asset-level "quantum-safe" verdict (FR-029).</span>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div class="card-title-wrap">
              <svg class="card-icon" style="color:var(--teal)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 20h16"/><rect x="6" y="11" width="3" height="6"/><rect x="11" y="7" width="3" height="10"/><rect x="16" y="4" width="3" height="13"/></svg>
              <h3 class="card-title">Open Findings Risk Distribution</h3>
            </div>
            <button class="btn btn-secondary btn-xs" data-goto="findings">View Details &rarr;</button>
          </div>
          ${charts.riskDonutChart(data.risk_distribution)}
          <div class="layer-tiles">
            <div class="layer-tile">
              <div class="layer-tile-icon" style="background:var(--red-dim);color:var(--red);">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
              </div>
              <div>
                <div class="layer-tile-label">Key Exchange</div>
                <div class="layer-tile-val">${data.layer_distribution.key_exchange}</div>
              </div>
            </div>
            <div class="layer-tile">
              <div class="layer-tile-icon" style="background:var(--amber-dim);color:var(--amber);">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M21 2l-9.6 9.6M15.5 7.5l3 3"/></svg>
              </div>
              <div>
                <div class="layer-tile-label">Authentication</div>
                <div class="layer-tile-val">${data.layer_distribution.authentication}</div>
              </div>
            </div>
            <div class="layer-tile">
              <div class="layer-tile-icon" style="background:var(--cyan-dim);color:var(--cyan);">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L4 6v6c0 5.25 3.4 9.75 8 11 4.6-1.25 8-5.75 8-11V6l-8-4z"/><path d="M12 8v4M12 16h.01"/></svg>
              </div>
              <div>
                <div class="layer-tile-label">Classical Weakness</div>
                <div class="layer-tile-val">${data.layer_distribution.classical_weakness}</div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Row 3: Live Data Graphs (Asset Quantum Risk Bar Graph + KEX/Protocol & Exposure Charts) -->
      <div class="grid grid-2-1 mb-2">
        <div class="card">
          <div class="card-header">
            <div class="card-title-wrap">
              <svg class="card-icon" style="color:var(--cyan)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 3v18h18"/><rect x="7" y="10" width="3" height="8"/><rect x="12" y="6" width="3" height="12"/><rect x="17" y="13" width="3" height="5"/></svg>
              <h3 class="card-title">Quantum Risk Score by Monitored Asset (0–100)</h3>
            </div>
            <div class="chart-legend">
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.critical}"></span>Critical</span>
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.warning}"></span>High</span>
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.medium}"></span>Medium</span>
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.teal}"></span>Low/Hybrid</span>
            </div>
          </div>
          ${charts.verticalBarChart(assetBars, { width: 640, height: 196, maxY: 100, ticks: [0, 20, 40, 60, 80, 100], ariaLabel: "Quantum risk score per asset" })}
        </div>

        <div class="card" style="display:flex;flex-direction:column;justify-content:space-between;">
          <div>
            <div class="card-header">
              <div class="card-title-wrap">
                <svg class="card-icon" style="color:var(--teal)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 3v18h18"/><path d="M7 14l4-4 4 3 5-6"/></svg>
                <h3 class="card-title">TLS &amp; Key-Exchange Posture</h3>
              </div>
              <span class="badge badge-informational mono">Live CBOM</span>
            </div>

            <div class="factor-head">
              <span>Key-Exchange Split (Hybrid vs Classical)</span>
              <span class="mono" style="color:var(--teal)">${hybridShare}% PQC</span>
            </div>
            <div class="stacked-bar mb-2">
              <div class="stacked-seg" style="width:${hybridShare}%;background:${P.teal};" title="Hybrid/PQC: ${hybridCnt}"></div>
              <div class="stacked-seg" style="width:${classicalShare}%;background:${P.critical};" title="Classical: ${classicalCnt}"></div>
            </div>
            <div class="chart-legend mb-2">
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.teal}"></span>Hybrid/PQC (${hybridCnt})</span>
              <span class="chart-legend-item"><span class="chart-swatch" style="background:${P.critical}"></span>Classical Shor-Vuln (${classicalCnt})</span>
            </div>

            <div class="muted mb-1">Observed TLS Protocol Versions</div>
            ${charts.verticalBarChart(protoBars, { width: 320, height: 112, maxY: Math.max(...protoBars.map((p) => p.value), 1), ticks: [0, Math.max(...protoBars.map((p) => p.value), 1)], ariaLabel: "Observed TLS versions" })}
          </div>

          <div class="info-strip" style="margin-top:8px;">
            <div class="info-strip-left">
              <svg width="14" height="14" style="color:var(--cyan);flex-shrink:0;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
              <span>Hybrid X25519MLKEM768 recommended for HNDL mitigation.</span>
            </div>
            <button class="btn-link" data-goto="migration" style="white-space:nowrap;">Roadmap &rarr;</button>
          </div>
        </div>
      </div>

      <!-- Row 4: Alerts Table + Asset Exposure Mix Donut -->
      <div class="grid grid-2-1">
        <div class="card">
          <div class="card-header">
            <div class="card-title-wrap">
              <svg class="card-icon" style="color:var(--cyan)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M18 8A6 6 0 006 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 01-3.46 0"/></svg>
              <h3 class="card-title">Security Alerts &amp; Expiring Certificates (FR-094)</h3>
            </div>
            <button class="btn btn-primary btn-xs" data-goto="scanner">Run Live TLS Scan &rarr;</button>
          </div>
          <div class="table-wrap table-clean">
            <table>
              <thead><tr><th>Severity</th><th>Category</th><th>Alert</th><th>Target</th><th>Action</th></tr></thead>
              <tbody>
                ${(data.alerts || []).slice(0, 6).map((a) => `
                  <tr>
                    <td>${sevDotHtml(a.severity)}</td>
                    <td class="mono muted">${esc(a.type)}</td>
                    <td style="color:var(--text-0);">${esc(a.title)}</td>
                    <td class="mono">${esc(a.asset)}</td>
                    <td>
                      ${a.acknowledged
                        ? `<span class="badge badge-emerald" title="Acknowledged">Ack'd</span>`
                        : `<button class="btn btn-ghost btn-xs ack-alert-btn" data-key="${esc(a.alert_key || "")}">Ack</button>`
                      }
                    </td>
                  </tr>
                `).join("") || `<tr><td colspan="5" class="muted">No active alerts.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card" style="display:flex;flex-direction:column;justify-content:space-between;">
          <div>
            <div class="card-header">
              <div class="card-title-wrap">
                <svg class="card-icon" style="color:var(--warning)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="M2 12h20M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/></svg>
                <h3 class="card-title">HNDL Exposure Surface</h3>
              </div>
              <button class="btn btn-secondary btn-xs" data-goto="assets">CBOM &rarr;</button>
            </div>
            ${charts.compactDonut([
              { label: "Internet-Facing", value: expCounts.internet, color: P.critical },
              { label: "Partner Network", value: expCounts.partner, color: P.warning },
              { label: "Internal Only", value: expCounts.internal, color: P.cyan },
            ], "Assets")}
          </div>

          <div class="mt-2">
            <div class="muted mb-1">Recent Scoped Scan Jobs</div>
            ${(data.recent_scans || []).slice(0, 3).map((s) => `
              <div class="mono" style="display:flex;justify-content:space-between;padding:5px 0;border-top:1px solid var(--border-subtle);">
                <span>${esc(s.type.toUpperCase())} · ${s.targets_count} target${s.targets_count === 1 ? "" : "s"}</span>
                <span style="color:var(--teal)">${esc(s.status)}</span>
              </div>
            `).join("")}
          </div>
        </div>
      </div>
    `;

    root.querySelectorAll("[data-goto]").forEach((btn) => {
      btn.addEventListener("click", () => ctx.navigate(btn.dataset.goto));
    });

    root.querySelectorAll(".ack-alert-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await api.post("/dashboard/alerts/acknowledge", { alert_key: btn.dataset.key });
          ctx.toast("Alert acknowledged and recorded in audit log.");
          renderOverview(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // 2. LIVE TLS & HYBRID PQC SCANNER (Modules A & B)
  // -------------------------------------------------------------------------
  async function renderScanner(root, ctx) {
    const [scopesData, jobsData] = await Promise.all([
      api.get("/scope-authorizations"),
      api.get("/scan-jobs"),
    ]);
    const approvedScopes = (scopesData.items || []).filter((s) => s.status === "approved");

    root.innerHTML = `
      <div class="grid grid-2 mb-2">
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Live Scoped TLS &amp; Hybrid PQC Probe (Profiles P1 + P2)</h3>
            <span class="badge badge-emerald">Wire-Observed X25519MLKEM768</span>
          </div>
          <p class="muted mb-2">
            Sends real raw TLS 1.3 ClientHellos: <b>P1 (Classical)</b> and <b>P2 (Hybrid X25519MLKEM768 0x11EC)</b>
            pinned to resolved IP after SSRF &amp; Scope validation (FR-002, FR-023, SEC-011).
          </p>
          <form id="quick-scan-form" class="form-stack">
            <div class="field">
              <label for="scan-scope">Approved Scope Authorization (FR-001 Mandatory)</label>
              <select id="scan-scope" required>
                ${approvedScopes.map((s) => `<option value="${esc(s.id)}" ${s.name.includes("Public") ? "selected" : ""}>${esc(s.name)} (${(s.allowed_hostnames || []).length} hosts)</option>`).join("")}
              </select>
            </div>
            <div class="form-row">
              <div class="field" style="flex:2;">
                <label for="scan-host">Target Hostname or IP</label>
                <input id="scan-host" type="text" value="cloudflare.com" placeholder="cloudflare.com or 1.1.1.1" required />
              </div>
              <div class="field" style="max-width:110px;">
                <label for="scan-port">Port</label>
                <input id="scan-port" type="number" value="443" min="1" max="65535" required />
              </div>
              <div class="field" style="max-width:140px;">
                <label for="scan-exposure">Exposure</label>
                <select id="scan-exposure">
                  <option value="internet" selected>Internet</option>
                  <option value="partner">Partner</option>
                  <option value="internal">Internal</option>
                </select>
              </div>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button type="button" class="btn btn-ghost btn-xs preset-host" data-host="cloudflare.com">Preset: cloudflare.com (Hybrid PQC)</button>
              <button type="button" class="btn btn-ghost btn-xs preset-host" data-host="google.com">Preset: google.com (Hybrid PQC)</button>
              <button type="button" class="btn btn-ghost btn-xs preset-host" data-host="github.com">Preset: github.com (Classical TLS 1.3)</button>
              <button type="button" class="btn btn-danger btn-xs preset-host" data-host="169.254.169.254">Test SSRF Block (169.254.169.254)</button>
              <button type="button" class="btn btn-danger btn-xs preset-host" data-host="127.0.0.1">Test Loopback Block</button>
            </div>
            <button type="submit" class="btn btn-primary" id="run-scan-btn">Launch Live P1 + P2 TLS Scan</button>
          </form>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Live Wire Probe Output</h3></div>
          <div id="live-scan-output">
            <div class="alert alert-info">
              Click <b>Launch Live P1 + P2 TLS Scan</b> to execute a live TLS handshake probe against an authorized host.
              Try <code>cloudflare.com</code> to see <b>Observed-Supported (X25519MLKEM768)</b>, or test
              <code>169.254.169.254</code> to demonstrate SSRF defense-in-depth (HTTP 403 + Audit Entry).
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3 class="card-title">Scan Job History</h3></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Job ID</th><th>Type</th><th>Status</th><th>Targets</th><th>Results</th><th>Finished</th><th>Action</th></tr></thead>
            <tbody>
              ${(jobsData.items || []).map((j) => `
                <tr>
                  <td class="mono">${esc(j.id.slice(0, 8))}</td>
                  <td class="mono">${esc(j.type.toUpperCase())}</td>
                  <td><span class="badge badge-emerald">${esc(j.status)}</span></td>
                  <td class="mono">${esc((j.targets || []).slice(0, 3).join(", "))}${(j.targets || []).length > 3 ? ` +${j.targets.length - 3}` : ""}</td>
                  <td class="mono">${j.result_count}</td>
                  <td class="mono">${esc((j.finished_at || "").replace("T", " ").slice(0, 19))}</td>
                  <td>
                    <button class="btn btn-secondary btn-xs view-job-btn" data-id="${esc(j.id)}">Inspect Wire Evidence</button>
                    ${(j.status === "queued" || j.status === "running") ? `<button class="btn btn-danger btn-xs cancel-job-btn" data-id="${esc(j.id)}">Cancel</button>` : ""}
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>

      ${(jobsData.items || []).length >= 2 ? `
        <div class="card mt-2">
          <div class="card-header">
            <h3 class="card-title">Compare Two Scans — Cryptographic Posture Diff (FR-011 / API-054)</h3>
            <span class="badge badge-cyan">New / Removed / Changed KEX</span>
          </div>
          <form id="scan-diff-form" class="form-row">
            <div class="field">
              <label for="diff-job-a">Baseline Scan Job</label>
              <select id="diff-job-a">
                ${(jobsData.items || []).map((j, idx) => `<option value="${esc(j.id)}" ${idx === 1 ? "selected" : ""}>${esc(j.id.slice(0, 8))} · ${esc(j.type.toUpperCase())} (${j.result_count} results)</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label for="diff-job-b">Current Scan Job</label>
              <select id="diff-job-b">
                ${(jobsData.items || []).map((j, idx) => `<option value="${esc(j.id)}" ${idx === 0 ? "selected" : ""}>${esc(j.id.slice(0, 8))} · ${esc(j.type.toUpperCase())} (${j.result_count} results)</option>`).join("")}
              </select>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm">Compare Scans</button>
          </form>
          <div id="scan-diff-out" class="mt-2"></div>
        </div>
      ` : ""}
    `;

    root.querySelectorAll(".preset-host").forEach((b) => {
      b.addEventListener("click", () => {
        root.querySelector("#scan-host").value = b.dataset.host;
      });
    });

    root.querySelector("#quick-scan-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = root.querySelector("#run-scan-btn");
      const out = root.querySelector("#live-scan-output");
      btn.disabled = true;
      btn.textContent = "Probing TLS Handshake (P1 + P2)...";
      out.innerHTML = `<div class="alert alert-info">Resolving DNS, checking Scope &amp; SSRF denylist, sending P1/P2 ClientHellos...</div>`;
      try {
        const queued = await api.post("/tls-scans/quick", {
          scope_authorization_id: root.querySelector("#scan-scope").value,
          host: root.querySelector("#scan-host").value.trim(),
          port: Number(root.querySelector("#scan-port").value),
          exposure: root.querySelector("#scan-exposure").value,
          confidentiality_years: 10,
        });
        out.innerHTML = `<div class="alert alert-info">Scan job <code>${esc(queued.id.slice(0, 8))}</code> queued (HTTP 202). Polling background worker...</div>`;
        const jobState = await ctx.pollUntil(
          () => api.get(`/scan-jobs/${queued.id}`),
          (j) => j.status === "completed" || j.status === "failed" || j.status === "canceled",
        );
        if (jobState.status === "failed") {
          throw new Error(jobState.error_summary || "Background scan job failed");
        }
        const resultsRes = await api.get(`/scan-jobs/${queued.id}/results`);
        const r0 = (resultsRes.items || [])[0] || {};
        out.innerHTML = `
          <div class="alert ${r0.key_exchange_class === "hybrid" ? "alert-success" : "alert-warning"} mb-2">
            <span class="badge badge-observed">OBSERVED</span> &nbsp;
            <b>Outcome:</b> ${esc(r0.outcome)} &nbsp;|&nbsp;
            <b>TLS:</b> ${esc(r0.tls_version || "N/A")} &nbsp;|&nbsp;
            <b>Key Exchange:</b> ${esc(r0.key_exchange_group || "N/A")} &nbsp;|&nbsp;
            <b>Hybrid Status:</b> ${esc(r0.hybrid_status || "N/A")}
          </div>
          <pre class="code-box">${esc(JSON.stringify({ job: jobState, results: resultsRes.items }, null, 2))}</pre>
        `;
        ctx.toast("Live async TLS scan completed and ingested into CBOM + Risk Engine.");
      } catch (err) {
        out.innerHTML = `<div class="alert alert-danger"><b>Blocked / Failed (HTTP ${err.status || "?"}):</b> ${esc(err.message)}</div>`;
        ctx.toast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Launch Live P1 + P2 TLS Scan";
      }
    });

    root.querySelectorAll(".view-job-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        const res = await api.get(`/scan-jobs/${b.dataset.id}/results`);
        ctx.openModal(`Scan Job Results (${b.dataset.id.slice(0, 8)})`, `<pre class="code-box">${esc(JSON.stringify(res.items, null, 2))}</pre>`);
      });
    });

    root.querySelectorAll(".cancel-job-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api.post(`/scan-jobs/${b.dataset.id}/cancel`);
          ctx.toast(`Scan job ${b.dataset.id.slice(0, 8)} canceled (SEC-012).`);
          renderScanner(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });

    const diffForm = root.querySelector("#scan-diff-form");
    if (diffForm) {
      diffForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const a = root.querySelector("#diff-job-a").value;
        const b = root.querySelector("#diff-job-b").value;
        const out = root.querySelector("#scan-diff-out");
        try {
          const d = await api.get(`/scan-jobs/${a}/diff/${b}`);
          out.innerHTML = `
            <div class="alert alert-info mb-1">
              <b>Scan Diff (${esc(a.slice(0, 8))} &rarr; ${esc(b.slice(0, 8))}):</b>
              ${d.new.length} new endpoint(s) · ${d.removed.length} removed · ${d.changed.length} changed TLS/KEX
            </div>
            <pre class="code-box">${esc(JSON.stringify(d, null, 2))}</pre>
          `;
        } catch (err) {
          out.innerHTML = `<div class="alert alert-danger">${esc(err.message)}</div>`;
        }
      });
    }
  }

  // -------------------------------------------------------------------------
  // 3. SCOPE AUTHORIZATIONS (FR-001, SEC-010, API-040..042)
  // -------------------------------------------------------------------------
  async function renderScopes(root, ctx) {
    const data = await api.get("/scope-authorizations");
    root.innerHTML = `
      <div class="grid grid-1-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Request New Scope Authorization</h3></div>
          <form id="scope-create-form" class="form-stack">
            <div class="field">
              <label for="sc-name">Scope Name</label>
              <input id="sc-name" required placeholder="e.g. Staging DMZ TLS Review" />
            </div>
            <div class="field">
              <label for="sc-cidrs">Allowed CIDRs (comma-separated, max /16)</label>
              <input id="sc-cidrs" required value="198.51.100.0/24" />
            </div>
            <div class="field">
              <label for="sc-hosts">Allowed Hostnames (comma-separated, optional)</label>
              <input id="sc-hosts" placeholder="api.example.com, *.example.com" />
            </div>
            <div class="field">
              <label for="sc-ports">Allowed Ports (comma-separated)</label>
              <input id="sc-ports" value="443, 8443" required />
            </div>
            <div class="field">
              <label for="sc-attest">Written Authorization Attestation (min 15 chars)</label>
              <textarea id="sc-attest" rows="3" required>Written approval recorded under change ticket CHG-2026-DEMO for authorized PQC scanning.</textarea>
            </div>
            <button type="submit" class="btn btn-primary">Submit Scope Request (Pending)</button>
          </form>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Scope Authorizations Governance</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Status</th><th>CIDRs / Hostnames</th><th>Ports</th><th>Window</th><th>Actions</th></tr></thead>
              <tbody>
                ${(data.items || []).map((s) => `
                  <tr>
                    <td><b>${esc(s.name)}</b><div class="muted">${esc(s.attestation_text.slice(0, 70))}...</div></td>
                    <td><span class="badge ${s.status === "approved" ? "badge-emerald" : s.status === "pending" ? "badge-medium" : "badge-critical"}">${esc(s.status.toUpperCase())}</span></td>
                    <td class="mono">${esc((s.allowed_cidrs || []).join(", "))}<div class="muted">${esc((s.allowed_hostnames || []).join(", "))}</div></td>
                    <td class="mono">${esc((s.allowed_ports || []).join(", "))}</td>
                    <td class="mono">${esc((s.valid_from || "").slice(0, 10))} &rarr; ${esc((s.valid_until || "").slice(0, 10))}</td>
                    <td>
                      ${s.status === "pending" ? `<button class="btn btn-success btn-xs scope-act" data-id="${esc(s.id)}" data-act="approve">Approve</button> <button class="btn btn-danger btn-xs scope-act" data-id="${esc(s.id)}" data-act="reject">Reject</button>` : ""}
                      ${s.status === "approved" ? `<button class="btn btn-danger btn-xs scope-act" data-id="${esc(s.id)}" data-act="revoke">Revoke</button>` : ""}
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    root.querySelector("#scope-create-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api.post("/scope-authorizations", {
          name: root.querySelector("#sc-name").value.trim(),
          allowed_cidrs: root.querySelector("#sc-cidrs").value.split(",").map((x) => x.trim()).filter(Boolean),
          allowed_hostnames: root.querySelector("#sc-hosts").value.split(",").map((x) => x.trim()).filter(Boolean),
          allowed_ports: root.querySelector("#sc-ports").value.split(",").map((x) => Number(x.trim())).filter(Boolean),
          attestation_text: root.querySelector("#sc-attest").value.trim(),
        });
        ctx.toast("Scope authorization requested (status: pending).");
        renderScopes(root, ctx);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelectorAll(".scope-act").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api.post(`/scope-authorizations/${b.dataset.id}/${b.dataset.act}`, { comment: `Action ${b.dataset.act} from SOC Dashboard` });
          ctx.toast(`Scope ${b.dataset.act}d.`);
          renderScopes(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // 4. ASSET CBOM & CERTIFICATE ANALYZER (FR-006, FR-091, FR-092, API-062)
  // -------------------------------------------------------------------------
  async function renderAssets(root, ctx) {
    const [assetsData, certsData, scopesData] = await Promise.all([
      api.get("/assets"),
      api.get("/certificates"),
      api.get("/scope-authorizations").catch(() => ({ items: [] })),
    ]);
    const approvedScopes = (scopesData.items || []).filter((s) => s.status === "approved");

    root.innerHTML = `
      <div class="card mb-2">
        <div class="card-header">
          <h3 class="card-title">Cryptographic Bill of Materials (CBOM) — ${assetsData.total} Assets</h3>
          <div class="form-row" style="gap:8px;flex-wrap:wrap;">
            <input id="asset-search" placeholder="Search host, IP, owner, tag..." style="min-width:190px;" />
            <select id="asset-exp-filter">
              <option value="">All Exposures</option>
              <option value="internet">Internet</option>
              <option value="partner">Partner</option>
              <option value="internal">Internal</option>
            </select>
            <select id="asset-risk-filter">
              <option value="">All Risks</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
            <button class="btn btn-secondary btn-sm" id="import-csv-btn">Import CSV</button>
            <button class="btn btn-primary btn-sm" id="export-cbom-btn">Export CBOM CSV</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Endpoint</th><th>Exposure / Conf.</th><th>TLS</th><th>Key Exchange (Layer 1)</th><th>Hybrid Status</th><th>Risk</th><th>Owner</th><th>Action</th></tr>
            </thead>
            <tbody id="assets-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="grid grid-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Deduplicated X.509 Certificate Inventory (${certsData.total})</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Subject</th><th>Public Key</th><th>Signature</th><th>Expires</th><th>Inspect</th></tr></thead>
              <tbody>
                ${(certsData.items || []).map((c) => `
                  <tr>
                    <td class="mono">${esc(c.subject_dn.slice(0, 38))}</td>
                    <td class="mono">${esc(c.pubkey_algorithm.toUpperCase())}-${esc(c.pubkey_param)}</td>
                    <td class="mono">${esc(c.signature_algorithm_name || c.signature_algorithm_oid)}</td>
                    <td><span class="badge ${c.days_until_expiry <= 30 ? "badge-critical" : "badge-emerald"}">${c.days_until_expiry}d</span></td>
                    <td><button class="btn btn-ghost btn-xs cert-chain-btn" data-id="${esc(c.id)}">Chain</button></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Public X.509 PEM Analyzer (API-062 / SEC-017)</h3>
            <span class="badge badge-critical">Rejects PRIVATE KEY</span>
          </div>
          <form id="cert-analyze-form" class="form-stack">
            <textarea id="cert-pem-input" rows="5" placeholder="Paste -----BEGIN CERTIFICATE----- ... (or test PRIVATE KEY rejection)"></textarea>
            <div style="display:flex;gap:8px;">
              <button type="submit" class="btn btn-primary btn-sm">Analyze Certificate</button>
              <button type="button" class="btn btn-danger btn-sm" id="test-privkey-reject">Test Private Key Block</button>
            </div>
          </form>
          <div id="cert-analyze-result" class="mt-2"></div>
        </div>
      </div>
    `;

    function drawRows() {
      const q = root.querySelector("#asset-search").value.toLowerCase();
      const exp = root.querySelector("#asset-exp-filter").value;
      const risk = root.querySelector("#asset-risk-filter").value;
      const rows = (assetsData.items || []).filter((a) => {
        if (exp && a.exposure !== exp) return false;
        if (risk && (a.risk_classification || "").toLowerCase() !== risk) return false;
        if (q && !`${a.hostname || ""} ${a.ip_address} ${a.owner_label || ""} ${(a.tags || []).join(" ")}`.toLowerCase().includes(q)) return false;
        return true;
      });
      root.querySelector("#assets-tbody").innerHTML = rows.map((a) => `
        <tr>
          <td>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <b>${esc(a.hostname || a.ip_address)}:${a.port}</b>
              ${provenanceBadge(a.is_demo, a.provenance)}
            </div>
            <div class="mono muted">${esc(a.ip_address)} · ${(a.tags || []).map((t) => `#${esc(t)}`).join(" ")}</div>
          </td>
          <td><span class="badge badge-informational">${esc(a.exposure)}</span> <span class="mono muted">${a.confidentiality_years ?? "def"}y</span></td>
          <td class="mono">${esc(a.tls_version || "N/A")}</td>
          <td>${kexBadge(a.key_exchange_class, a.key_exchange_group)}</td>
          <td class="mono">${esc(a.hybrid_status)}</td>
          <td>${riskBadge(a.risk_classification)} <span class="mono">${a.max_risk_score}</span></td>
          <td>${esc(a.owner_label || "-")}</td>
          <td><button class="btn btn-secondary btn-xs asset-detail-btn" data-id="${esc(a.id)}">Detail</button></td>
        </tr>
      `).join("");

      root.querySelectorAll(".asset-detail-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          const d = await api.get(`/assets/${b.dataset.id}`);
          ctx.openModal(`CBOM Asset Detail — ${d.hostname || d.ip_address}:${d.port}`, `
            <div class="grid grid-2 mb-2">
              <div>
                <div class="muted">Endpoint &amp; Context</div>
                <div class="mono mt-1">IP: ${esc(d.ip_address)}:${d.port}<br>Exposure: ${esc(d.exposure)} | Criticality: ${d.criticality}/5 | Conf: ${d.confidentiality_years}y<br>Banner: ${esc(d.software_banner || "N/A")} ${evBadge(d.asset_type_evidence)}</div>
              </div>
              <div>
                <div class="muted">Observed Handshake</div>
                <div class="mono mt-1">TLS: ${esc(d.tls_version)}<br>Cipher: ${esc(d.cipher_suite)}<br>Group: ${esc(d.key_exchange_group)} (${esc(d.hybrid_status)})</div>
              </div>
            </div>
            <h4>Findings (${d.findings.length})</h4>
            ${d.findings.map((f) => `
              <div class="card mb-1">
                <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                  <b>${esc(f.title)}</b>
                  <div>${evBadge(f.evidence_type)} ${riskBadge(f.assessment?.classification)} <span class="mono">${f.assessment?.score ?? 0}</span></div>
                </div>
                <div class="muted mt-1">${esc(f.description)}</div>
              </div>
            `).join("")}
            <h4 class="mt-2">Edit Asset Business Context (FR-009 / API-034)</h4>
            <form id="asset-edit-form" class="form-stack mb-2">
              <div class="form-row">
                <div class="field">
                  <label>Owner Label</label>
                  <input id="ae-owner" value="${esc(d.owner_label || "")}" placeholder="Platform Security Team" />
                </div>
                <div class="field" style="max-width:130px;">
                  <label>Exposure</label>
                  <select id="ae-exp">
                    ${["internet", "partner", "internal"].map((x) => `<option value="${x}" ${d.exposure === x ? "selected" : ""}>${x}</option>`).join("")}
                  </select>
                </div>
                <div class="field" style="max-width:110px;">
                  <label>Criticality (1-5)</label>
                  <input id="ae-crit" type="number" min="1" max="5" value="${d.criticality ?? 3}" />
                </div>
                <div class="field" style="max-width:120px;">
                  <label>Conf. (Years)</label>
                  <input id="ae-conf" type="number" min="0" max="100" value="${d.confidentiality_years ?? 5}" />
                </div>
              </div>
              <div class="form-row">
                <div class="field">
                  <label>Tags (comma-separated)</label>
                  <input id="ae-tags" value="${esc((d.tags || []).join(", "))}" placeholder="pci, tier-1, external" />
                </div>
                <button type="submit" class="btn btn-primary btn-sm">Save Context &amp; Re-Score</button>
              </div>
            </form>
            <h4 class="mt-2">Certificate Chain (${d.certificates.length})</h4>
            <pre class="code-box">${esc(JSON.stringify(d.certificates, null, 2))}</pre>
          `, (modalBody) => {
            modalBody.querySelector("#asset-edit-form").addEventListener("submit", async (ev) => {
              ev.preventDefault();
              try {
                await api.patch(`/assets/${d.id}`, {
                  owner_label: modalBody.querySelector("#ae-owner").value.trim() || null,
                  exposure: modalBody.querySelector("#ae-exp").value,
                  criticality: Number(modalBody.querySelector("#ae-crit").value),
                  confidentiality_years: Number(modalBody.querySelector("#ae-conf").value),
                  tags: modalBody.querySelector("#ae-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
                });
                ctx.closeModal();
                ctx.toast("Asset business context updated (FR-009).");
                renderAssets(root, ctx);
              } catch (err) {
                ctx.toast(err.message, true);
              }
            });
          });
        });
      });
    }

    drawRows();
    root.querySelector("#asset-search").addEventListener("input", drawRows);
    root.querySelector("#asset-exp-filter").addEventListener("change", drawRows);
    root.querySelector("#asset-risk-filter").addEventListener("change", drawRows);

    root.querySelector("#import-csv-btn").addEventListener("click", () => {
      ctx.openModal("Import Authorized Assets from CSV (FR-005 / API-033)", `
        <p class="muted mb-2">Upload a CSV file with columns <code>target,port,owner,exposure,criticality</code> (formula prefixes rejected). Every row is validated against the selected Approved Scope Authorization.</p>
        <form id="csv-import-form" class="form-stack">
          <div class="field">
            <label>Approved Scope Authorization</label>
            <select id="csv-scope" required>
              ${approvedScopes.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("") || `<option value="">No approved scopes</option>`}
            </select>
          </div>
          <div class="field">
            <label>CSV File</label>
            <input id="csv-file" type="file" accept=".csv,text/csv" required />
          </div>
          <button type="submit" class="btn btn-primary">Import Assets</button>
        </form>
        <div id="csv-import-out" class="mt-2"></div>
      `, (modalBody) => {
        modalBody.querySelector("#csv-import-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const fileInput = modalBody.querySelector("#csv-file");
          const scopeId = modalBody.querySelector("#csv-scope").value;
          if (!fileInput.files || !fileInput.files[0]) return;
          const fd = new FormData();
          fd.append("file", fileInput.files[0]);
          try {
            const res = await api.postForm(`/assets/import?scope_authorization_id=${encodeURIComponent(scopeId)}`, fd);
            modalBody.querySelector("#csv-import-out").innerHTML = `<div class="alert alert-success">Accepted ${res.accepted} asset(s); rejected ${(res.rejected || []).length} row(s).</div><pre class="code-box">${esc(JSON.stringify(res, null, 2))}</pre>`;
            ctx.toast(`Imported ${res.accepted} asset(s) into CBOM.`);
            renderAssets(root, ctx);
          } catch (err) {
            modalBody.querySelector("#csv-import-out").innerHTML = `<div class="alert alert-danger">${esc(err.message)}</div>`;
          }
        });
      });
    });

    root.querySelector("#export-cbom-btn").addEventListener("click", async () => {
      try {
        ctx.toast("Generating formula-safe CBOM CSV export...");
        const queued = await api.post("/reports", { type: "cbom_inventory", format: "csv" });
        const ready = await ctx.pollUntil(
          () => api.get(`/reports/${queued.id}`),
          (r) => r.status === "ready" || r.status === "failed",
        );
        if (ready.status === "failed") throw new Error("CBOM export failed.");
        const info = await api.downloadFile(`/reports/${ready.id}/download`, "antiq_cbom_inventory.csv");
        ctx.toast(`Downloaded ${info.filename} (SHA-256: ${info.sha256.slice(0, 14)}...)`);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelectorAll(".cert-chain-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const [detail, chain] = await Promise.all([
            api.get(`/certificates/${b.dataset.id}`),
            api.get(`/certificates/${b.dataset.id}/chain`),
          ]);
          ctx.openModal(`X.509 Certificate & Chain Inspector (API-060 / API-061)`, `
            <div class="alert alert-info mb-2">
              <b>Chain Length:</b> ${chain.chain_length} &nbsp;|&nbsp;
              <b>Key:</b> ${esc(detail.pubkey_algorithm.toUpperCase())}-${esc(detail.pubkey_param)} &nbsp;|&nbsp;
              <b>Expires in:</b> ${detail.days_until_expiry}d
            </div>
            <h4>Validation Notes</h4>
            <ul class="muted mb-2">${(chain.validation_notes || []).map((n) => `<li>${esc(n)}</li>`).join("")}</ul>
            <h4>Observed Chain</h4>
            <pre class="code-box mb-2">${esc(JSON.stringify(chain.chain, null, 2))}</pre>
            <h4>Certificate Metadata</h4>
            <pre class="code-box">${esc(JSON.stringify({ subject_dn: detail.subject_dn, issuer_dn: detail.issuer_dn, san: detail.san, sha256_fingerprint: detail.sha256_fingerprint, signature_algorithm_name: detail.signature_algorithm_name }, null, 2))}</pre>
          `);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });

    root.querySelector("#test-privkey-reject").addEventListener("click", () => {
      root.querySelector("#cert-pem-input").value = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC...\n-----END PRIVATE KEY-----";
      root.querySelector("#cert-analyze-form").requestSubmit();
    });

    root.querySelector("#cert-analyze-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const box = root.querySelector("#cert-analyze-result");
      try {
        const res = await api.post("/certificates/analyze", { pem: root.querySelector("#cert-pem-input").value });
        box.innerHTML = `<div class="alert alert-success mb-1">Public certificate parsed successfully.</div><pre class="code-box">${esc(JSON.stringify(res, null, 2))}</pre>`;
      } catch (err) {
        box.innerHTML = `<div class="alert alert-danger"><b>Rejected (HTTP ${err.status}):</b> ${esc(err.message)}</div>`;
      }
    });
  }

  // -------------------------------------------------------------------------
  // 5. FINDINGS & TRANSPARENT 8-FACTOR QUANTUM RISK ENGINE (Module C)
  // -------------------------------------------------------------------------
  async function renderFindings(root, ctx) {
    const [data, supData] = await Promise.all([
      api.get("/findings?page_size=100"),
      api.get("/suppressions").catch(() => ({ items: [], total: 0 })),
    ]);
    root.innerHTML = `
      <div class="card mb-2">
        <div class="card-header">
          <h3 class="card-title">Prioritized Cryptographic Findings (${data.total})</h3>
          <div class="form-row" style="gap:8px;">
            <select id="find-layer-filter">
              <option value="">All Layers</option>
              <option value="key_exchange">Key Exchange (HNDL)</option>
              <option value="authentication">Authentication (Cert)</option>
              <option value="classical_weakness">Classical Weakness</option>
            </select>
            <select id="find-risk-filter">
              <option value="">All Risks</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
            <button class="btn btn-secondary btn-sm" id="recompute-risk-btn">Recompute Risk Scores</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Score / Risk</th><th>Layer</th><th>Asset</th><th>Finding</th><th>Evidence</th><th>Status</th><th>Inspect</th></tr></thead>
            <tbody id="findings-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Finding Suppressions &amp; Risk Acceptance Rules (FR-044 / API-073)</h3>
          <span class="badge badge-informational mono">${supData.total || 0} Active</span>
        </div>
        <form id="suppression-create-form" class="form-row mb-2">
          <div class="field" style="max-width:210px;">
            <label for="sup-rule">Rule ID</label>
            <input id="sup-rule" placeholder="e.g. Q-AUTH-RSA-2048" required />
          </div>
          <div class="field">
            <label for="sup-reason">Justification (min 10 chars, audit-logged)</label>
            <input id="sup-reason" minlength="10" placeholder="Compensating mTLS gateway mitigates exposure until Q4 migration" required />
          </div>
          <div class="field" style="max-width:120px;">
            <label for="sup-days">Expires (Days)</label>
            <input id="sup-days" type="number" min="1" max="365" value="90" />
          </div>
          <button type="submit" class="btn btn-secondary btn-sm">Add Suppression</button>
        </form>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Rule ID</th><th>Scope</th><th>Justification</th><th>Expires</th><th>Action</th></tr></thead>
            <tbody>
              ${(supData.items || []).map((s) => `
                <tr>
                  <td class="mono"><b>${esc(s.rule_id)}</b></td>
                  <td class="mono muted">${s.asset_id ? esc(s.asset_id.slice(0, 8)) : "Org-wide"}</td>
                  <td>${esc(s.reason)}</td>
                  <td class="mono">${esc((s.expires_at || "").slice(0, 10))}</td>
                  <td><button class="btn btn-danger btn-xs del-sup-btn" data-id="${esc(s.id)}">Revoke</button></td>
                </tr>
              `).join("") || `<tr><td colspan="5" class="muted">No active suppressions.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;

    function draw() {
      const layer = root.querySelector("#find-layer-filter").value;
      const risk = root.querySelector("#find-risk-filter").value;
      const rows = (data.items || []).filter((f) => {
        if (layer && f.layer !== layer) return false;
        if (risk && (f.assessment?.classification || "") !== risk) return false;
        return true;
      });
      root.querySelector("#findings-tbody").innerHTML = rows.map((f) => `
        <tr>
          <td style="white-space:nowrap;">${riskBadge(f.assessment?.classification)} <span class="mono" style="margin-left:4px;color:var(--text-0);">${f.assessment?.score ?? 0}</span></td>
          <td class="mono" style="white-space:nowrap;">${esc(f.layer)}</td>
          <td class="mono" style="word-break:break-word;">${esc(f.asset_hostname || f.asset_ip)}:${f.asset_port}</td>
          <td><div style="color:var(--text-0);font-weight:500;">${esc(f.title)}</div><div class="muted mono">${esc(f.rule_id)} · ${esc(f.verdict_status)}</div></td>
          <td style="white-space:nowrap;">${provenanceBadge(f.is_demo, f.evidence_type)} ${f.is_demo ? evBadge(f.evidence_type) : ""} <span class="muted">(${esc(f.confidence)})</span></td>
          <td style="white-space:nowrap;"><span class="badge badge-informational">${esc(f.status)}</span></td>
          <td style="white-space:nowrap;"><button class="btn btn-primary btn-xs inspect-finding-btn" data-id="${esc(f.id)}">Breakdown</button></td>
        </tr>
      `).join("");

      root.querySelectorAll(".inspect-finding-btn").forEach((b) => {
        b.addEventListener("click", () => {
          const f = data.items.find((x) => x.id === b.dataset.id);
          if (!f) return;
          ctx.openModal(`Finding & 8-Factor Risk Breakdown (Model v${f.assessment?.model_version || "1.0"})`, `
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;" class="mb-2">
              ${riskBadge(f.assessment?.classification)}
              <span class="badge badge-cyan mono">Score: ${f.assessment?.score ?? 0} / 100</span>
              ${evBadge(f.evidence_type)}
              <span class="badge badge-informational mono">${esc(f.verdict_status)}</span>
            </div>
            <p>${esc(f.description)}</p>
            <h4>Transparent Factor Breakdown (SRS Section 14.3.1 / FR-041)</h4>
            ${factorBarsHtml(f.assessment?.factors)}
            ${(f.assessment?.assumptions || []).length ? `<div class="alert alert-warning mt-2"><b>Rules &amp; Assumptions Applied:</b><br>${f.assessment.assumptions.map((a) => `• ${esc(a)}`).join("<br>")}</div>` : ""}
            <div class="alert alert-info mt-2"><b>Assessment Limitations (FR-048):</b> ${esc(f.assessment?.limitations || "")}</div>
            <h4 class="mt-2">Update Finding Status (FR-030 Mandatory Audit Justification)</h4>
            <form id="finding-status-form" class="form-row">
              <select id="fs-status">
                <option value="open" ${f.status === "open" ? "selected" : ""}>open</option>
                <option value="accepted_risk" ${f.status === "accepted_risk" ? "selected" : ""}>accepted_risk</option>
                <option value="false_positive" ${f.status === "false_positive" ? "selected" : ""}>false_positive</option>
                <option value="remediated" ${f.status === "remediated" ? "selected" : ""}>remediated</option>
              </select>
              <input id="fs-reason" style="flex:2;" placeholder="Mandatory justification (>= 10 chars)..." value="${esc(f.status_reason || "")}" />
              <button type="submit" class="btn btn-primary btn-sm">Save Status</button>
            </form>
            <h4 class="mt-2">Raw Observed Evidence (FR-028)</h4>
            <pre class="code-box">${esc(JSON.stringify(f.evidence, null, 2))}</pre>
          `, (modalBody) => {
            modalBody.querySelector("#finding-status-form").addEventListener("submit", async (e) => {
              e.preventDefault();
              try {
                await api.patch(`/findings/${f.id}/status`, {
                  status: modalBody.querySelector("#fs-status").value,
                  reason: modalBody.querySelector("#fs-reason").value,
                });
                ctx.closeModal();
                ctx.toast("Finding status updated and audit-logged.");
                renderFindings(root, ctx);
              } catch (err) {
                ctx.toast(err.message, true);
              }
            });
          });
        });
      });
    }

    draw();
    root.querySelector("#find-layer-filter").addEventListener("change", draw);
    root.querySelector("#find-risk-filter").addEventListener("change", draw);
    root.querySelector("#recompute-risk-btn").addEventListener("click", async () => {
      const r = await api.post("/assessments/run");
      ctx.toast(`Recomputed ${r.recomputed_findings} assessments (model v${r.model_version}).`);
      renderFindings(root, ctx);
    });

    root.querySelector("#suppression-create-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const days = Math.max(1, Math.min(365, Number(root.querySelector("#sup-days").value) || 90));
        const expiresAt = new Date(Date.now() + days * 86400 * 1000).toISOString();
        await api.post("/suppressions", {
          rule_id: root.querySelector("#sup-rule").value.trim(),
          reason: root.querySelector("#sup-reason").value.trim(),
          expires_at: expiresAt,
        });
        ctx.toast("Finding suppression created and audit-logged.");
        renderFindings(root, ctx);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelectorAll(".del-sup-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api.del(`/suppressions/${b.dataset.id}`);
          ctx.toast("Suppression revoked.");
          renderFindings(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // 6. PQC LAB & HYBRID LAB (Modules D & E: FIPS 203/204, E1 TLS, E2 Demo)
  // -------------------------------------------------------------------------
  async function renderPqcLab(root, ctx) {
    const [algData, keysData] = await Promise.all([api.get("/pqc/algorithms"), api.get("/pqc/keys")]);

    root.innerHTML = `
      <div class="alert alert-info mb-2" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div><b>Active PQC Provider:</b> <span class="mono">${esc(algData.provider)} (${esc(algData.provider_version)})</span> • All lab keys flagged <span class="mono">lab-only</span> &amp; envelope-encrypted (AES-256-GCM).</div>
        <button class="btn btn-success btn-sm" id="run-kat-btn">Run FIPS 203/204 Self-Test (FR-058)</button>
      </div>
      <div id="kat-result" class="mb-2"></div>

      <div class="grid grid-2 mb-2">
        <!-- Module E2: Custom Hybrid Key Establishment Demo -->
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Module E2: Custom Hybrid Key-Establishment Demo</h3>
            <span class="badge badge-teal mono">X25519 + ML-KEM-768 + HKDF</span>
          </div>
          <div class="alert alert-warning mb-2">
            <b>Mandatory Notice (FR-063):</b> Custom demonstration — not a standards-compliant TLS implementation and not security-reviewed.
          </div>
          <form id="hybrid-demo-form" class="form-stack">
            <div class="form-row">
              <div class="field">
                <label>PQC KEM (FIPS 203)</label>
                <select id="hd-kem">
                  <option value="ML-KEM-768" selected>ML-KEM-768 (NIST L3)</option>
                  <option value="ML-KEM-512">ML-KEM-512 (NIST L1)</option>
                  <option value="ML-KEM-1024">ML-KEM-1024 (NIST L5)</option>
                </select>
              </div>
              <div class="field">
                <label>KDF (RFC 5869)</label>
                <select id="hd-kdf">
                  <option value="HKDF-SHA256" selected>HKDF-SHA256</option>
                  <option value="HKDF-SHA384">HKDF-SHA384</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label>Test Payload (encrypted via AES-256-GCM with 96-bit unique nonce)</label>
              <input id="hd-msg" value="Confidential financial settlement protected by X25519 + ML-KEM-768" />
            </div>
            <button type="submit" class="btn btn-primary">Execute Live Hybrid Key Exchange &amp; AEAD</button>
          </form>
          <div id="hybrid-demo-out" class="mt-2"></div>
        </div>

        <!-- Module E1: Standards-Aligned Hybrid TLS Policy & Downgrade Lab -->
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Module E1: Hybrid TLS Policy &amp; Downgrade Lab</h3>
            <span class="badge badge-cyan">Fail-Closed Enforcement</span>
          </div>
          <p class="muted mb-2">Tests classical-only, hybrid-preferred, hybrid-required, and active downgrade proxy stripping hybrid key shares (FR-060, FR-064, FR-065).</p>
          <form id="tls-lab-form" class="form-stack">
            <div class="form-row">
              <div class="field">
                <label>Client Policy</label>
                <select id="e1-client">
                  <option value="hybrid-required" selected>hybrid-required (Fail Closed)</option>
                  <option value="hybrid-preferred">hybrid-preferred</option>
                  <option value="classical-only">classical-only</option>
                  <option value="pqc-only">pqc-only</option>
                </select>
              </div>
              <div class="field">
                <label>Server Configuration</label>
                <select id="e1-server">
                  <option value="hybrid-preferred" selected>hybrid-preferred</option>
                  <option value="classical-only">classical-only</option>
                  <option value="hybrid-required">hybrid-required</option>
                  <option value="pqc-only">pqc-only</option>
                </select>
              </div>
            </div>
            <div class="form-row">
              <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
                <input type="checkbox" id="e1-downgrade" /> Simulate Active MITM Downgrade (strip hybrid key_share)
              </label>
              <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
                <input type="checkbox" id="e1-fallback" /> Explicit allow_classical_fallback
              </label>
            </div>
            <button type="submit" class="btn btn-secondary">Run Hybrid TLS Lab Case</button>
          </form>
          <div id="tls-lab-out" class="mt-2"></div>
        </div>
      </div>

      <!-- Module D: FIPS 203 KEM & FIPS 204 ML-DSA Interactive Key & Signature Lab -->
      <div class="grid grid-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Module D: Generate Envelope-Encrypted Lab Keypair</h3></div>
          <form id="pqc-keygen-form" class="form-row mb-2">
            <div class="field">
              <label>Algorithm</label>
              <select id="kg-alg">
                <option value="ML-KEM-768">ML-KEM-768 (FIPS 203 KEM)</option>
                <option value="ML-KEM-1024">ML-KEM-1024 (FIPS 203 KEM)</option>
                <option value="ML-DSA-65">ML-DSA-65 (FIPS 204 Signature)</option>
                <option value="ML-DSA-87">ML-DSA-87 (FIPS 204 Signature)</option>
              </select>
            </div>
            <div class="field">
              <label>Label</label>
              <input id="kg-label" value="Showcase Lab Key" required />
            </div>
            <button type="submit" class="btn btn-primary">Generate Keypair</button>
          </form>

          <div class="table-wrap">
            <table>
              <thead><tr><th>Label</th><th>Algorithm</th><th>PubKey Size</th><th>SHA-256</th><th>Action</th></tr></thead>
              <tbody>
                ${(keysData.items || []).map((k) => `
                  <tr>
                    <td><b>${esc(k.label)}</b> <span class="badge badge-informational">lab-only</span></td>
                    <td class="mono">${esc(k.algorithm)}</td>
                    <td class="mono">${k.public_key_bytes} B</td>
                    <td class="mono">${esc(k.public_key_sha256.slice(0, 14))}...</td>
                    <td>
                      ${k.purpose === "kem"
                        ? `<button class="btn btn-secondary btn-xs test-kem-btn" data-id="${esc(k.id)}" data-alg="${esc(k.algorithm)}" data-pk="${esc(k.public_key_b64)}">Encaps + Decaps</button>`
                        : `<button class="btn btn-secondary btn-xs test-sig-btn" data-id="${esc(k.id)}" data-alg="${esc(k.algorithm)}" data-pk="${esc(k.public_key_b64)}">Sign + Verify</button>`
                      }
                    </td>
                  </tr>
                `).join("") || `<tr><td colspan="5" class="muted">Generate an ML-KEM-768 or ML-DSA-65 keypair to run live operations.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Live PQC Primitive Execution Output</h3></div>
          <div id="pqc-op-out">
            <div class="alert alert-info">
              Generate a keypair on the left, then click <b>Encaps + Decaps</b> (FIPS 203 ML-KEM) or <b>Sign + Verify</b> (FIPS 204 ML-DSA)
              to verify live key agreement and digital signatures (private key never leaves server memory).
            </div>
          </div>
        </div>
      </div>
    `;

    root.querySelector("#run-kat-btn").addEventListener("click", async () => {
      const box = root.querySelector("#kat-result");
      box.innerHTML = `<div class="alert alert-info">Running FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65 self-test...</div>`;
      const res = await api.post("/pqc/self-test");
      box.innerHTML = `<div class="alert ${res.passed ? "alert-success" : "alert-danger"}">
        <b>Self-Test ${res.passed ? "PASSED" : "FAILED"}</b> in ${res.elapsed_ms} ms —
        ML-KEM-768 (1184B pk / 1088B ct): ${res.ml_kem_768_ok ? "OK" : "FAIL"} •
        ML-DSA-65 (Sign + Verify + Tamper Reject): ${res.ml_dsa_65_ok ? "OK" : "FAIL"}
      </div>`;
    });

    root.querySelector("#hybrid-demo-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const box = root.querySelector("#hybrid-demo-out");
      const res = await api.post("/pqc/hybrid-demo/run", {
        kem: root.querySelector("#hd-kem").value,
        classical: "X25519",
        kdf: root.querySelector("#hd-kdf").value,
        message: root.querySelector("#hd-msg").value,
      });
      box.innerHTML = `
        <div class="alert alert-success mb-1">
          <b>Keys Match:</b> ${res.keys_match} • <b>AES-256-GCM Roundtrip:</b> ${res.aead_roundtrip_ok} •
          <b>Total Time:</b> ${res.timings_ms.total} ms • <b>Wire KEX Bytes:</b> ${res.sizes_bytes.total_hybrid_key_exchange_bytes} B
        </div>
        <pre class="code-box">${esc(JSON.stringify(res, null, 2))}</pre>
      `;
    });

    root.querySelector("#tls-lab-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const box = root.querySelector("#tls-lab-out");
      const res = await api.post("/lab/tls-tests", {
        client_config: root.querySelector("#e1-client").value,
        server_config: root.querySelector("#e1-server").value,
        simulate_downgrade_strip: root.querySelector("#e1-downgrade").checked,
        allow_classical_fallback: root.querySelector("#e1-fallback").checked,
      });
      const ok = res.outcome === "handshake_succeeded";
      box.innerHTML = `
        <div class="alert ${ok ? "alert-success" : "alert-warning"} mb-1">
          <b>Outcome:</b> ${esc(res.outcome)} • <b>Selected Group:</b> ${esc(res.selected_group || "NONE (Aborted)")} •
          <b>ClientHello:</b> ${res.transcript_sizes_bytes.client_hello} B • <b>RTT:</b> ${res.rtt_ms} ms
        </div>
        <pre class="code-box">${esc(JSON.stringify(res, null, 2))}</pre>
      `;
    });

    root.querySelector("#pqc-keygen-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alg = root.querySelector("#kg-alg").value;
      try {
        await api.post("/pqc/keys", {
          algorithm: alg,
          purpose: alg.startsWith("ML-KEM") ? "kem" : "sig",
          label: root.querySelector("#kg-label").value.trim(),
        });
        ctx.toast(`Generated envelope-encrypted ${alg} lab keypair.`);
        renderPqcLab(root, ctx);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelectorAll(".test-kem-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        const enc = await api.post("/pqc/kem/encapsulate", { algorithm: b.dataset.alg, public_key_b64: b.dataset.pk });
        const dec = await api.post("/pqc/kem/decapsulate", { key_id: b.dataset.id, ciphertext_b64: enc.ciphertext_b64 });
        const match = enc.shared_secret_fingerprint === dec.shared_secret_fingerprint;
        root.querySelector("#pqc-op-out").innerHTML = `
          <div class="alert ${match ? "alert-success" : "alert-danger"} mb-1">
            <b>${esc(b.dataset.alg)} Encaps/Decaps Shared Secret Match: ${match}</b> (${enc.ciphertext_bytes} B ciphertext)
          </div>
          <pre class="code-box">${esc(JSON.stringify({ encapsulate: enc, decapsulate: dec }, null, 2))}</pre>
        `;
      });
    });

    root.querySelectorAll(".test-sig-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        const msgB64 = btoa("AntiQ FIPS 204 ML-DSA-65 Live Digital Signature Verification");
        const signed = await api.post("/pqc/sign", { key_id: b.dataset.id, message_b64: msgB64, context: "antiq-showcase" });
        const verified = await api.post("/pqc/verify", {
          algorithm: b.dataset.alg,
          public_key_b64: b.dataset.pk,
          message_b64: msgB64,
          signature_b64: signed.signature_b64,
          context: "antiq-showcase",
        });
        const tamper = await api.post("/pqc/verify", {
          algorithm: b.dataset.alg,
          public_key_b64: b.dataset.pk,
          message_b64: btoa("TAMPERED MESSAGE"),
          signature_b64: signed.signature_b64,
          context: "antiq-showcase",
        });
        root.querySelector("#pqc-op-out").innerHTML = `
          <div class="alert ${verified.valid && !tamper.valid ? "alert-success" : "alert-danger"} mb-1">
            <b>${esc(b.dataset.alg)} Signature Valid: ${verified.valid}</b> • Tampered Message Rejected: ${!tamper.valid} (${signed.signature_bytes} B signature)
          </div>
          <pre class="code-box">${esc(JSON.stringify({ sign: { signature_bytes: signed.signature_bytes }, verify_original: verified, verify_tampered: tamper }, null, 2))}</pre>
        `;
      });
    });
  }

  // -------------------------------------------------------------------------
  // 7. PQC MIGRATION BOARD & WAVE ROADMAP (Module F)
  // -------------------------------------------------------------------------
  async function renderMigration(root, ctx) {
    const [recData, catData, jobsData] = await Promise.all([
      api.get("/migration/recommendations"),
      api.get("/migration/catalog"),
      api.get("/scan-jobs").catch(() => ({ items: [] })),
    ]);

    const cols = ["not_started", "planned", "in_progress", "validated", "done", "blocked"];
    const byCol = Object.fromEntries(cols.map((c) => [c, []]));
    (recData.items || []).forEach((r) => {
      const k = byCol[r.status] ? r.status : "not_started";
      byCol[k].push(r);
    });

    root.innerHTML = `
      <div class="card mb-2">
        <div class="card-header">
          <h3 class="card-title">PQC Migration Kanban Board (${recData.total} Tracked Items • Catalog v${esc(catData.version)})</h3>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-primary btn-sm" id="gen-roadmap-btn">Generate 3-Wave Roadmap</button>
            <button class="btn btn-secondary btn-sm" id="view-catalog-btn">View Rule Catalog</button>
          </div>
        </div>
        <div class="kanban-grid">
          ${cols.map((col) => `
            <div class="kanban-col">
              <div class="kanban-col-head">
                <span>${esc(col.replace("_", " "))}</span>
                <span class="badge ${col === "blocked" ? "badge-critical" : "badge-cyan"}">${byCol[col].length}</span>
              </div>
              ${byCol[col].map((r) => `
                <div class="kanban-card">
                  <div style="display:flex;justify-content:space-between;gap:4px;margin-bottom:4px;">
                    <span class="badge badge-informational">Wave ${r.wave || "-"}</span>
                    ${riskBadge(r.risk_classification)}
                  </div>
                  <div class="kanban-card-title">${esc(r.title)}</div>
                  <div class="mono muted">${esc(r.asset_hostname || r.asset_ip)}</div>
                  <div class="muted mt-1">Target: <span style="color:var(--cyan)">${esc(r.candidate_replacement)}</span></div>
                  ${r.owner_label || r.due_date ? `<div class="mono muted mt-1" style="font-size:11px;">${esc(r.owner_label || "Unassigned")}${r.due_date ? ` · Due ${esc(r.due_date.slice(0, 10))}` : ""}</div>` : ""}
                  ${r.incompatibility_note ? `<div class="badge badge-critical mt-1" style="white-space:normal;">${esc(r.incompatibility_note)}</div>` : ""}
                  <div class="mt-1" style="display:flex;gap:4px;align-items:center;">
                    <select class="mig-status-sel" data-id="${esc(r.id)}" style="flex:1;padding:4px 6px;font-size:11.5px;">
                      ${cols.map((st) => `<option value="${st}" ${r.status === st ? "selected" : ""}>${st}</option>`).join("")}
                    </select>
                    <button type="button" class="btn btn-ghost btn-xs mig-edit-btn" data-id="${esc(r.id)}">Edit</button>
                  </div>
                </div>
              `).join("")}
            </div>
          `).join("")}
        </div>
      </div>

      ${(jobsData.items || []).length >= 2 ? `
        <div class="card mb-2">
          <div class="card-header">
            <h3 class="card-title">Before / After Cryptographic Posture Comparison (FR-075 / API-093)</h3>
            <span class="badge badge-teal">Hybrid Adoption Delta</span>
          </div>
          <form id="mig-compare-form" class="form-row">
            <div class="field">
              <label for="mc-base">Baseline Scan</label>
              <select id="mc-base">
                ${(jobsData.items || []).map((j, idx) => `<option value="${esc(j.id)}" ${idx === 1 ? "selected" : ""}>${esc(j.id.slice(0, 8))} · ${esc(j.type.toUpperCase())} (${j.result_count} results)</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label for="mc-curr">Current Scan</label>
              <select id="mc-curr">
                ${(jobsData.items || []).map((j, idx) => `<option value="${esc(j.id)}" ${idx === 0 ? "selected" : ""}>${esc(j.id.slice(0, 8))} · ${esc(j.type.toUpperCase())} (${j.result_count} results)</option>`).join("")}
              </select>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm">Compare Posture</button>
          </form>
          <div id="mig-compare-out" class="mt-2"></div>
        </div>
      ` : ""}

      <div id="roadmap-output"></div>
    `;

    root.querySelectorAll(".mig-status-sel").forEach((sel) => {
      sel.addEventListener("change", async () => {
        try {
          await api.patch(`/migration/recommendations/${sel.dataset.id}`, { status: sel.value });
          ctx.toast(`Migration item moved to '${sel.value}'.`);
          renderMigration(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });

    root.querySelectorAll(".mig-edit-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rec = (recData.items || []).find((x) => x.id === btn.dataset.id);
        if (!rec) return;
        ctx.openModal(`Edit Migration Task — ${rec.asset_hostname || rec.asset_ip}`, `
          <form id="mig-edit-form" class="form-stack">
            <div class="form-row">
              <div class="field">
                <label>Owner</label>
                <input id="me-owner" value="${esc(rec.owner_label || "")}" placeholder="Crypto Engineering" />
              </div>
              <div class="field" style="max-width:130px;">
                <label>Wave (1-5)</label>
                <input id="me-wave" type="number" min="1" max="5" value="${rec.wave || 1}" />
              </div>
              <div class="field" style="max-width:160px;">
                <label>Due Date</label>
                <input id="me-due" type="date" value="${esc((rec.due_date || "").slice(0, 10))}" />
              </div>
            </div>
            <div class="field">
              <label>Status</label>
              <select id="me-status">
                ${cols.map((st) => `<option value="${st}" ${rec.status === st ? "selected" : ""}>${st}</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label>Comments / Rollout Notes</label>
              <textarea id="me-comments" rows="3" placeholder="Deployment dependencies, maintenance window, validation notes...">${esc(rec.comments || "")}</textarea>
            </div>
            <button type="submit" class="btn btn-primary">Save Migration Task</button>
          </form>
        `, (modalBody) => {
          modalBody.querySelector("#mig-edit-form").addEventListener("submit", async (ev) => {
            ev.preventDefault();
            try {
              const dueRaw = modalBody.querySelector("#me-due").value;
              await api.patch(`/migration/recommendations/${rec.id}`, {
                owner_label: modalBody.querySelector("#me-owner").value.trim() || null,
                wave: Number(modalBody.querySelector("#me-wave").value),
                due_date: dueRaw ? `${dueRaw}T00:00:00Z` : null,
                status: modalBody.querySelector("#me-status").value,
                comments: modalBody.querySelector("#me-comments").value.trim() || null,
              });
              ctx.closeModal();
              ctx.toast("Migration task updated (FR-073).");
              renderMigration(root, ctx);
            } catch (err) {
              ctx.toast(err.message, true);
            }
          });
        });
      });
    });

    const compareForm = root.querySelector("#mig-compare-form");
    if (compareForm) {
      compareForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const bId = root.querySelector("#mc-base").value;
        const cId = root.querySelector("#mc-curr").value;
        const out = root.querySelector("#mig-compare-out");
        try {
          const cmp = await api.get(`/migration/compare?baseline_scan_id=${encodeURIComponent(bId)}&current_scan_id=${encodeURIComponent(cId)}`);
          out.innerHTML = `
            <div class="alert alert-info mb-1">
              <b>Hybrid/PQC Delta:</b> ${cmp.delta.hybrid_pqc_kex_delta >= 0 ? "+" : ""}${cmp.delta.hybrid_pqc_kex_delta} endpoint(s) (${cmp.delta.hybrid_ratio_pct_delta >= 0 ? "+" : ""}${cmp.delta.hybrid_ratio_pct_delta}%) ·
              <b>TLS 1.3 Delta:</b> ${cmp.delta.tls13_delta >= 0 ? "+" : ""}${cmp.delta.tls13_delta} ·
              <b>Improved:</b> ${(cmp.improvements || []).length} · <b>Regressed:</b> ${(cmp.regressions || []).length}
            </div>
            <pre class="code-box">${esc(JSON.stringify(cmp, null, 2))}</pre>
          `;
        } catch (err) {
          out.innerHTML = `<div class="alert alert-danger">${esc(err.message)}</div>`;
        }
      });
    }

    root.querySelector("#gen-roadmap-btn").addEventListener("click", async () => {
      const rm = await api.post("/migration/roadmap", { waves: 3 });
      root.querySelector("#roadmap-output").innerHTML = `
        <div class="card">
          <div class="card-header"><h3 class="card-title">Generated Prioritized 3-Wave PQC Migration Roadmap</h3></div>
          <div class="grid grid-3">
            ${rm.waves.map((w) => `
              <div class="card" style="background:var(--bg-0);">
                <div class="badge badge-cyan mb-1">Wave ${w.wave} (${w.item_count} items)</div>
                <p class="muted">${esc(w.label)}</p>
                ${w.items.map((it) => `<div class="mono" style="padding:5px 0;border-top:1px solid var(--border);">${esc(it.asset_hostname || it.asset_ip)} &rarr; ${esc(it.candidate_replacement)}</div>`).join("")}
              </div>
            `).join("")}
          </div>
        </div>
      `;
    });

    root.querySelector("#view-catalog-btn").addEventListener("click", () => {
      ctx.openModal(`Versioned PQC Migration Rule Catalog (v${catData.version})`, `<pre class="code-box">${esc(JSON.stringify(catData, null, 2))}</pre>`);
    });
  }

  // -------------------------------------------------------------------------
  // 8. PERFORMANCE BENCHMARKS (Module G: FR-080..FR-087)
  // -------------------------------------------------------------------------
  async function renderBenchmarks(root, ctx) {
    const data = await api.get("/benchmarks");
    const latest = (data.items || [])[0];

    root.innerHTML = `
      <div class="alert alert-warning mb-2">
        <b>Environment-Specific Notice (FR-087):</b> Benchmark latencies depend on CPU architecture, runtime, and provider implementation.
        Use for comparative capacity planning, not absolute hardware guarantees.
      </div>

      <div class="card mb-2">
        <div class="card-header"><h3 class="card-title">Execute Live Reproducible Benchmark Suite</h3></div>
        <form id="bench-form" class="form-row">
          <div class="field">
            <label>Benchmark Suite</label>
            <select id="bench-suite">
              <option value="primitives">Cryptographic Primitives (X25519, ECDH, Ed25519, RSA-2048, ML-KEM-768, ML-DSA-65)</option>
              <option value="tls">TLS 1.3 Handshake Overhead (Classical vs Hybrid X25519MLKEM768 vs PQC-Only)</option>
              <option value="throughput">AES-256-GCM Bulk Throughput (Confirms Hybrid Affects Handshake Only)</option>
            </select>
          </div>
          <div class="field" style="max-width:130px;">
            <label>Samples (min 30 rec.)</label>
            <input id="bench-iters" type="number" value="30" min="5" max="100" />
          </div>
          <button type="submit" class="btn btn-primary" id="bench-run-btn">Run Live Benchmark</button>
          ${latest ? `<button type="button" class="btn btn-secondary" id="bench-csv-btn" data-id="${esc(latest.run_id)}">Export Latest CSV</button>` : ""}
        </form>
      </div>

      ${latest ? `
        <div class="grid grid-2 mb-2">
          <div class="card">
            <div class="card-header"><h3 class="card-title">Mean Latency / Throughput Graph</h3><span class="badge badge-cyan mono">${esc(latest.category)}</span></div>
            ${charts.verticalBarChart(
              latest.records.map((r) => ({
                label: r.algorithm.replace("TLS 1.3 ", "").slice(0, 11),
                sub: r.metric.slice(0, 9),
                value: r.mean,
                color: (r.algorithm.includes("ML-") || r.algorithm.includes("Hybrid")) ? charts.PALETTE.cyan : charts.PALETTE.teal,
              })),
              { width: 560, height: 210, decimals: 2, unit: "", ariaLabel: "Benchmark latency graph" }
            )}
          </div>
          <div class="card">
            <div class="card-header"><h3 class="card-title">Wire Artifact Sizes Graph (Bytes — FR-084)</h3></div>
            ${charts.verticalBarChart(
              latest.records
                .filter((r, idx, arr) => arr.findIndex((x) => x.algorithm === r.algorithm) === idx)
                .map((r) => ({
                  label: r.algorithm.replace("TLS 1.3 ", "").slice(0, 11),
                  value: r.sizes_bytes?.total_handshake_bytes || r.sizes_bytes?.signature || r.sizes_bytes?.public_key || r.sizes_bytes?.chunk_bytes || 0,
                  color: (r.algorithm.includes("ML-") || r.algorithm.includes("Hybrid")) ? charts.PALETTE.warning : charts.PALETTE.teal,
                })),
              { width: 560, height: 210, decimals: 0, ariaLabel: "Wire artifact sizes graph" }
            )}
            <div class="muted mt-2 mono">Env: ${esc(latest.environment?.cpu_model || "")} · ${esc(latest.environment?.os || "")} · ${esc(latest.environment?.pqc_provider || "")}</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Statistical Raw Metrics (Run ${esc(latest.run_id.slice(0, 8))})</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Algorithm</th><th>Metric</th><th>Samples</th><th>Mean</th><th>Median</th><th>p95</th><th>p99</th><th>StdDev</th><th>Sizes (B)</th></tr></thead>
              <tbody>
                ${latest.records.map((r) => `
                  <tr>
                    <td><b>${esc(r.algorithm)}</b></td>
                    <td class="mono">${esc(r.metric)}</td>
                    <td class="mono">${r.sample_count}</td>
                    <td class="mono">${r.mean} ${esc(r.unit)}</td>
                    <td class="mono">${r.median}</td>
                    <td class="mono">${r.p95}</td>
                    <td class="mono">${r.p99}</td>
                    <td class="mono">${r.stddev}</td>
                    <td class="mono">${esc(JSON.stringify(r.sizes_bytes))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      ` : ""}
    `;

    root.querySelector("#bench-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = root.querySelector("#bench-run-btn");
      btn.disabled = true;
      btn.textContent = "Measuring Host Cryptography...";
      try {
        const queued = await api.post("/benchmarks", {
          suite: root.querySelector("#bench-suite").value,
          iterations: Number(root.querySelector("#bench-iters").value),
          warmup: 3,
        });
        btn.textContent = "Worker Running Benchmark...";
        const finalRun = await ctx.pollUntil(
          () => api.get(`/benchmarks/${queued.run_id}`),
          (b) => b.status === "completed" || b.status === "failed",
        );
        if (finalRun.status === "failed") {
          throw new Error(finalRun.error_summary || "Benchmark job failed");
        }
        ctx.toast("Live async benchmark completed and persisted.");
        renderBenchmarks(root, ctx);
      } catch (err) {
        ctx.toast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Live Benchmark";
      }
    });

    const csvBtn = root.querySelector("#bench-csv-btn");
    if (csvBtn) {
      csvBtn.addEventListener("click", async () => {
        const info = await api.downloadFile(`/benchmarks/${csvBtn.dataset.id}/export`, "antiq_benchmark.csv");
        ctx.toast(`Downloaded ${info.filename} (SHA-256: ${info.sha256.slice(0, 14)}...)`);
      });
    }
  }

  // -------------------------------------------------------------------------
  // 9. REPORTS (PDF/CSV) & TAMPER-EVIDENT AUDIT LOGS (Module I)
  // -------------------------------------------------------------------------
  async function renderReports(root, ctx) {
    const [repData, auditData] = await Promise.all([
      api.get("/reports"),
      api.get("/audit-logs?page_size=40").catch(() => ({ items: [], total: 0, forbidden: true })),
    ]);

    root.innerHTML = `
      <div class="card mb-2">
        <div class="card-header">
          <h3 class="card-title">Generate Audit-Ready Reports (PDF &amp; Formula-Safe CSV)</h3>
          <span class="badge badge-emerald">SHA-256 Verified • Secret Redaction Gate (FR-102)</span>
        </div>
        <form id="report-gen-form" class="form-row">
          <div class="field">
            <label>Report Type (FR-100)</label>
            <select id="rep-type">
              <option value="executive">Executive Summary Report</option>
              <option value="technical_vulnerability">Technical Vulnerability Report</option>
              <option value="cbom_inventory">Cryptographic Inventory (CBOM)</option>
              <option value="quantum_risk">Quantum Risk Assessment Report</option>
              <option value="pqc_migration">PQC Migration Roadmap Report</option>
              <option value="benchmark">Performance Benchmark Report</option>
            </select>
          </div>
          <div class="field" style="max-width:140px;">
            <label>Format</label>
            <select id="rep-fmt">
              <option value="pdf">PDF (ReportLab)</option>
              <option value="csv">CSV (Formula-Safe)</option>
            </select>
          </div>
          <button type="submit" class="btn btn-primary">Generate Report</button>
        </form>

        <div class="table-wrap mt-2">
          <table>
            <thead><tr><th>Type</th><th>Format</th><th>Size</th><th>SHA-256 Integrity Digest</th><th>Generated</th><th>Download</th></tr></thead>
            <tbody>
              ${(repData.items || []).map((r) => `
                <tr>
                  <td><b>${esc(r.type.replace(/_/g, " ").toUpperCase())}</b></td>
                  <td class="mono">${esc(r.format.toUpperCase())}</td>
                  <td class="mono">${(r.file_size_bytes / 1024).toFixed(1)} KB</td>
                  <td class="mono">${esc((r.sha256 || "").slice(0, 28))}...</td>
                  <td class="mono">${esc((r.generated_at || "").replace("T", " ").slice(0, 19))}</td>
                  <td><button class="btn btn-success btn-xs dl-rep-btn" data-id="${esc(r.id)}" data-fmt="${esc(r.format)}">Download</button></td>
                </tr>
              `).join("") || `<tr><td colspan="6" class="muted">Generate a PDF or CSV report above.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Append-Only Hash-Chained Audit Log (FR-103 / API-122)</h3>
          <div style="display:flex;gap:8px;">
            <button class="btn btn-success btn-sm" id="verify-chain-btn">Verify SHA-256 Hash Chain</button>
            <button class="btn btn-secondary btn-sm" id="export-audit-btn">Export Audit CSV</button>
          </div>
        </div>
        <div id="chain-verify-out" class="mb-2"></div>
        ${auditData.forbidden ? `<div class="alert alert-warning">Audit logs require <b>org_admin</b> or <b>auditor</b> role (RBAC SEC-006 enforced).</div>` : `
          <form id="audit-filter-form" class="form-row mb-2">
            <div class="field">
              <input id="audit-action-q" placeholder="Filter by action (e.g. auth.login, scan.queued, scope.approve)..." />
            </div>
            <div class="field" style="max-width:170px;">
              <select id="audit-outcome-q">
                <option value="">All Outcomes</option>
                <option value="success">success</option>
                <option value="denied">denied</option>
                <option value="error">error</option>
              </select>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm">Filter Logs</button>
          </form>
          <div class="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Timestamp (UTC)</th><th>Action</th><th>Outcome</th><th>Source IP</th><th>Entry Hash</th></tr></thead>
              <tbody id="audit-tbody">
                ${(auditData.items || []).map((a) => `
                  <tr>
                    <td class="mono">#${a.id}</td>
                    <td class="mono">${esc(a.occurred_at.replace("T", " ").slice(0, 19))}</td>
                    <td class="mono"><b>${esc(a.action)}</b></td>
                    <td><span class="badge ${a.outcome === "success" ? "badge-emerald" : "badge-critical"}">${esc(a.outcome)}</span></td>
                    <td class="mono">${esc(a.source_ip || "-")}</td>
                    <td class="mono muted">${esc(a.entry_hash)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `}
      </div>
    `;

    root.querySelector("#report-gen-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const queued = await api.post("/reports", {
          type: root.querySelector("#rep-type").value,
          format: root.querySelector("#rep-fmt").value,
        });
        ctx.toast(`Report queued (${queued.id.slice(0, 8)}) — generating in background...`);
        const ready = await ctx.pollUntil(
          () => api.get(`/reports/${queued.id}`),
          (r) => r.status === "ready" || r.status === "failed",
        );
        if (ready.status === "failed") throw new Error("Report generation failed.");
        ctx.toast(`Report ready (SHA-256: ${(ready.sha256 || "").slice(0, 14)}...)`);
        renderReports(root, ctx);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelectorAll(".dl-rep-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const info = await api.downloadFile(`/reports/${b.dataset.id}/download`, `antiq_report.${b.dataset.fmt}`);
          ctx.toast(`Downloaded ${info.filename}`);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });

    root.querySelector("#verify-chain-btn").addEventListener("click", async () => {
      try {
        const v = await api.get("/audit-logs/verify");
        root.querySelector("#chain-verify-out").innerHTML = `
          <div class="alert ${v.valid ? "alert-success" : "alert-danger"}">
            <b>Hash-Chain Verification: ${v.valid ? "INTACT (NO TAMPERING DETECTED)" : `BROKEN AT ENTRY #${v.first_broken_id}`}</b>
            — Verified ${v.entries_verified} chained SHA-256 audit records.
          </div>
        `;
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelector("#export-audit-btn").addEventListener("click", async () => {
      try {
        const info = await api.downloadFile("/audit-logs/export", "antiq_audit_logs.csv");
        ctx.toast(`Exported ${info.filename} (export event itself audited per API-121).`);
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    const auditFilterForm = root.querySelector("#audit-filter-form");
    if (auditFilterForm) {
      auditFilterForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const act = root.querySelector("#audit-action-q").value.trim();
        const outc = root.querySelector("#audit-outcome-q").value;
        const params = new URLSearchParams({ page_size: "40" });
        if (act) params.set("action", act);
        if (outc) params.set("outcome", outc);
        try {
          const filtered = await api.get(`/audit-logs?${params.toString()}`);
          root.querySelector("#audit-tbody").innerHTML = (filtered.items || []).map((a) => `
            <tr>
              <td class="mono">#${a.id}</td>
              <td class="mono">${esc(a.occurred_at.replace("T", " ").slice(0, 19))}</td>
              <td class="mono"><b>${esc(a.action)}</b></td>
              <td><span class="badge ${a.outcome === "success" ? "badge-emerald" : "badge-critical"}">${esc(a.outcome)}</span></td>
              <td class="mono">${esc(a.source_ip || "-")}</td>
              <td class="mono muted">${esc(a.entry_hash)}</td>
            </tr>
          `).join("") || `<tr><td colspan="6" class="muted">No audit entries match this filter.</td></tr>`;
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    }
  }

  // -------------------------------------------------------------------------
  // 10. RBAC, MFA & ORGANIZATION SETTINGS (API-006, API-010..021)
  // -------------------------------------------------------------------------
  async function renderSettings(root, ctx) {
    const [org, usersData, rolesData] = await Promise.all([
      api.get("/organization"),
      api.get("/users").catch(() => ({ items: [], forbidden: true })),
      api.get("/roles").catch(() => ({ roles: [], forbidden: true })),
    ]);

    root.innerHTML = `
      <div class="grid grid-2 mb-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Organization Risk Settings (API-021)</h3></div>
          <form id="org-settings-form" class="form-stack">
            <div class="field">
              <label>Organization Name</label>
              <input id="org-name" value="${esc(org.name)}" />
            </div>
            <div class="field">
              <label>Default Data Confidentiality Lifetime (Years)</label>
              <input id="org-conf-years" type="number" min="0" max="100" value="${org.default_confidentiality_years}" />
            </div>
            <div class="form-row">
              <div class="field"><label>Critical &ge;</label><input id="th-crit" type="number" value="${org.scoring_thresholds.critical}" /></div>
              <div class="field"><label>High &ge;</label><input id="th-high" type="number" value="${org.scoring_thresholds.high}" /></div>
              <div class="field"><label>Medium &ge;</label><input id="th-med" type="number" value="${org.scoring_thresholds.medium}" /></div>
              <div class="field"><label>Low &ge;</label><input id="th-low" type="number" value="${org.scoring_thresholds.low}" /></div>
            </div>
            <button type="submit" class="btn btn-primary">Save Organization Settings</button>
          </form>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Account Security: Password &amp; TOTP MFA (SEC-002 / SEC-004)</h3></div>
          <form id="change-password-form" class="form-stack mb-2">
            <div class="form-row">
              <div class="field">
                <label for="pw-current">Current Password</label>
                <input id="pw-current" type="password" required autocomplete="current-password" />
              </div>
              <div class="field">
                <label for="pw-new">New Password (min 12 chars)</label>
                <input id="pw-new" type="password" minlength="12" required autocomplete="new-password" />
              </div>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm">Update My Password</button>
          </form>
          <div style="border-top:1px solid var(--border-subtle);padding-top:12px;">
            <p class="muted mb-1">Enroll an authenticator app (Google Authenticator / Authy). Secret is stored envelope-encrypted with AES-256-GCM.</p>
            <button class="btn btn-secondary btn-sm mb-2" id="mfa-enroll-btn">Start TOTP MFA Enrollment</button>
            <div id="mfa-enroll-box"></div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3 class="card-title">Organization Users &amp; RBAC Administration (SEC-006)</h3></div>
        ${usersData.forbidden ? `<div class="alert alert-warning">User directory requires <b>org_admin</b> or <b>auditor</b> role.</div>` : `
          <form id="create-user-form" class="form-row mb-2">
            <div class="field">
              <label for="nu-name">Display Name</label>
              <input id="nu-name" placeholder="Jane Doe" required />
            </div>
            <div class="field">
              <label for="nu-email">Email</label>
              <input id="nu-email" type="email" placeholder="jane@org.local" required />
            </div>
            <div class="field" style="max-width:180px;">
              <label for="nu-role">Role</label>
              <select id="nu-role">
                <option value="security_engineer">security_engineer</option>
                <option value="analyst">analyst</option>
                <option value="auditor">auditor</option>
                <option value="viewer">viewer</option>
                <option value="org_admin">org_admin</option>
              </select>
            </div>
            <div class="field">
              <label for="nu-pass">Initial Password (min 12 chars)</label>
              <input id="nu-pass" type="password" minlength="12" placeholder="StrongPass-2026!" required />
            </div>
            <button type="submit" class="btn btn-primary btn-sm">Create User</button>
          </form>

          <div class="table-wrap mb-2">
            <table>
              <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>MFA</th><th>Status</th><th>Admin Actions</th></tr></thead>
              <tbody>
                ${(usersData.items || []).map((u) => `
                  <tr>
                    <td><b>${esc(u.display_name)}</b></td>
                    <td class="mono">${esc(u.email)}</td>
                    <td>
                      <select class="user-role-sel" data-id="${esc(u.id)}" style="height:30px;padding:3px 8px;font-size:12px;">
                        ${["org_admin", "security_engineer", "analyst", "auditor", "viewer"].map((rl) => `<option value="${rl}" ${(u.roles || []).includes(rl) ? "selected" : ""}>${rl}</option>`).join("")}
                      </select>
                    </td>
                    <td><span class="badge ${u.mfa_enabled ? "badge-emerald" : "badge-informational"}">${u.mfa_enabled ? "ENABLED" : "OFF"}</span></td>
                    <td><span class="badge ${u.is_active ? "badge-emerald" : "badge-critical"}">${u.is_active ? "ACTIVE" : "DISABLED"}</span></td>
                    <td>
                      <button type="button" class="btn ${u.is_active ? "btn-danger" : "btn-success"} btn-xs user-toggle-btn" data-id="${esc(u.id)}" data-active="${u.is_active ? "false" : "true"}">
                        ${u.is_active ? "Deactivate" : "Reactivate"}
                      </button>
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `}
        ${!rolesData.forbidden ? `
          <h4>RBAC Role Permissions Catalog</h4>
          <div class="grid grid-3 mt-1">
            ${(rolesData.roles || []).map((r) => `
              <div class="card" style="background:var(--bg-0);padding:12px;">
                <div class="badge badge-cyan mono mb-1">${esc(r.name)} (${r.permissions.length})</div>
                <div class="mono muted" style="font-size:11px;line-height:1.6;">${esc(r.permissions.join(", "))}</div>
              </div>
            `).join("")}
          </div>
        ` : ""}
      </div>
    `;

    root.querySelector("#org-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api.patch("/organization", {
          name: root.querySelector("#org-name").value.trim(),
          default_confidentiality_years: Number(root.querySelector("#org-conf-years").value),
          scoring_thresholds: {
            critical: Number(root.querySelector("#th-crit").value),
            high: Number(root.querySelector("#th-high").value),
            medium: Number(root.querySelector("#th-med").value),
            low: Number(root.querySelector("#th-low").value),
          },
        });
        ctx.toast("Organization settings updated.");
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    root.querySelector("#change-password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api.post("/auth/password", {
          current_password: root.querySelector("#pw-current").value,
          new_password: root.querySelector("#pw-new").value,
        });
        root.querySelector("#pw-current").value = "";
        root.querySelector("#pw-new").value = "";
        ctx.toast("Password changed and audit-logged.");
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });

    const createUserForm = root.querySelector("#create-user-form");
    if (createUserForm) {
      createUserForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api.post("/users", {
            display_name: root.querySelector("#nu-name").value.trim(),
            email: root.querySelector("#nu-email").value.trim(),
            roles: [root.querySelector("#nu-role").value],
            temporary_password: root.querySelector("#nu-pass").value,
          });
          ctx.toast("User account created and audit-logged.");
          renderSettings(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    }

    root.querySelectorAll(".user-role-sel").forEach((sel) => {
      sel.addEventListener("change", async () => {
        try {
          await api.patch(`/users/${sel.dataset.id}`, { roles: [sel.value] });
          ctx.toast(`Role updated to '${sel.value}'.`);
        } catch (err) {
          ctx.toast(err.message, true);
          renderSettings(root, ctx);
        }
      });
    });

    root.querySelectorAll(".user-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const nextActive = btn.dataset.active === "true";
          await api.patch(`/users/${btn.dataset.id}`, { is_active: nextActive });
          ctx.toast(nextActive ? "User reactivated." : "User deactivated.");
          renderSettings(root, ctx);
        } catch (err) {
          ctx.toast(err.message, true);
        }
      });
    });

    root.querySelector("#mfa-enroll-btn").addEventListener("click", async () => {
      const box = root.querySelector("#mfa-enroll-box");
      try {
        const res = await api.post("/auth/mfa/enroll", {});
        box.innerHTML = `
          <div class="alert alert-info mb-1">
            <b>Secret (shown once):</b> <code class="mono">${esc(res.secret_manual_once)}</code><br>
            <span class="mono" style="word-break:break-all;font-size:11px;">${esc(res.otpauth_uri)}</span>
          </div>
          <form id="mfa-confirm-form" class="form-row">
            <input id="mfa-confirm-code" placeholder="Enter 6-digit TOTP code" maxlength="6" required />
            <button type="submit" class="btn btn-success btn-sm">Confirm &amp; Activate MFA</button>
          </form>
        `;
        box.querySelector("#mfa-confirm-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            await api.post("/auth/mfa/confirm", { code: box.querySelector("#mfa-confirm-code").value.trim() });
            ctx.toast("TOTP MFA enabled on your account!");
            renderSettings(root, ctx);
          } catch (err) {
            ctx.toast(err.message, true);
          }
        });
      } catch (err) {
        ctx.toast(err.message, true);
      }
    });
  }

  return {
    overview: { title: "Overview & Quantum Readiness", subtitle: "Evidence-backed cryptographic posture across authorized infrastructure", render: renderOverview },
    scanner: { title: "Live TLS & Hybrid PQC Scanner", subtitle: "Scoped P1 (Classical) + P2 (Hybrid X25519MLKEM768) wire probing & SSRF enforcement", render: renderScanner },
    scopes: { title: "Scope Authorizations", subtitle: "Mandatory pre-scan written attestation, CIDR bounds & dual-approval governance", render: renderScopes },
    assets: { title: "Cryptographic Bill of Materials (CBOM)", subtitle: "Observed TLS inventory, X.509 certificate chains & public PEM analyzer", render: renderAssets },
    findings: { title: "Findings & Quantum Risk Engine", subtitle: "Transparent 8-factor risk scoring, layer separation & suppression governance", render: renderFindings },
    migration: { title: "PQC Migration & Roadmap", subtitle: "Versioned NIST FIPS 203/204/205 catalog, Kanban tracker & 3-wave planner", render: renderMigration },
    "pqc-lab": { title: "FIPS 203/204 & Hybrid Communication Lab", subtitle: "Interactive ML-KEM-768, ML-DSA-65, HKDF + AES-256-GCM, E1 TLS & E2 Hybrid Labs", render: renderPqcLab },
    benchmarks: { title: "Performance Benchmarking", subtitle: "Reproducible statistical latency & wire-size overhead benchmarks", render: renderBenchmarks },
    reports: { title: "Reports & Tamper-Evident Audit Chain", subtitle: "Audit-ready PDF/CSV exports with SHA-256 digests & hash-chained audit logs", render: renderReports },
    settings: { title: "RBAC, MFA & Organization Settings", subtitle: "Role-based permissions, TOTP MFA enrollment & scoring thresholds", render: renderSettings },
  };
})();
