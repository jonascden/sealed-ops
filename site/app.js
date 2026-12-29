(() => {
  "use strict";

  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Pointer-driven 3D tilt (max +/-6 deg, rAF lerp ~0.12)
  if (!reducedMotion) {
    const panels = Array.from(document.querySelectorAll("[data-tilt]")).map((el) => ({
      el,
      rx: 0,
      ry: 0,
      tx: 0,
      ty: 0,
    }));

    panels.forEach((p) => {
      p.el.addEventListener("pointermove", (e) => {
        const rect = p.el.getBoundingClientRect();
        const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
        const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
        p.tx = -ny * 6;
        p.ty = nx * 6;
      });
      p.el.addEventListener("pointerleave", () => {
        p.tx = 0;
        p.ty = 0;
      });
    });

    function tickTilt() {
      for (const p of panels) {
        p.rx += (p.tx - p.rx) * 0.12;
        p.ry += (p.ty - p.ry) * 0.12;
        if (Math.abs(p.rx) > 0.01 || Math.abs(p.ry) > 0.01) {
          p.el.style.setProperty("--rx", p.rx.toFixed(2) + "deg");
          p.el.style.setProperty("--ry", p.ry.toFixed(2) + "deg");
        } else {
          p.el.style.setProperty("--rx", "0deg");
          p.el.style.setProperty("--ry", "0deg");
        }
      }
      requestAnimationFrame(tickTilt);
    }
    requestAnimationFrame(tickTilt);
  }

  // 2. Hero "The Sealed Loop" pulse + fail-closed cycle + decorative ticking hash
  const pulseEl = document.getElementById("loopPulse");
  const statusEl = document.getElementById("loopStatus");
  const hashEl = document.getElementById("heroHash");
  const stageCoords = [
    { x: 220, y: 78, id: "node-0" },
    { x: 345, y: 150, id: "node-1" },
    { x: 346, y: 290, id: "node-2" },
    { x: 220, y: 362, id: "node-3" },
    { x: 92, y: 290, id: "node-4" },
    { x: 88, y: 150, id: "node-5" },
  ];

  function randomHex(n) {
    const chars = "0123456789abcdef";
    let s = "";
    for (let i = 0; i < n; i++) s += chars[Math.floor(Math.random() * 16)];
    return s;
  }

  if (pulseEl && !reducedMotion) {
    let step = 0;
    let cycle = 0;
    let failMode = false;

    setInterval(() => {
      if (hashEl) hashEl.textContent = "sha256:" + randomHex(4) + "…" + randomHex(4);

      if (failMode) {
        // Bounce back from Review gate (2) -> Agent runs (1) in rose
        pulseEl.setAttribute("cx", String(stageCoords[1].x));
        pulseEl.setAttribute("cy", String(stageCoords[1].y));
        pulseEl.setAttribute("fill", "#fb7185");
        if (statusEl) {
          statusEl.textContent = "REVIEW GATE · FAIL-CLOSED → RETURNED TO AGENT";
          statusEl.classList.add("is-rose");
        }
        failMode = false;
        step = 2;
        return;
      }

      const cur = stageCoords[step];
      pulseEl.setAttribute("cx", String(cur.x));
      pulseEl.setAttribute("cy", String(cur.y));

      if (step === 2 && cycle > 0 && cycle % 3 === 0) {
        pulseEl.setAttribute("fill", "#fb7185");
        if (statusEl) {
          statusEl.textContent = "REVIEW GATE · REJECTED (FAIL-CLOSED)";
          statusEl.classList.add("is-rose");
        }
        failMode = true;
        cycle++;
        return;
      }

      pulseEl.setAttribute("fill", "#34d399");
      if (statusEl) {
        statusEl.textContent = "STAGE " + (step + 1) + "/6 · SEALED EVIDENCE";
        statusEl.classList.remove("is-rose");
      }

      const node = document.getElementById(cur.id);
      if (node) {
        const rect = node.querySelector("rect");
        if (rect) {
          const orig = rect.getAttribute("stroke");
          rect.setAttribute("stroke", "#34d399");
          setTimeout(() => rect.setAttribute("stroke", orig || "rgba(148,163,184,0.4)"), 550);
        }
      }

      step = (step + 1) % stageCoords.length;
      if (step === 0) cycle++;
    }, 1150);
  }

  // 3. Ledger block hover -> highlight cyan link to previous hash
  function bindLedgerHover() {
    const strip = document.getElementById("ledgerStrip");
    if (!strip) return;
    strip.querySelectorAll(".ledger-block").forEach((blk) => {
      const idx = blk.getAttribute("data-idx");
      const link = strip.querySelector('.ledger-link[data-link="' + idx + '"]');
      if (!link) return;
      blk.addEventListener("mouseenter", () => link.classList.add("is-lit"));
      blk.addEventListener("mouseleave", () => link.classList.remove("is-lit"));
      blk.addEventListener("focus", () => link.classList.add("is-lit"));
      blk.addEventListener("blur", () => link.classList.remove("is-lit"));
    });
  }
  bindLedgerHover();

  // 4. Copy buttons
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-copy") || "");
      if (!target) return;
      const text = target.textContent || "";
      if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(() => {
          btn.textContent = "Copied";
          setTimeout(() => { btn.textContent = "Copy"; }, 1600);
        });
      }
    });
  });

  // 5. Client-side "Load your data" for status --json and/or report --json
  const fileInput = document.getElementById("jsonFileInput");
  const loadSampleBtn = document.getElementById("loadRepoSampleBtn");
  const resetBtn = document.getElementById("resetExampleBtn");
  const globalBadge = document.getElementById("globalSourceBadge");
  const statusText = document.getElementById("dataStatusText");

  function setBadges(isReal, label) {
    if (globalBadge) {
      globalBadge.textContent = isReal ? "Your data" : "Example data";
      globalBadge.classList.toggle("is-real", isReal);
    }
    if (statusText) statusText.textContent = label;
    document.querySelectorAll("[data-source-badge]").forEach((b) => {
      b.textContent = isReal ? "Your data" : "Example data";
      b.classList.toggle("is-real", isReal);
    });
  }

  function applyStatusData(st) {
    if (!st || !Array.isArray(st.packets)) return;
    const total = st.packets.length;
    const verified = st.packets.filter((p) => p.stage === "verified").length;
    const sealed = st.packets.filter((p) => p.stage === "sealed" || p.stage === "verified").length;
    const pct = total > 0 ? ((sealed / total) * 100).toFixed(1) : "0.0";

    const kpiRate = document.getElementById("kpiSealRate");
    const kpiSub = document.getElementById("kpiSealSub");
    if (kpiRate) kpiRate.textContent = pct + "%";
    if (kpiSub) kpiSub.textContent = sealed + " sealed / " + total + " packets in " + (st.root || "root");

    const kpiTotal = document.getElementById("kpiBoundaryTotal");
    if (kpiTotal) kpiTotal.textContent = String(total);
    const autoEl = document.getElementById("zoneAutoCount");
    const verEl = document.getElementById("zoneVerCount");
    const humEl = document.getElementById("zoneHumCount");
    if (autoEl) autoEl.textContent = String(total);
    if (verEl) verEl.textContent = String(sealed);
    if (humEl) humEl.textContent = String(verified);
    const verBar = document.getElementById("zoneVerBar");
    const humBar = document.getElementById("zoneHumBar");
    if (verBar) verBar.style.width = (total ? Math.round((sealed / total) * 100) : 0) + "%";
    if (humBar) humBar.style.width = (total ? Math.round((verified / total) * 100) : 0) + "%";

    // Update ledger strip if ledger info present
    if (st.ledger && st.ledger.head_sha256) {
      const strip = document.getElementById("ledgerStrip");
      if (strip) {
        const shortH = st.ledger.head_sha256.slice(0, 4) + "…" + st.ledger.head_sha256.slice(-4);
        strip.innerHTML =
          '<div class="ledger-block" role="listitem" tabindex="0" data-idx="0"><div class="blk-job">GENESIS</div><div class="blk-hash">sha256:0000…0000</div><div class="blk-ts">' + st.ledger.rows + ' rows chained</div></div>' +
          '<div class="ledger-link" data-link="1" aria-hidden="true"></div>' +
          '<div class="ledger-block is-new" role="listitem" tabindex="0" data-idx="1"><div class="blk-job">LEDGER HEAD</div><div class="blk-hash">sha256:' + shortH + '</div><div class="blk-ts">chain=' + (st.ledger.ok ? "PASS" : "FAIL") + '</div></div>';
        bindLedgerHover();
      }
    }
  }

  function applyReportData(rep) {
    if (!rep || typeof rep.rows_total !== "number") return;
    const fp = rep.first_pass_gate_rate != null ? Math.round(rep.first_pass_gate_rate * 100) : 0;
    const rej = rep.review_rejection_rate != null ? Math.round(rep.review_rejection_rate * 100) : 0;
    const pend = Math.max(0, 100 - fp - rej);
    const circ = 452;

    const dPass = document.getElementById("donutPass");
    const dFail = document.getElementById("donutFail");
    const dPend = document.getElementById("donutPending");
    const dPct = document.getElementById("donutCenterPct");
    const dLeg = document.getElementById("donutLegend");

    const passLen = Math.max(0, Math.round((fp / 100) * circ) - 6);
    const failLen = Math.max(0, Math.round((rej / 100) * circ) - 6);
    const pendLen = Math.max(0, Math.round((pend / 100) * circ) - 6);

    if (dPass) dPass.setAttribute("stroke-dasharray", passLen + " " + circ);
    if (dFail) {
      dFail.setAttribute("stroke-dasharray", failLen + " " + circ);
      dFail.setAttribute("stroke-dashoffset", String(-(passLen + 8)));
    }
    if (dPend) {
      dPend.setAttribute("stroke-dasharray", pendLen + " " + circ);
      dPend.setAttribute("stroke-dashoffset", String(-(passLen + failLen + 16)));
    }
    if (dPct) dPct.textContent = rep.first_pass_gate_rate != null ? fp + "%" : "n/a";
    if (dLeg) {
      dLeg.innerHTML =
        '<span style="color:#34d399">● First-pass ' + fp + '%</span> · ' +
        '<span style="color:#fb7185">● Rejected ' + rej + '%</span> · ' +
        '<span style="color:#fbbf24">● Reopens ' + (rep.reopen_count || 0) + '</span>';
    }

    if (rep.median_prereg_to_close_seconds != null) {
      const mins = Math.max(1, Math.round(rep.median_prereg_to_close_seconds / 60));
      const kpiPromo = document.getElementById("kpiPromoTime");
      const kpiPromoSub = document.getElementById("kpiPromoSub");
      if (kpiPromo) kpiPromo.textContent = mins + "m";
      if (kpiPromoSub) kpiPromoSub.textContent = rep.rows_total + " ledger rows analyzed";
    }
  }

  function ingestObjects(objs, sourceDesc) {
    let loaded = 0;
    for (const obj of objs) {
      if (obj && Array.isArray(obj.packets)) {
        applyStatusData(obj);
        loaded++;
      } else if (obj && typeof obj.rows_total === "number") {
        applyReportData(obj);
        loaded++;
      }
    }
    if (loaded > 0) {
      setBadges(true, "Loaded " + sourceDesc + " locally in your browser (never uploaded).");
    } else if (statusText) {
      statusText.textContent = "Unrecognized JSON shape — pass output from sealed-ops status --json or report --json.";
    }
  }

  if (fileInput) {
    fileInput.addEventListener("change", async (e) => {
      const files = Array.from(e.target.files || []);
      if (!files.length) return;
      const parsed = [];
      for (const f of files) {
        try {
          parsed.push(JSON.parse(await f.text()));
        } catch (_) {
          // ignore malformed file
        }
      }
      ingestObjects(parsed, files.map((f) => f.name).join(" + "));
    });
  }

  if (loadSampleBtn) {
    loadSampleBtn.addEventListener("click", async () => {
      try {
        const [st, rep] = await Promise.all([
          fetch("sample-status.json").then((r) => r.json()),
          fetch("sample-report.json").then((r) => r.json()),
        ]);
        ingestObjects([st, rep], "sample-status.json + sample-report.json");
      } catch (_) {
        if (statusText) statusText.textContent = "Serve site/ over HTTP or use Load your data (.json) to inspect local files.";
      }
    });
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      window.location.reload();
    });
  }
})();
