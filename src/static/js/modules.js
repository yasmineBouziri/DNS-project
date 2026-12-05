(function () {
  "use strict";

  const { el, makePill, clearChildren, fetchJson } = window.DnsConsole || {};
  if (!el || !fetchJson) return;

  function renderBarComparison(container, items) {
    clearChildren(container);
    if (!items || !items.length) {
      container.appendChild(el("div", "empty-panel", "Aucune mesure disponible."));
      return;
    }
    const maxVal = Math.max(1, ...items.map((i) => Number(i.max_ms || i.avg_ms || 0)));
    const list = el("div", "bar-chart-list");
    items.forEach((item) => {
      const row = el("div", "bar-chart-row");
      const meta = el("div", "bar-chart-meta mono");
      meta.appendChild(el("span", "", item.label + " (" + item.count + " req)"));
      if (item.avg_ms !== null && item.avg_ms !== undefined) {
        meta.appendChild(
          el(
            "span",
            "cyan",
            "moy " + item.avg_ms + " ms · méd " + item.median_ms + " ms · [" + item.min_ms + "–" + item.max_ms + "]"
          )
        );
      } else {
        meta.appendChild(el("span", "", "Échec / indisponible"));
      }
      row.appendChild(meta);

      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      const pct = item.avg_ms ? Math.max(4, Math.min(100, Math.round((item.avg_ms / maxVal) * 100))) : 0;
      fill.style.width = pct + "%";
      track.appendChild(fill);
      row.appendChild(track);
      list.appendChild(row);
    });
    container.appendChild(list);
  }

  function renderSvgTimeSeries(container, seriesDefs) {
    clearChildren(container);
    const nonEmpty = seriesDefs.filter((s) => s.points && s.points.length > 0);
    if (!nonEmpty.length) {
      container.appendChild(el("div", "empty-panel", "Aucune donnée temporelle retournée par Prometheus."));
      return;
    }

    const w = 520;
    const h = 150;
    const padL = 42;
    const padR = 12;
    const padT = 14;
    const padB = 24;
    const allVals = nonEmpty.flatMap((s) => s.points.map((p) => p.value));
    const minV = Math.min(0, ...allVals);
    const maxV = Math.max(1e-6, ...allVals) * 1.1;

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    svg.style.width = "100%";
    svg.style.height = "160px";

    // Grid lines
    for (let i = 0; i <= 3; i++) {
      const y = padT + ((h - padT - padB) * i) / 3;
      const line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", padL);
      line.setAttribute("x2", w - padR);
      line.setAttribute("y1", y.toFixed(1));
      line.setAttribute("y2", y.toFixed(1));
      line.setAttribute("stroke", "rgba(148,163,184,0.16)");
      line.setAttribute("stroke-width", "1");
      svg.appendChild(line);

      const lbl = document.createElementNS(svgNS, "text");
      const val = maxV - ((maxV - minV) * i) / 3;
      lbl.setAttribute("x", "4");
      lbl.setAttribute("y", (y + 3).toFixed(1));
      lbl.setAttribute("fill", "#94a3b8");
      lbl.setAttribute("font-size", "10");
      lbl.textContent = val >= 10 ? val.toFixed(1) : val.toFixed(2);
      svg.appendChild(lbl);
    }

    nonEmpty.forEach((s) => {
      const pts = s.points;
      const coords = pts.map((p, idx) => {
        const x = padL + (pts.length === 1 ? 0 : ((w - padL - padR) * idx) / (pts.length - 1));
        const ratio = (p.value - minV) / (maxV - minV || 1);
        const y = h - padB - ratio * (h - padT - padB);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      });
      const poly = document.createElementNS(svgNS, "polyline");
      poly.setAttribute("fill", "none");
      poly.setAttribute("stroke", s.color);
      poly.setAttribute("stroke-width", "2");
      poly.setAttribute("points", coords.join(" "));
      svg.appendChild(poly);
    });

    const firstPts = nonEmpty[0].points;
    const tStart = document.createElementNS(svgNS, "text");
    tStart.setAttribute("x", padL);
    tStart.setAttribute("y", h - 5);
    tStart.setAttribute("fill", "#64748b");
    tStart.setAttribute("font-size", "10");
    tStart.textContent = firstPts[0].time + " UTC";
    svg.appendChild(tStart);

    const tEnd = document.createElementNS(svgNS, "text");
    tEnd.setAttribute("x", w - padR - 64);
    tEnd.setAttribute("y", h - 5);
    tEnd.setAttribute("fill", "#64748b");
    tEnd.setAttribute("font-size", "10");
    tEnd.textContent = firstPts[firstPts.length - 1].time + " UTC";
    svg.appendChild(tEnd);

    container.appendChild(svg);

    const legend = el("div", "quick-domain-chips");
    legend.style.marginTop = "0.4rem";
    nonEmpty.forEach((s) => {
      const last = s.points[s.points.length - 1];
      const chip = el("span", "pill pill-neutral mono");
      chip.style.borderColor = s.color;
      chip.textContent = s.label + " : " + last.value;
      legend.appendChild(chip);
    });
    container.appendChild(legend);
  }

  // ==================================================================
  // 1. BIND9, Unbound & Network Controls (existing pages)
  // ==================================================================
  const bindPanel = document.getElementById("bindReplicationPanel");
  const btnRefreshBind9 = document.getElementById("btnRefreshBind9");
  async function loadBind9Status() {
    if (!bindPanel) return;
    if (btnRefreshBind9) {
      btnRefreshBind9.disabled = true;
      btnRefreshBind9.textContent = "Vérification…";
    }
    try {
      const { ok, data } = await fetchJson("/api/bind9/status");
      if (!ok || !data) return;
      const rep = data.replication || {};
      const badge = document.getElementById("bindSyncBadge");
      if (badge) {
        badge.className = "pill " + (rep.in_sync ? "pill-ok" : "pill-warn");
        badge.textContent = rep.status || "Indisponible";
      }
      const p = (data.servers && data.servers.primary) || {};
      const s = (data.servers && data.servers.secondary) || {};
      const pSerial = document.getElementById("bindPrimarySerial");
      const sSerial = document.getElementById("bindSecondarySerial");
      const pSoa = document.getElementById("bindPrimarySoa");
      const sSoa = document.getElementById("bindSecondarySoa");
      const pCfg = document.getElementById("bindPrimaryCfg");
      const mname = document.getElementById("bindSoaMname");
      const timers = document.getElementById("bindSoaTimers");

      if (pSerial) pSerial.textContent = rep.primary_serial ?? "—";
      if (sSerial) sSerial.textContent = rep.secondary_serial ?? "—";
      if (pSoa) pSoa.textContent = (p.soa && p.soa.raw) || p.error || p.state || "Indisponible";
      if (sSoa) sSoa.textContent = (s.soa && s.soa.raw) || s.error || s.state || "Indisponible";
      if (pCfg) {
        pCfg.className = "pill " + (p.config_ok ? "pill-ok" : p.config_ok === false ? "pill-err" : "pill-neutral");
        pCfg.textContent = p.config_ok ? "named-checkconf OK" : p.config_ok === false ? "Config erreur" : "Config —";
      }
      if (p.soa && p.soa.mname && mname) mname.textContent = p.soa.mname + " · " + p.soa.rname;
      if (p.soa && p.soa.refresh && timers) {
        timers.textContent = `Refresh ${p.soa.refresh}s · Retry ${p.soa.retry}s · Expire ${p.soa.expire}s · Min ${p.soa.minimum}s`;
      }
    } finally {
      if (btnRefreshBind9) {
        btnRefreshBind9.disabled = false;
        btnRefreshBind9.textContent = "Inspecter BIND9 & SOA";
      }
    }
  }
  if (bindPanel) {
    loadBind9Status();
    if (btnRefreshBind9) btnRefreshBind9.addEventListener("click", loadBind9Status);
  }

  const btnUnboundInspect = document.getElementById("btnUnboundInspect");
  async function loadUnboundDetails() {
    const portsLine = document.getElementById("unboundPortsLine");
    const ctrlBadge = document.getElementById("unboundCtrlBadge");
    const ctrlOut = document.getElementById("unboundCtrlOutput");
    if (!portsLine) return;
    const { ok, data } = await fetchJson("/api/unbound/status");
    if (!ok || !data) return;
    const ports = data.ports || {};
    portsLine.textContent =
      `53 (DNS): ${ports["53"] ? "UP" : "DOWN"} · 853 (DoT): ${ports["853"] ? "UP" : "DOWN"} · 443 (DoH): ${ports["443"] ? "UP" : "DOWN"}`;
    if (ctrlBadge) {
      ctrlBadge.className = "pill " + (data.active ? "pill-ok" : "pill-err");
      ctrlBadge.textContent = data.active ? "Actif" : data.state || "Indisponible";
    }
    if (ctrlOut && data.error) ctrlOut.textContent = data.error;
  }
  if (btnUnboundInspect) {
    loadUnboundDetails();
    btnUnboundInspect.addEventListener("click", loadUnboundDetails);
  }

  document.querySelectorAll(".btn-dns-ctrl").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = btn.getAttribute("data-ctrl-target");
      const action = btn.getAttribute("data-ctrl-action");
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "…";
      try {
        const { ok, data } = await fetchJson("/api/dns-service/control", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, action }),
        });
        const fb = document.getElementById("bindActionFeedback") || document.getElementById("unboundCtrlOutput");
        if (fb) {
          fb.classList.remove("hidden");
          fb.textContent = ok
            ? `${target} (${action}) → ${data.state}`
            : (data && data.error) || `Échec ${action} sur ${target}`;
        }
        if (bindPanel) loadBind9Status();
        if (btnUnboundInspect) loadUnboundDetails();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  const btnVerifyNetwork = document.getElementById("btnVerifyNetwork");
  if (btnVerifyNetwork) {
    btnVerifyNetwork.addEventListener("click", async () => {
      btnVerifyNetwork.disabled = true;
      btnVerifyNetwork.textContent = "Tests en cours…";
      const badge = document.getElementById("netVerifyBadge");
      const box = document.getElementById("netVerifyList");
      try {
        const { ok, data } = await fetchJson("/api/network/verify", { method: "POST" });
        if (!ok || !data) return;
        if (badge) {
          badge.className = "pill " + (data.all_passed ? "pill-ok" : "pill-warn");
          badge.textContent = `${data.passed} / ${data.total} · ip_forward=${data.router_ip_forward ? "1" : "?"}`;
        }
        clearChildren(box);
        const table = el("table", "data-table");
        const thead = el("thead");
        const hr = el("tr");
        ["Chemin", "Destination", "TTL attendu", "TTL observé", "Résultat"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        table.appendChild(thead);
        const tbody = el("tbody");
        (data.checks || []).forEach((c) => {
          const tr = el("tr");
          tr.appendChild(el("td", "", c.label));
          tr.appendChild(el("td", "mono", c.destination));
          tr.appendChild(el("td", "mono", String(c.expected_ttl)));
          tr.appendChild(el("td", "mono", c.observed_ttl !== null ? String(c.observed_ttl) : "—"));
          const tdRes = el("td");
          tdRes.appendChild(makePill(c.passed ? "PASS" : "FAIL", c.passed ? "ok" : "err"));
          tr.appendChild(tdRes);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        box.appendChild(table);
      } finally {
        btnVerifyNetwork.disabled = false;
        btnVerifyNetwork.textContent = "Tester les chemins réseau";
      }
    });
  }

  // ==================================================================
  // 2. DNSSEC Page
  // ==================================================================
  const dnssecForm = document.getElementById("dnssecQueryForm");
  if (dnssecForm) {
    const errBox = document.getElementById("dnssecErrorBox");
    async function loadDnssecStatus() {
      const btn = document.getElementById("btnRefreshDnssec");
      if (btn) btn.disabled = true;
      try {
        const { ok, data } = await fetchJson("/api/dnssec/status");
        if (!ok || !data) return;
        document.getElementById("dnssecSyncStamp").textContent = "Vérifié " + (data.checked_at || "").slice(11, 19);

        const pPill = document.getElementById("dnssecPrimaryPill");
        pPill.className = "pill " + (data.zone_verified ? "pill-ok" : "pill-err");
        pPill.textContent = data.zone_verified ? "dnssec-verify OK" : "Non vérifiée";
        document.getElementById("dnssecVerifyText").textContent = data.zone_verified ? "Zone signée valide" : "Échec / Indisponible";

        const sPill = document.getElementById("dnssecSecondaryPill");
        sPill.className = "pill " + (data.secondary_ok ? "pill-ok" : "pill-warn");
        sPill.textContent = data.secondary_ok ? "RRSIG répliqué" : "Indisponible";
        document.getElementById("dnssecSecondaryText").textContent = data.secondary_ok ? "Zone signée active" : "Non vérifiée";

        const rPill = document.getElementById("dnssecResolverPill");
        rPill.className = "pill " + (data.resolver_ok ? "pill-ok" : "pill-warn");
        rPill.textContent = data.resolver_ok ? "Validation active" : "Incomplète";
        document.getElementById("dnssecResolverText").textContent =
          data.domain_insecure_present ? "domain-insecure présent !" : data.resolver_ok ? "Ancre DS installée" : "Non vérifiée";

        const tPill = document.getElementById("dnssecTamperPill");
        tPill.className = "pill " + (data.tampered ? "pill-err" : "pill-ok");
        tPill.textContent = data.tampered ? "Zone falsifiée" : "Zone intègre";
        document.getElementById("dnssecTamperText").textContent = data.tampered ? "www falsifié (break)" : "Originale signée";

        const keysBox = document.getElementById("dnssecKeysBox");
        clearChildren(keysBox);
        if (data.dnskeys && data.dnskeys.length) {
          data.dnskeys.forEach((k) => {
            const card = el("div", "mini-stat");
            card.appendChild(el("span", "mono", `${k.role} · ${k.algorithm_name}`));
            card.appendChild(el("span", "mono cyan", k.public_key_preview));
            keysBox.appendChild(card);
          });
        } else {
          keysBox.appendChild(el("div", "empty-panel", "Aucune clé DNSKEY récupérée."));
        }
        document.getElementById("dnssecDsBox").textContent = data.ds_anchor || "Ancre DS introuvable";
        document.getElementById("dnssecPrimaryRrsig").textContent = (data.primary_rrsig || []).join("\n") || "—";
        document.getElementById("dnssecSecondaryRrsig").textContent = (data.secondary_rrsig || []).join("\n") || "—";

        if (data.errors && data.errors.length) {
          errBox.classList.remove("hidden");
          errBox.textContent = data.errors.join(" | ");
        } else {
          errBox.classList.add("hidden");
        }
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    loadDnssecStatus();
    document.getElementById("btnRefreshDnssec").addEventListener("click", loadDnssecStatus);

    document.querySelectorAll(".dnssec-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.getElementById("dnssecDomain").value = chip.getAttribute("data-dom");
        document.getElementById("dnssecRdtype").value = chip.getAttribute("data-type");
        document.getElementById("dnssecCdToggle").checked = chip.getAttribute("data-cd") === "1";
      });
    });

    function renderDnssecQueryResult(res) {
      const stage = document.getElementById("dnssecQueryResult");
      stage.classList.remove("hidden");
      const pill = document.getElementById("dnssecOutcomePill");
      const variant = res.outcome === "validated" ? "ok" : res.outcome === "rejected" ? "err" : "warn";
      pill.className = "pill pill-" + variant;
      pill.textContent =
        res.outcome === "validated" ? "VALIDÉE (AD)" : res.outcome === "rejected" ? "REJETÉE (SERVFAIL)" : "NON VALIDÉE";
      document.getElementById("dnssecResDomain").textContent = `${res.domain} (${res.rdtype})`;
      document.getElementById("dnssecResStatus").textContent = res.dns_status;
      document.getElementById("dnssecResFlags").textContent = "flags: " + ((res.flags || []).join(" ") || "—");
      document.getElementById("dnssecResLatency").textContent = res.query_ms !== null ? res.query_ms + " ms" : "—";
      document.getElementById("dnssecOutcomeExplain").textContent = res.outcome_label;
      document.getElementById("dnssecResAnswers").textContent = (res.answers || []).join("\n") || "(aucune réponse)";
      const sigs = [...(res.rrsigs || []), ...(res.nsecs || [])];
      document.getElementById("dnssecResSigs").textContent = sigs.join("\n") || "(aucune signature RRSIG/NSEC reçue)";
    }

    dnssecForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRunDnssecQuery");
      btn.disabled = true;
      btn.textContent = "Validation…";
      errBox.classList.add("hidden");
      try {
        const { ok, data } = await fetchJson("/api/dnssec/query", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain: document.getElementById("dnssecDomain").value.trim(),
            rdtype: document.getElementById("dnssecRdtype").value,
            check_disabled: document.getElementById("dnssecCdToggle").checked,
          }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Erreur DNSSEC");
        renderDnssecQueryResult(data);
      } catch (err) {
        errBox.classList.remove("hidden");
        errBox.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "Tester DNSSEC";
      }
    });

    async function handleTamper(action) {
      if (action === "break") {
        const okConfirm = window.confirm(
          "Confirmer la falsification temporaire de www.lab.test sur primary (03-tamper-zone.sh break) ? Unbound rejettera la réponse avec SERVFAIL jusqu'à restauration."
        );
        if (!okConfirm) return;
      }
      const box = document.getElementById("dnssecTamperResult");
      box.classList.remove("hidden");
      box.textContent = "Exécution en cours sur primary & resolver…";
      const { ok, data } = await fetchJson("/api/dnssec/tamper", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, confirmed: true }),
      });
      if (!ok || !data) {
        box.textContent = (data && data.error) || "Erreur lors de l'action DNSSEC.";
        return;
      }
      box.textContent = `${data.script_output} · Vérification client : ${data.verification.dns_status} (${data.verification.outcome_label})`;
      renderDnssecQueryResult(data.verification);
      loadDnssecStatus();
    }

    document.getElementById("btnDnssecBreak").addEventListener("click", () => handleTamper("break"));
    document.getElementById("btnDnssecRestore").addEventListener("click", () => handleTamper("restore"));
  }

  // ==================================================================
  // 3. DoT / DoH Page
  // ==================================================================
  const dotDohForm = document.getElementById("dotDohTestForm");
  if (dotDohForm) {
    const errBox = document.getElementById("dotDohErrorBox");
    function setPortPill(id, up) {
      const n = document.getElementById(id);
      if (!n) return;
      n.className = "pill " + (up ? "pill-ok" : "pill-err");
      n.textContent = up ? "Écoute" : "Fermé";
    }

    async function loadDotDohStatus() {
      const { ok, data } = await fetchJson("/api/dot-doh/status");
      if (!ok || !data) return;
      document.getElementById("dotDohSyncStamp").textContent = "Vérifié " + (data.checked_at || "").slice(11, 19);
      const ports = data.ports || {};
      setPortPill("port53Pill", ports["53"]);
      setPortPill("port853Pill", ports["853"]);
      setPortPill("port443Pill", ports["443"]);

      const cert = data.certificate || {};
      const cPill = document.getElementById("certStatusPill");
      cPill.className = "pill " + (cert.subject ? "pill-ok" : "pill-warn");
      cPill.textContent = cert.subject ? "Présent" : "Indisponible";
      if (cert.notafter) document.getElementById("certDatesText").textContent = "Expire : " + cert.notafter;

      const certGrid = document.getElementById("certDetailsGrid");
      clearChildren(certGrid);
      Object.entries(cert).forEach(([k, v]) => {
        const item = el("div", "cert-item");
        item.appendChild(el("span", "", k));
        item.appendChild(el("strong", "", String(v)));
        certGrid.appendChild(item);
      });

      if (data.historical) {
        document.getElementById("histDotDohNote").textContent = data.historical.note;
        renderBarComparison(document.getElementById("histBenchChart"), data.historical.latency_summary);

        const cpuWrap = document.getElementById("histCpuTable");
        clearChildren(cpuWrap);
        const cpuRows = data.historical.cpu_summary || [];
        if (cpuRows.length) {
          const table = el("table", "data-table");
          const thead = el("thead");
          const hr = el("tr");
          ["Mode (archive)", "Ticks", "CPU total (ms)", "CPU / requête (ms)"].forEach((h) => hr.appendChild(el("th", "", h)));
          thead.appendChild(hr);
          table.appendChild(thead);
          const tbody = el("tbody");
          cpuRows.forEach((r) => {
            const tr = el("tr");
            tr.appendChild(el("td", "mono", r.mode));
            tr.appendChild(el("td", "mono", String(r.ticks)));
            tr.appendChild(el("td", "mono", String(r.cpu_total_ms)));
            tr.appendChild(el("td", "mono cyan", String(r.cpu_per_query_ms)));
            tbody.appendChild(tr);
          });
          table.appendChild(tbody);
          cpuWrap.appendChild(table);
        }
      }

      if (data.live_benchmarks && data.live_benchmarks.length) {
        renderBarComparison(document.getElementById("liveBenchChart"), data.live_benchmarks[0].summary);
      }
      if (data.resolver_error) {
        errBox.classList.remove("hidden");
        errBox.textContent = data.resolver_error;
      } else {
        errBox.classList.add("hidden");
      }
    }

    loadDotDohStatus();
    document.getElementById("btnRefreshDotDoh").addEventListener("click", loadDotDohStatus);

    dotDohForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRunDotDohTest");
      btn.disabled = true;
      btn.textContent = "Tests kdig…";
      errBox.classList.add("hidden");
      try {
        const { ok, data } = await fetchJson("/api/dot-doh/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain: document.getElementById("dotDohDomain").value.trim(),
            rdtype: document.getElementById("dotDohRdtype").value,
            verify_ca: document.getElementById("dotDohVerifyCa").checked,
          }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Erreur test DoT/DoH");
        const container = document.getElementById("dotDohLiveResults");
        clearChildren(container);
        (data.results || []).forEach((r) => {
          const card = el("article", "capture-panel");
          const head = el("div", "capture-panel-head");
          head.appendChild(el("h3", "", r.protocol_label));
          head.appendChild(makePill(r.ok ? `${r.dns_status} · En direct` : r.dns_status, r.ok ? "ok" : "err"));
          card.appendChild(head);

          const meta = el("div", "stack-list mono");
          meta.style.fontSize = "0.78rem";
          meta.appendChild(el("div", "cyan", `Latence : ${r.latency_ms !== null ? r.latency_ms + " ms" : "—"} · Taille : ${r.bytes_received ?? "—"} B`));
          if (r.tls_session) meta.appendChild(el("div", "", "TLS : " + r.tls_session));
          if (r.http_session) meta.appendChild(el("div", "", "HTTP : " + r.http_session));
          meta.appendChild(el("div", "", "Flags : " + ((r.flags || []).join(" ") || "—")));
          meta.appendChild(el("div", "", r.answers && r.answers.length ? r.answers.join(" | ") : r.error || "Aucune réponse"));
          card.appendChild(meta);
          container.appendChild(card);
        });
      } catch (err) {
        errBox.classList.remove("hidden");
        errBox.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "Tester les 3 protocoles";
      }
    });

    document.getElementById("dotDohBenchForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRunDotDohBench");
      btn.disabled = true;
      btn.textContent = "Benchmark…";
      errBox.classList.add("hidden");
      try {
        const { ok, data } = await fetchJson("/api/dot-doh/benchmark", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain: document.getElementById("benchDomain").value.trim(),
            count: Number(document.getElementById("benchCount").value),
          }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Erreur benchmark");
        renderBarComparison(document.getElementById("liveBenchChart"), data.summary);
      } catch (err) {
        errBox.classList.remove("hidden");
        errBox.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "Lancer benchmark en direct";
      }
    });
  }

  // ==================================================================
  // 4. Supervision Page (Task 6)
  // ==================================================================
  const supForm = document.getElementById("supScenarioForm");
  if (supForm) {
    const errBox = document.getElementById("supErrorBox");
    async function loadSupOverview() {
      const { ok, data } = await fetchJson("/api/supervision/overview");
      if (!ok || !data) return;
      document.getElementById("supSyncStamp").textContent = "Prom " + (data.checked_at || "").slice(11, 19);
      const pill = document.getElementById("supPromPill");
      pill.className = "pill " + (data.prometheus_ok ? "pill-ok" : "pill-err");
      pill.textContent = data.prometheus_ok ? "Opérationnel" : "Indisponible";
      document.getElementById("supTargetsCount").textContent = `${data.targets_up ?? 0} / ${data.targets_total ?? 0}`;

      const m = data.metrics || {};
      document.getElementById("supUnboundQps").textContent =
        m.unbound_qps !== null && m.unbound_qps !== undefined ? m.unbound_qps.toFixed(2) + " req/s" : "—";
      document.getElementById("supCacheStats").textContent =
        `Hits ${m.unbound_cache_hits_s ?? "—"} /s · Misses ${m.unbound_cache_misses_s ?? "—"} /s`;
      document.getElementById("supUnboundLat").textContent =
        m.unbound_latency_ms !== null && m.unbound_latency_ms !== undefined ? m.unbound_latency_ms.toFixed(2) + " ms" : "—";
      document.getElementById("supBindQps").textContent =
        `BIND9 QPS : ${m.bind_qps !== null && m.bind_qps !== undefined ? m.bind_qps.toFixed(2) + " req/s" : "—"}`;
      document.getElementById("supResCpuMem").textContent =
        `${m.resolver_cpu !== null && m.resolver_cpu !== undefined ? m.resolver_cpu.toFixed(1) + "%" : "—"} / ${m.resolver_mem !== null && m.resolver_mem !== undefined ? m.resolver_mem.toFixed(1) + "%" : "—"}`;
      document.getElementById("supPriCpuMem").textContent =
        `Primary CPU ${m.primary_cpu !== null && m.primary_cpu !== undefined ? m.primary_cpu.toFixed(1) + "%" : "—"}`;

      const svcStrip = document.getElementById("supServicesStrip");
      clearChildren(svcStrip);
      Object.entries(data.services || {}).forEach(([k, v]) => {
        svcStrip.appendChild(makePill(`${k}: ${v.state}`, v.active ? "ok" : "err"));
      });

      const tblWrap = document.getElementById("supTargetsTable");
      clearChildren(tblWrap);
      if (data.targets && data.targets.length) {
        const table = el("table", "data-table");
        const thead = el("thead");
        const hr = el("tr");
        ["Job", "VM", "Instance", "État", "Erreur"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        table.appendChild(thead);
        const tbody = el("tbody");
        data.targets.forEach((t) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", t.job));
          tr.appendChild(el("td", "mono", t.vm));
          tr.appendChild(el("td", "mono", t.instance));
          const tdH = el("td");
          tdH.appendChild(makePill(t.health.toUpperCase(), t.health === "up" ? "ok" : "err"));
          tr.appendChild(tdH);
          tr.appendChild(el("td", "mono", t.last_error || "—"));
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        tblWrap.appendChild(table);
      } else {
        tblWrap.appendChild(el("div", "empty-panel", data.error || "Aucune cible Prometheus récupérée."));
      }

      const gf = data.grafana || {};
      const gfPill = document.getElementById("supGrafanaPill");
      gfPill.className = "pill " + (gf.active ? "pill-ok" : "pill-warn");
      gfPill.textContent = gf.active ? "Actif (:3000)" : gf.status || "Indisponible";
      const gfInfo = document.getElementById("supGrafanaInfo");
      clearChildren(gfInfo);
      gfInfo.appendChild(el("div", "mini-stat mono", `Dashboard : ${gf.title || "—"} (uid: ${gf.uid || "—"})`));
      (gf.panels || []).forEach((p) => {
        const row = el("div", "mini-stat");
        row.appendChild(el("span", "", `${p.id}. ${p.title}`));
        row.appendChild(el("span", "pill pill-neutral mono", p.type));
        gfInfo.appendChild(row);
      });

      if (data.error) {
        errBox.classList.remove("hidden");
        errBox.textContent = data.error;
      } else {
        errBox.classList.add("hidden");
      }
    }

    async function loadTimeseries() {
      const mins = document.getElementById("supRangeMinutes").value;
      const { ok, data } = await fetchJson(`/api/supervision/timeseries?minutes=${encodeURIComponent(mins)}&step=15`);
      if (!ok || !data) return;
      const s = data.series || {};
      renderSvgTimeSeries(document.getElementById("chartPromQps"), [
        { label: "Unbound QPS", points: s.unbound_qps, color: "#22d3ee" },
        { label: "Cache Hits/s", points: s.unbound_hits, color: "#10b981" },
        { label: "BIND9 QPS", points: s.bind_qps, color: "#6366f1" },
      ]);
      renderSvgTimeSeries(document.getElementById("chartPromResources"), [
        { label: "CPU Resolver %", points: s.resolver_cpu, color: "#3b82f6" },
        { label: "RAM Resolver %", points: s.resolver_mem, color: "#f59e0b" },
        { label: "CPU Primary %", points: s.primary_cpu, color: "#10b981" },
      ]);
    }

    function renderDatasetCards(container, items, isLive) {
      clearChildren(container);
      if (!items || !items.length) {
        container.appendChild(el("div", "empty-panel", "Aucun fichier détecté."));
        return;
      }
      items.forEach((d) => {
        const card = el("div", "alert-card");
        const top = el("div", "proposal-head");
        top.appendChild(el("strong", "mono", d.name));
        top.appendChild(makePill(d.exists ? `${d.rows} lignes` : "Absent", d.exists ? (isLive ? "run" : "ok") : "neutral"));
        card.appendChild(top);
        if (d.description) card.appendChild(el("div", "panel-sub", d.description));
        if (d.exists && d.first_timestamp) {
          card.appendChild(el("div", "history-sub mono", `Fenêtre : ${d.first_timestamp} → ${d.last_timestamp}`));
        }
        container.appendChild(card);
      });
    }

    async function loadDatasets() {
      const { ok, data } = await fetchJson("/api/supervision/datasets");
      if (!ok || !data) return;
      renderDatasetCards(document.getElementById("supLiveDatasets"), data.live_vm_datasets, true);
      renderDatasetCards(document.getElementById("supHistDatasets"), data.historical_datasets, false);
    }

    loadSupOverview();
    loadTimeseries();
    loadDatasets();
    async function loadCampaignsAndDegradations() {
      const protoWrap = document.getElementById("supProtocolComparison");
      const campList = document.getElementById("supCampaignsList");
      const degList = document.getElementById("supDegradationsList");
      if (protoWrap && campList) {
        const { ok, data } = await fetchJson("/api/supervision/campaigns");
        if (ok && data) {
          clearChildren(protoWrap);
          const table = el("table", "data-table");
          const thead = el("thead");
          const hr = el("tr");
          ["Protocole", "Campagnes", "Latence moy.", "QPS moy.", "Taille rép.", "Erreurs"].forEach((h) => hr.appendChild(el("th", "", h)));
          thead.appendChild(hr);
          table.appendChild(thead);
          const tbody = el("tbody");
          (data.by_protocol || []).forEach((p) => {
            const tr = el("tr");
            tr.appendChild(el("td", "mono", p.transport.toUpperCase()));
            tr.appendChild(el("td", "mono", String(p.runs)));
            tr.appendChild(el("td", "mono cyan", p.avg_latency_ms !== null ? p.avg_latency_ms + " ms" : "—"));
            tr.appendChild(el("td", "mono", p.avg_qps !== null ? String(p.avg_qps) : "—"));
            tr.appendChild(el("td", "mono", p.avg_response_size !== null ? p.avg_response_size + " B" : "—"));
            tr.appendChild(el("td", "mono", String(p.total_errors)));
            tbody.appendChild(tr);
          });
          table.appendChild(tbody);
          protoWrap.appendChild(table);

          clearChildren(campList);
          const camps = data.campaigns || [];
          const targetCamp = new URLSearchParams(window.location.search).get("campaign");
          if (!camps.length) {
            campList.appendChild(el("div", "empty-panel", "Aucune campagne enregistrée pour le moment."));
          } else {
            camps.slice(0, 15).forEach((c) => {
              const card = el("div", "mini-stat mono");
              if (targetCamp && c.campaign_id === targetCamp) {
                card.style.borderColor = "var(--cyan)";
                card.style.boxShadow = "0 0 0 1px var(--cyan)";
              }
              const prm = c.params || {};
              const prefix = targetCamp && c.campaign_id === targetCamp ? "[RUN CIBLÉ] " : "";
              card.appendChild(el("span", "", `${prefix}${c.campaign_id} · ${prm.source_vm || "client"} · ${prm.transport || "?"} (dnssec=${prm.dnssec ?? 0}) · ${c.windows_count} fen.`));
              card.appendChild(el("span", "cyan", `${c.avg_latency_ms ?? "—"} ms · err=${(c.error_count || 0) + (c.servfail_count || 0)}`));
              campList.appendChild(card);
            });
          }
        }
      }
      if (degList) {
        const { ok, data } = await fetchJson("/api/supervision/degradations");
        clearChildren(degList);
        if (!ok || !data || data.error) {
          degList.appendChild(el("div", "empty-panel", (data && data.error) || "Données VM indisponibles."));
        } else if (!data.events || !data.events.length) {
          degList.appendChild(el("div", "empty-panel", `Aucune panne/dégradation détectée sur ${data.total_windows_inspected} fenêtres.`));
        } else {
          data.events.slice(0, 20).forEach((ev) => {
            const card = el("div", "alert-card mono");
            card.style.fontSize = "0.75rem";
            const top = el("div", "proposal-head");
            top.appendChild(makePill(ev.severity === "err" ? "PANNE / CRITIQUE" : "DÉGRADATION", ev.severity === "err" ? "err" : "warn"));
            top.appendChild(el("span", "", ev.timestamp || ""));
            card.appendChild(top);
            card.appendChild(el("div", "", (ev.reasons || []).join(" · ")));
            degList.appendChild(card);
          });
        }
      }
    }
    loadCampaignsAndDegradations();
    const btnDeg = document.getElementById("btnRefreshDegradations");
    if (btnDeg) btnDeg.addEventListener("click", loadCampaignsAndDegradations);
    document.getElementById("btnRefreshSupervision").addEventListener("click", () => {
      loadSupOverview();
      loadTimeseries();
      loadCampaignsAndDegradations();
    });
    document.getElementById("btnLoadTimeseries").addEventListener("click", loadTimeseries);
    document.getElementById("btnRefreshDatasets").addEventListener("click", loadDatasets);

    function pollSupJob(jobId, onDone) {
      const statusBox = document.getElementById("supJobStatus");
      statusBox.classList.remove("hidden");
      const timer = setInterval(async () => {
        const { ok, data } = await fetchJson("/api/supervision/jobs/" + encodeURIComponent(jobId));
        if (!ok || !data) return;
        statusBox.textContent = `Tâche ${data.kind} (${data.job_id}) : ${data.status} · ${data.elapsed_s} s`;
        if (data.status !== "running") {
          clearInterval(timer);
          onDone(data);
        }
      }, 1200);
    }

    supForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRunScenario");
      btn.disabled = true;
      const srcInput = document.getElementById("scenSourceVm");
      const nxInput = document.getElementById("scenNxRatio");
      const rndInput = document.getElementById("scenRandomSub");
      const { ok, data } = await fetchJson("/api/supervision/scenario", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          source_vm: srcInput ? srcInput.value : "client",
          transport: document.getElementById("scenTransport").value,
          dnssec: Number(document.getElementById("scenDnssec").value),
          duration: Number(document.getElementById("scenDuration").value),
          qps: Number(document.getElementById("scenQps").value),
          qtype: document.getElementById("scenQtype").value,
          nxdomain_ratio: nxInput ? Number(nxInput.value) : 0.2,
          random_subdomain: rndInput ? Boolean(rndInput.checked) : false,
        }),
      });
      if (!ok || !data) {
        btn.disabled = false;
        errBox.classList.remove("hidden");
        errBox.textContent = (data && data.error) || "Impossible de démarrer le scénario.";
        return;
      }
      pollSupJob(data.job_id, (final) => {
        btn.disabled = false;
        if (final.status === "error") {
          errBox.classList.remove("hidden");
          errBox.textContent = final.error;
          return;
        }
        const winWrap = document.getElementById("supScenarioWindows");
        clearChildren(winWrap);
        const rows = (final.result && final.result.windows) || [];
        if (rows.length) {
          const table = el("table", "data-table");
          const hr = el("tr");
          ["window_end", "transport", "dnssec", "client_qps", "avg_latency_ms", "avg_response_size"].forEach((h) =>
            hr.appendChild(el("th", "", h))
          );
          const thead = el("thead");
          thead.appendChild(hr);
          table.appendChild(thead);
          const tbody = el("tbody");
          rows.forEach((w) => {
            const tr = el("tr");
            tr.appendChild(el("td", "mono", w.window_end || w.timestamp));
            tr.appendChild(el("td", "mono", w.transport));
            tr.appendChild(el("td", "mono", w.dnssec));
            tr.appendChild(el("td", "mono", w.client_qps));
            tr.appendChild(el("td", "mono cyan", w.client_avg_latency_ms));
            tr.appendChild(el("td", "mono", w.avg_response_size || "—"));
            tbody.appendChild(tr);
          });
          table.appendChild(tbody);
          winWrap.appendChild(table);
        }
      });
    });

    document.getElementById("btnRunCollect").addEventListener("click", async () => {
      const btn = document.getElementById("btnRunCollect");
      btn.disabled = true;
      const logBox = document.getElementById("supCollectLog");
      logBox.textContent = "Collecte Prometheus en cours sur la VM supervision…";
      const { ok, data } = await fetchJson("/api/supervision/collect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ window: 300, step: 15 }),
      });
      if (!ok || !data) {
        btn.disabled = false;
        logBox.textContent = (data && data.error) || "Erreur lancement collecte.";
        return;
      }
      pollSupJob(data.job_id, (final) => {
        btn.disabled = false;
        if (final.status === "error") {
          logBox.textContent = "ERREUR : " + final.error;
        } else {
          logBox.textContent = (final.result && final.result.stdout) || "Collecte terminée.";
          loadDatasets();
        }
      });
    });
  }

  // ==================================================================
  // 5. ML Detection Page (Task 7)
  // ==================================================================
  const mlDetectForm = document.getElementById("mlDetectForm");
  if (mlDetectForm) {
    let currentMlSource = "historical";
    let cachedLiveRun = null;
    let selectedMlRunId = null;

    function summarizeAlertsClient(alerts) {
      const bySev = {};
      const byType = {};
      (alerts || []).forEach((a) => {
        const s = a.severity || "unknown";
        const t = a.anomaly_type || "unknown";
        bySev[s] = (bySev[s] || 0) + 1;
        byType[t] = (byType[t] || 0) + 1;
      });
      return { total_alerts: (alerts || []).length, by_severity: bySev, by_type: byType };
    }

    function renderMlLiveBox(runData) {
      const liveBox = document.getElementById("mlLiveRunBox");
      if (!liveBox || !runData) return;
      liveBox.classList.remove("hidden");
      clearChildren(liveBox);

      const banner = el(
        "div",
        runData.anomalies_detected > 0 ? "banner-warn" : "banner-info",
        `Exécution ${runData.run_id} (${runData.executed_at || "—"}) sur ${runData.dataset_key} : ${runData.anomalies_detected} anomalie(s) / ${runData.total_observations} observation(s) (modèle: ${runData.model_key}).`
      );
      liveBox.appendChild(banner);

      const rows = runData.detections_preview || [];
      if (!rows.length) return;

      const wrap = el("div", "table-wrap");
      wrap.style.marginTop = "0.75rem";
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const thr = el("tr");
      ["Horodatage", "Transport", "QPS", "NXDOMAIN %", "Latence (ms)", "Score LOF", "Seuil", "Verdict"].forEach((h) => {
        thr.appendChild(el("th", null, h));
      });
      thead.appendChild(thr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      rows.forEach((r) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", r.timestamp || "—"));
        tr.appendChild(el("td", "mono", r.transport || "—"));
        tr.appendChild(el("td", "mono", r.query_rate !== "" ? Number(r.query_rate).toFixed(2) : "—"));
        tr.appendChild(el("td", "mono", r.nxdomain_rate !== "" ? Number(r.nxdomain_rate).toFixed(1) + "%" : "—"));
        tr.appendChild(el("td", "mono", r.avg_latency !== "" ? Number(r.avg_latency).toFixed(1) : "—"));
        tr.appendChild(el("td", "mono cyan", r.anomaly_score !== "" ? Number(r.anomaly_score).toFixed(4) : "—"));
        tr.appendChild(el("td", "mono", r.anomaly_threshold !== "" ? Number(r.anomaly_threshold).toFixed(4) : "—"));
        const tdVer = el("td");
        tdVer.appendChild(
          makePill(
            r.anomaly_detected ? "ANOMALIE (-1)" : "NORMAL (+1)",
            r.anomaly_detected ? "err" : "ok"
          )
        );
        tr.appendChild(tdVer);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      liveBox.appendChild(wrap);
    }

    function applyLiveRunFiltersAndRender(runData) {
      if (!runData) return;
      const sev = document.getElementById("mlFilterSeverity").value;
      const typ = document.getElementById("mlFilterType").value;
      const filtered = (runData.alerts || []).filter((a) => {
        if (sev && a.severity !== sev) return false;
        if (typ && a.anomaly_type !== typ) return false;
        return true;
      });
      const summary = sev || typ ? summarizeAlertsClient(filtered) : runData.summary;
      renderMlAlerts(
        filtered,
        summary,
        `Exécution detect.py (${runData.dataset_key})`,
        `Résultats générés localement par detect.py (run ${runData.run_id} · dataset: ${runData.dataset_label}).`,
        true
      );
    }

    function renderMlRunHistory(runs) {
      const stream = document.getElementById("mlRunHistoryStream");
      const badge = document.getElementById("mlHistoryCountBadge");
      if (badge) badge.textContent = `${(runs || []).length} exécution(s)`;
      if (!stream) return;
      clearChildren(stream);
      if (!runs || !runs.length) {
        stream.appendChild(el("div", "empty-panel", "Aucune détection ML en direct enregistrée pour le moment."));
        return;
      }
      runs.forEach((run) => {
        const card = el("div", "history-card" + (selectedMlRunId === run.run_id ? " is-selected" : ""));
        card.setAttribute("data-ml-run-id", run.run_id);

        const main = el("div", "history-main");
        const top = el("div", "history-top");
        top.appendChild(el("span", "node-dot " + (run.anomalies_detected > 0 ? "dot-err" : "dot-ok")));
        top.appendChild(el("strong", "history-domain", run.dataset_label || run.dataset_key));
        top.appendChild(makePill(run.origin === "pipeline" ? "Pipeline E2E" : "Manuel ML", "neutral"));
        top.appendChild(el("span", "mono history-answer", run.model_key || "lab_without_memory_usage"));
        main.appendChild(top);

        const sub = el("div", "history-sub mono");
        sub.appendChild(el("span", null, run.run_id));
        sub.appendChild(el("span", null, ` · ${(run.executed_at || "—").replace("T", " ")}`));
        sub.appendChild(el("span", null, ` · ${run.normal_observations ?? 0} normal / ${run.anomalies_detected ?? 0} anomalie(s)`));
        main.appendChild(sub);
        card.appendChild(main);

        const right = el("div", "history-right");
        const pills = el("div", "history-pills");
        pills.appendChild(
          makePill(
            `${run.anomalies_detected ?? 0} anomalie(s) / ${run.total_observations ?? 0} obs`,
            (run.anomalies_detected ?? 0) > 0 ? "err" : "ok"
          )
        );
        right.appendChild(pills);

        const btns = el("div", "history-btns");
        const btnInspect = el("button", "btn btn-secondary btn-sm", "Inspecter");
        btnInspect.type = "button";
        btnInspect.addEventListener("click", () => inspectMlRun(run.run_id));
        btns.appendChild(btnInspect);
        right.appendChild(btns);
        card.appendChild(right);

        stream.appendChild(card);
      });
    }

    async function inspectMlRun(runId) {
      const errBox = document.getElementById("mlDetectError");
      if (errBox) errBox.classList.add("hidden");
      const { ok, data } = await fetchJson("/api/ml/runs/" + encodeURIComponent(runId));
      if (!ok || !data) {
        if (errBox) {
          errBox.classList.remove("hidden");
          errBox.textContent = (data && data.error) || "Impossible de charger cette exécution ML.";
        }
        return;
      }
      selectedMlRunId = data.run_id;
      cachedLiveRun = data;
      currentMlSource = "detect_run";
      renderMlLiveBox(data);
      applyLiveRunFiltersAndRender(data);
      document.querySelectorAll("#mlRunHistoryStream [data-ml-run-id]").forEach((row) => {
        row.classList.toggle("is-selected", row.getAttribute("data-ml-run-id") === selectedMlRunId);
      });
    }

    function renderMlAlerts(alerts, summary, originText, subtitleText, isLiveRun) {
      const badge = document.getElementById("mlAlertsOriginBadge");
      badge.className = "pill " + (isLiveRun ? "pill-run" : "pill-neutral");
      badge.textContent = originText;
      document.getElementById("mlAlertsSubtitle").textContent = subtitleText;

      const stats = document.getElementById("mlAlertsStats");
      clearChildren(stats);
      Object.entries((summary && summary.by_severity) || {}).forEach(([sev, cnt]) => {
        const variant = sev === "critical" || sev === "high" ? "err" : sev === "medium" ? "warn" : "neutral";
        stats.appendChild(makePill(`${sev}: ${cnt}`, variant));
      });
      Object.entries((summary && summary.by_type) || {}).forEach(([t, cnt]) => {
        stats.appendChild(makePill(`${t}: ${cnt}`, "neutral"));
      });

      const list = document.getElementById("mlAlertsList");
      clearChildren(list);
      if (!alerts || !alerts.length) {
        list.appendChild(el("div", "empty-panel", "Aucune alerte correspondant aux filtres."));
        return;
      }
      alerts.forEach((a) => {
        const card = el("div", "alert-card");
        const head = el("div", "proposal-head");
        const left = el("div", "inline-actions");
        left.appendChild(el("strong", "mono", a.alert_id));
        const sevVar = a.severity === "critical" || a.severity === "high" ? "err" : a.severity === "medium" ? "warn" : "neutral";
        left.appendChild(makePill(a.severity, sevVar));
        left.appendChild(makePill(a.anomaly_type, "neutral"));
        left.appendChild(makePill(a.transport || "—", "run"));
        head.appendChild(left);
        head.appendChild(el("span", "mono cyan", `score ${a.score} · ${a.timestamp}`));
        card.appendChild(head);

        const feat = a.features || {};
        const details = el(
          "div",
          "history-sub mono",
          `source_ip: ${a.source_ip} · target: ${a.target} · qps: ${feat.qps !== undefined ? Number(feat.qps).toFixed(2) : "—"} · nxdomain: ${feat.nxdomain_rate !== undefined ? Number(feat.nxdomain_rate).toFixed(1) + "%" : "—"}`
        );
        card.appendChild(details);
        list.appendChild(card);
      });
    }

    async function loadMlOverview(refreshOnlyHistory = false) {
      const sev = document.getElementById("mlFilterSeverity").value;
      const typ = document.getElementById("mlFilterType").value;
      const qs = new URLSearchParams();
      if (sev) qs.set("severity", sev);
      if (typ) qs.set("type", typ);
      const { ok, data } = await fetchJson("/api/ml/overview?" + qs.toString());
      if (!ok || !data) return;
      renderMlRunHistory(data.run_history || []);
      if (refreshOnlyHistory) return;
      selectedMlRunId = null;
      const hist = data.historical_alerts || {};
      renderMlAlerts(
        hist.items,
        hist.summary,
        "Historique livré (non en direct)",
        hist.note,
        false
      );
      currentMlSource = "historical";
    }

    loadMlOverview(false);
    const btnRefreshHistory = document.getElementById("btnRefreshMlHistory");
    if (btnRefreshHistory) {
      btnRefreshHistory.addEventListener("click", () => loadMlOverview(true));
    }
    document.getElementById("mlFilterSeverity").addEventListener("change", () => {
      if (currentMlSource === "historical") loadMlOverview(false);
      else if (cachedLiveRun) applyLiveRunFiltersAndRender(cachedLiveRun);
    });
    document.getElementById("mlFilterType").addEventListener("change", () => {
      if (currentMlSource === "historical") loadMlOverview(false);
      else if (cachedLiveRun) applyLiveRunFiltersAndRender(cachedLiveRun);
    });
    document.getElementById("btnShowHistAlerts").addEventListener("click", () => loadMlOverview(false));

    mlDetectForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRunMlDetect");
      const errBox = document.getElementById("mlDetectError");
      btn.disabled = true;
      btn.textContent = "Exécution detect.py…";
      errBox.classList.add("hidden");
      try {
        const { ok, data } = await fetchJson("/api/ml/detect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            dataset: document.getElementById("mlDatasetSelect").value,
            model: document.getElementById("mlModelSelect").value,
          }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Erreur detect.py");
        cachedLiveRun = data;
        selectedMlRunId = data.run_id;
        currentMlSource = "detect_run";
        renderMlLiveBox(data);
        applyLiveRunFiltersAndRender(data);
        await loadMlOverview(true);
      } catch (err) {
        errBox.classList.remove("hidden");
        errBox.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "Exécuter detect.py";
      }
    });

    const dsParam = new URLSearchParams(window.location.search).get("dataset");
    const dsSelect = document.getElementById("mlDatasetSelect");
    if (dsParam && dsSelect && Array.from(dsSelect.options).some((o) => o.value === dsParam && !o.disabled)) {
      dsSelect.value = dsParam;
      const valBtn = document.getElementById("btnValidateMlDataset");
      if (valBtn) valBtn.click();
      mlDetectForm.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
    }
  }

  // ==================================================================
  // 6. Agent IA Page (Dry-Run Strict + Human Validation)
  // ==================================================================
  const agentPendingList = document.getElementById("agentPendingList");
  if (agentPendingList) {
    const errBox = document.getElementById("agentErrorBox");
    const infoBox = document.getElementById("agentInfoBox");

    function renderLogs(containerId, items) {
      const box = document.getElementById(containerId);
      clearChildren(box);
      if (!items || !items.length) {
        box.appendChild(el("div", "empty-panel", "Aucune entrée enregistrée."));
        return;
      }
      items.forEach((entry) => {
        const card = el("div", "alert-card mono");
        card.style.fontSize = "0.75rem";
        const top = el("div", "proposal-head");
        top.appendChild(makePill(entry.event || "event", entry.event === "decision" ? (entry.approved ? "ok" : "warn") : "neutral"));
        top.appendChild(el("span", "", entry.logged_at || ""));
        card.appendChild(top);
        const summary = [
          entry.alert_id ? `alerte=${entry.alert_id}` : null,
          entry.action ? `action=${entry.action}` : null,
          entry.target_ip ? `ip=${entry.target_ip}` : null,
          entry.result ? `résultat=${entry.result}` : null,
          entry.transmitted !== undefined ? `transmises=${entry.transmitted}` : null,
          entry.error ? `err=${entry.error}` : null,
        ].filter(Boolean).join(" · ");
        card.appendChild(el("div", "", summary || JSON.stringify(entry)));
        box.appendChild(card);
      });
    }

    async function loadAgentState() {
      const { ok, data } = await fetchJson("/api/agent-ia/state");
      if (!ok || !data) return;

      document.getElementById("agentPendingCount").textContent = data.pending_count;
      document.getElementById("agentCheckpointCount").textContent = data.completed_checkpoints_count;
      document.getElementById("agentDoneCount").textContent = data.done_files_count;
      document.getElementById("agentInvalidCount").textContent = data.invalid_files_count;
      document.getElementById("agentSeenRelayCount").textContent = data.relay_seen_fingerprints_count;

      const relaySel = document.getElementById("agentRelaySource");
      if (relaySel && data.relay_sources) {
        clearChildren(relaySel);
        data.relay_sources.forEach((s) => {
          const opt = el("option", "", s.label);
          opt.value = s.key;
          if (!s.exists) opt.disabled = true;
          relaySel.appendChild(opt);
        });
      }

      clearChildren(agentPendingList);
      const pending = data.pending_alerts || [];
      if (!pending.length) {
        agentPendingList.appendChild(
          el("div", "empty-panel", "Aucune alerte en attente dans agent-ia/alertes/. Utilisez le relais ci-dessus pour en importer.")
        );
      } else {
        pending.forEach((item) => {
          const al = item.alert;
          const card = el("div", "alert-card");
          const head = el("div", "proposal-head");
          const left = el("div", "inline-actions");
          left.appendChild(el("strong", "mono", al.alert_id));
          left.appendChild(makePill(al.severity, al.severity === "critical" || al.severity === "high" ? "err" : "warn"));
          left.appendChild(makePill(al.anomaly_type, "neutral"));
          left.appendChild(makePill(al.transport || "non précisé", "run"));
          if (item.protected_ip) left.appendChild(makePill("IP PROTÉGÉE", "ok"));
          head.appendChild(left);
          head.appendChild(el("span", "mono", `${item.filename} #${item.index} · IP: ${al.source_ip}`));
          card.appendChild(head);

          const form = el("form", "agent-decision-form");
          const proposals = item.proposals || [];
          proposals.forEach((prop, pIdx) => {
            const pCard = el("div", "proposal-card");
            const pHead = el("div", "proposal-head");
            pHead.appendChild(el("strong", "mono cyan", `${prop.action} → ${prop.target_ip}`));
            pHead.appendChild(makePill(`risque: ${prop.risk}`, prop.risk === "élevé" ? "err" : "neutral"));
            pCard.appendChild(pHead);
            pCard.appendChild(el("div", "panel-sub", prop.explanation));
            pCard.appendChild(el("div", "history-sub", "Justification : " + prop.justification));
            if (prop.command) pCard.appendChild(el("div", "code-box mono", prop.command));

            const radios = el("div", "decision-radios");
            const groupName = `dec_${item.filename}_${item.index}_${pIdx}`;
            const lblYes = el("label", "checkbox-label");
            const rYes = document.createElement("input");
            rYes.type = "radio";
            rYes.name = groupName;
            rYes.value = "true";
            rYes.required = true;
            lblYes.appendChild(rYes);
            lblYes.appendChild(el("span", "", "Approuver [o]ui (dry-run)"));

            const lblNo = el("label", "checkbox-label");
            const rNo = document.createElement("input");
            rNo.type = "radio";
            rNo.name = groupName;
            rNo.value = "false";
            rNo.required = true;
            lblNo.appendChild(rNo);
            lblNo.appendChild(el("span", "", "Refuser [n]on"));

            radios.appendChild(lblYes);
            radios.appendChild(lblNo);
            pCard.appendChild(radios);
            form.appendChild(pCard);
          });

          const submitRow = el("div", "inline-actions");
          submitRow.style.marginTop = "0.65rem";
          const btnSub = el("button", "btn btn-primary btn-sm", "Enregistrer la validation humaine (dry-run)");
          btnSub.type = "submit";
          submitRow.appendChild(btnSub);
          form.appendChild(submitRow);

          form.addEventListener("submit", async (ev) => {
            ev.preventDefault();
            errBox.classList.add("hidden");
            infoBox.classList.add("hidden");
            const decisions = proposals.map((_, pIdx) => {
              const checked = form.querySelector(`input[name="dec_${item.filename}_${item.index}_${pIdx}"]:checked`);
              return checked ? checked.value === "true" : null;
            });
            if (decisions.some((d) => d === null)) {
              errBox.classList.remove("hidden");
              errBox.textContent = "Veuillez choisir Approuver ou Refuser pour chaque action proposée.";
              return;
            }
            btnSub.disabled = true;
            const { ok: decOk, data: decData } = await fetchJson("/api/agent-ia/decide", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                filename: item.filename,
                index: item.index,
                decisions,
                real: false,
              }),
            });
            btnSub.disabled = false;
            if (!decOk || !decData) {
              errBox.classList.remove("hidden");
              errBox.textContent = (decData && decData.error) || "Erreur lors de la validation.";
              return;
            }
            infoBox.classList.remove("hidden");
            infoBox.textContent = `Alerte ${decData.alert_id} validée en mode dry-run (${decData.outcomes.map((o) => o.action + ":" + o.result).join(", ")}).`;
            loadAgentState();
          });

          card.appendChild(form);
          agentPendingList.appendChild(card);
        });
      }

      renderLogs("agentActionsLog", data.actions_log);
      renderLogs("agentTransmissionLog", data.transmission_log);
    }

    loadAgentState();
    document.getElementById("btnRefreshAgentIa").addEventListener("click", loadAgentState);

    document.getElementById("agentRelayForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnRelayAlerts");
      btn.disabled = true;
      errBox.classList.add("hidden");
      infoBox.classList.add("hidden");
      try {
        const { ok, data } = await fetchJson("/api/agent-ia/relay", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ source: document.getElementById("agentRelaySource").value }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Erreur relais");
        infoBox.classList.remove("hidden");
        infoBox.textContent =
          `Relais terminé : ${data.transmitted} transmise(s), ${data.duplicates_skipped} doublon(s) ignoré(s), ${data.invalid_skipped} invalide(s).`;
        loadAgentState();
      } catch (err) {
        errBox.classList.remove("hidden");
        errBox.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  // ==================================================================
  // 7. VM Lifecycle Controls & Service Logs (Automation Page)
  // ==================================================================
  const vmJobBanner = document.getElementById("vmJobBanner");
  const vmErrBanner = document.getElementById("vmErrorBanner");
  function startVmControl(target, action) {
    if ((action === "halt" || action === "reload" || target === "core")) {
      const msg = target === "core"
        ? `Confirmer le démarrage idempotent des 6 VMs principales (${action}) ?`
        : `Confirmer l'action '${action}' sur la VM '${target}' ?`;
      if (!window.confirm(msg)) return;
    }
    if (vmErrBanner) vmErrBanner.classList.add("hidden");
    if (vmJobBanner) {
      vmJobBanner.classList.remove("hidden");
      vmJobBanner.textContent = `Action '${action}' sur '${target}' en cours…`;
    }
    fetchJson("/api/lab/vm/control", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, action, confirmed: true }),
    }).then(({ ok, data }) => {
      if (!ok || !data) {
        if (vmJobBanner) vmJobBanner.classList.add("hidden");
        if (vmErrBanner) {
          vmErrBanner.classList.remove("hidden");
          vmErrBanner.textContent = (data && data.error) || "Erreur contrôle VM.";
        }
        return;
      }
      const timer = setInterval(async () => {
        const res = await fetchJson("/api/lab/vm/jobs/" + encodeURIComponent(data.job_id));
        if (!res.ok || !res.data) return;
        const j = res.data;
        if (vmJobBanner) vmJobBanner.textContent = `${j.message} (${j.elapsed_s} s)`;
        if (j.status !== "running") {
          clearInterval(timer);
          if (j.status === "error" && vmErrBanner) {
            vmErrBanner.classList.remove("hidden");
            vmErrBanner.textContent = j.error;
          }
          const btnCheck = document.getElementById("btnCheckLab");
          if (btnCheck) btnCheck.click();
        }
      }, 1500);
    });
  }

  document.querySelectorAll(".btn-vm-ctrl").forEach((btn) => {
    btn.addEventListener("click", () => {
      startVmControl(btn.getAttribute("data-vm-target"), btn.getAttribute("data-vm-action"));
    });
  });
  const btnStartCoreVms = document.getElementById("btnStartCoreVms");
  if (btnStartCoreVms) {
    btnStartCoreVms.addEventListener("click", () => startVmControl("core", "up"));
  }

  const btnFetchLogs = document.getElementById("btnFetchServiceLogs");
  if (btnFetchLogs) {
    btnFetchLogs.addEventListener("click", async () => {
      const src = document.getElementById("logSourceSelect").value;
      const lines = document.getElementById("logLinesSelect").value;
      const out = document.getElementById("serviceLogsOutput");
      btnFetchLogs.disabled = true;
      out.textContent = "Récupération des journaux via SSH…";
      try {
        const { ok, data } = await fetchJson(`/api/lab/logs?source=${encodeURIComponent(src)}&lines=${encodeURIComponent(lines)}`);
        out.textContent = ok && data ? data.output : (data && data.error) || "Journaux indisponibles.";
      } finally {
        btnFetchLogs.disabled = false;
      }
    });
  }

  const attackerForm = document.getElementById("attackerLaunchForm");
  if (attackerForm) {
    attackerForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const prof = document.getElementById("attackerProfileSelect").value;
      const dur = Number(document.getElementById("attackerDurationSelect").value);
      if (!window.confirm(`Confirmer l'exécution du profil '${prof}' (${dur} s) depuis attacker (10.10.10.40) vers 10.10.10.20 ?`)) {
        return;
      }
      const btn = document.getElementById("btnLaunchAttacker");
      const errBanner = document.getElementById("attackerErrorBanner");
      const jobBanner = document.getElementById("attackerJobBanner");
      const winWrap = document.getElementById("attackerWindowsResult");
      errBanner.classList.add("hidden");
      jobBanner.classList.remove("hidden");
      jobBanner.textContent = "Lancement de l'attaque DNS isolée depuis attacker…";
      clearChildren(winWrap);
      btn.disabled = true;

      const { ok, data } = await fetchJson("/api/lab/attacker/attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: prof, duration: dur, confirmed: true }),
      });
      if (!ok || !data) {
        btn.disabled = false;
        jobBanner.classList.add("hidden");
        errBanner.classList.remove("hidden");
        errBanner.textContent = (data && data.error) || "Impossible de lancer le scénario attacker.";
        return;
      }

      const timer = setInterval(async () => {
        const res = await fetchJson("/api/supervision/jobs/" + encodeURIComponent(data.job_id));
        if (!res.ok || !res.data) return;
        const j = res.data;
        jobBanner.textContent = `Attaque ${prof} (${j.job_id}) : ${j.status} · ${j.elapsed_s} s`;
        if (j.status !== "running") {
          clearInterval(timer);
          btn.disabled = false;
          if (j.status === "error") {
            jobBanner.classList.add("hidden");
            errBanner.classList.remove("hidden");
            errBanner.textContent = j.error;
            return;
          }
          const wins = (j.result && j.result.windows) || [];
          jobBanner.textContent = `Terminé : ${wins.length} fenêtre(s) enregistrée(s) depuis attacker (campagne ${j.job_id}). Analysez-la maintenant dans Détection ML ou Supervision.`;
          if (wins.length) {
            const tbl = el("table", "data-table");
            const thead = el("thead");
            const hr = el("tr");
            ["Fenêtre", "Total req.", "QPS", "Latence moy.", "NXDOMAIN", "Erreur"].forEach((h) => hr.appendChild(el("th", "", h)));
            thead.appendChild(hr);
            tbl.appendChild(thead);
            const tbody = el("tbody");
            wins.forEach((w) => {
              const tr = el("tr");
              tr.appendChild(el("td", "mono", (w.timestamp || "").slice(11, 19)));
              tr.appendChild(el("td", "mono", w.total_queries || "0"));
              tr.appendChild(el("td", "mono cyan", w.client_query_rate || "0"));
              tr.appendChild(el("td", "mono", (w.client_avg_latency_ms || "0") + " ms"));
              tr.appendChild(el("td", "mono", w.client_nxdomain_count || "0"));
              tr.appendChild(el("td", "mono", w.client_error_count || "0"));
              tbody.appendChild(tr);
            });
            tbl.appendChild(tbody);
            winWrap.appendChild(tbl);
          }
        }
      }, 1200);
    });
  }

  // ==================================================================
  // 8. ML Live Dataset Preparation & Compatibility Validation
  // ==================================================================
  const btnPrepareLiveMl = document.getElementById("btnPrepareLiveMl");
  if (btnPrepareLiveMl) {
    async function loadLiveCampaignOptions() {
      const sel = document.getElementById("mlLiveCampaignSelect");
      if (!sel) return;
      const { ok, data } = await fetchJson("/api/supervision/campaigns");
      clearChildren(sel);
      const camps = (ok && data && data.campaigns) || [];
      if (!camps.length) {
        const opt = el("option", "", "Aucune campagne client enregistrée (lancez un scénario dans Supervision)");
        opt.value = "";
        opt.disabled = true;
        opt.selected = true;
        sel.appendChild(opt);
        btnPrepareLiveMl.disabled = true;
      } else {
        btnPrepareLiveMl.disabled = false;
        camps.forEach((c) => {
          const p = c.params || {};
          const opt = el("option", "", `${c.campaign_id} · ${p.transport || "?"} · ${c.windows_count} fen. (${c.recorded_at})`);
          opt.value = c.campaign_id;
          sel.appendChild(opt);
        });
      }
    }
    loadLiveCampaignOptions();

    btnPrepareLiveMl.addEventListener("click", async () => {
      const cid = document.getElementById("mlLiveCampaignSelect").value;
      const fb = document.getElementById("mlPrepareFeedback");
      if (!cid) return;
      btnPrepareLiveMl.disabled = true;
      fb.classList.remove("hidden");
      fb.textContent = "Collecte Prometheus + alignement prepare_ml_dataset.py en cours…";
      try {
        const { ok, data } = await fetchJson("/api/ml/prepare-live", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ campaign_id: cid }),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Échec préparation live");
        fb.textContent =
          `Dataset préparé : ${data.accepted_rows} fenêtre(s) acceptée(s), ${data.rejected_rows} rejetée(s) · ` +
          `Schéma valide=${data.validation.valid} · sklearn=${data.validation.installed_sklearn_version}.`;
        const dsSel = document.getElementById("mlDatasetSelect");
        const liveKey = "live:" + cid;
        if (dsSel && !Array.from(dsSel.options).some((o) => o.value === liveKey)) {
          const opt = el("option", "", `[Collecte réelle] Campagne ${cid} (${data.accepted_rows} fenêtre(s))`);
          opt.value = liveKey;
          dsSel.insertBefore(opt, dsSel.firstChild);
        }
        if (dsSel) dsSel.value = liveKey;
      } catch (err) {
        fb.textContent = "ERREUR : " + err.message;
      } finally {
        btnPrepareLiveMl.disabled = false;
      }
    });
  }

  const btnValidateMl = document.getElementById("btnValidateMlDataset");
  if (btnValidateMl) {
    btnValidateMl.addEventListener("click", async () => {
      const box = document.getElementById("mlValidateBox");
      box.classList.remove("hidden");
      box.textContent = "Vérification des 12 colonnes, valeurs manquantes et scikit-learn…";
      const { ok, data } = await fetchJson("/api/ml/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          dataset: document.getElementById("mlDatasetSelect").value,
          model: document.getElementById("mlModelSelect").value,
        }),
      });
      if (!ok || !data) {
        box.textContent = "ERREUR : " + ((data && data.error) || "Validation impossible");
        return;
      }
      const nulls = Object.entries(data.null_counts || {}).filter(([, v]) => v > 0).map(([k, v]) => `${k}:${v}`).join(", ") || "aucune";
      box.textContent =
        `Compatibilité ${data.valid ? "OK" : "ÉCHEC"} · ${data.rows} lignes · Valeurs manquantes: ${nulls} · ` +
        `sklearn ${data.installed_sklearn_version} (artefact: ${data.expected_sklearn_version}) · ` +
        (data.errors && data.errors.length ? "Erreurs: " + data.errors.join("; ") : "Prêt pour detect.py.");
    });
  }

  // ==================================================================
  // 9. Pipeline E2E Page (11 Verifiable Steps)
  // ==================================================================
  const pipeForm = document.getElementById("pipelineStartForm");
  if (pipeForm) {
    const errBox = document.getElementById("pipelineErrorBox");
    const stepsBox = document.getElementById("pipelineStepsList");
    const humanPanel = document.getElementById("pipelineHumanPanel");
    const humanAlerts = document.getElementById("pipelineHumanAlerts");
    const interactivePanel = document.getElementById("pipelineInteractivePanel");
    const pipeIntStatus = document.getElementById("pipeIntStatus");
    const pipeIntQueriesWrap = document.getElementById("pipeIntQueriesWrap");
    let currentRunId = null;
    let pipeTimer = null;

    document.querySelectorAll(".pipe-preset").forEach((chip) => {
      chip.addEventListener("click", () => {
        const srcEl = document.getElementById("pipeSourceVm");
        const modeEl = document.getElementById("pipeCaptureMode");
        if (srcEl && chip.getAttribute("data-src")) srcEl.value = chip.getAttribute("data-src");
        if (modeEl && chip.getAttribute("data-mode")) modeEl.value = chip.getAttribute("data-mode");
        document.getElementById("pipeTransport").value = chip.getAttribute("data-tr");
        document.getElementById("pipeDnssec").value = chip.getAttribute("data-ds");
        document.getElementById("pipeDuration").value = chip.getAttribute("data-dur");
        document.getElementById("pipeQps").value = chip.getAttribute("data-qps");
        document.getElementById("pipeNxRatio").value = chip.getAttribute("data-nx");
        document.getElementById("pipeRandomSub").checked = chip.getAttribute("data-rnd") === "1";
      });
    });

    function makeStepTable(headers, rows) {
      const wrap = el("div", "step-table-wrap");
      const tbl = el("table", "step-table");
      const thead = el("thead");
      const hr = el("tr");
      headers.forEach((h) => hr.appendChild(el("th", "", h)));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      rows.forEach((r) => {
        const tr = el("tr");
        r.forEach((cell) => tr.appendChild(el("td", "mono", cell === null || cell === undefined || cell === "" ? "—" : String(cell))));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      return wrap;
    }

    function fmtNum(val, decimals = 2) {
      if (val === null || val === undefined || val === "") return "—";
      const n = Number(val);
      return Number.isFinite(n) ? n.toFixed(decimals) : String(val);
    }

    function renderStepEvidence(st) {
      const d = st.details;
      if (!d || typeof d !== "object") return null;
      const ev = el("div", "step-evidence");
      let hasVisual = false;

      if (st.id === "vms_ready" && d.vms) {
        hasVisual = true;
        const chips = el("div", "step-chips-row");
        Object.entries(d.vms).forEach(([vm, state]) => {
          chips.appendChild(makePill(`${vm}: ${state}`, state === "running" ? "ok" : "warn"));
        });
        ev.appendChild(chips);
      } else if (st.id === "dns_services") {
        hasVisual = true;
        const chips = el("div", "step-chips-row");
        Object.entries(d.services || {}).forEach(([k, v]) => {
          chips.appendChild(makePill(`${k}: ${v.state}`, v.active ? "ok" : "err"));
        });
        if (d.probe_dns) {
          const p = d.probe_dns;
          chips.appendChild(makePill(`probe www.lab.test → ${(p.addresses || []).join(", ")} (${p.dns_status || "NOERROR"}, ${p.elapsed_ms ?? "?"} ms)`, "run"));
        }
        ev.appendChild(chips);
      } else if (st.id === "scenario_campaign") {
        hasVisual = true;
        const kpis = el("div", "step-mini-kpis mono");
        kpis.innerHTML = "";
        [
          ["Source", d.source_vm || "client"],
          ["Requêtes", d.total_queries ?? "—"],
          ["Débit moy.", d.avg_qps !== undefined ? `${d.avg_qps} req/s` : "—"],
          ["Latence moy.", d.avg_latency_ms !== undefined ? `${d.avg_latency_ms} ms` : "—"],
          ["NXDOMAIN", d.total_nxdomain ?? 0],
          ["Validées DNSSEC (AD)", d.total_ad ?? 0],
          ["Erreurs", d.total_errors ?? 0],
        ].forEach(([lbl, val]) => {
          const span = el("span", "");
          span.appendChild(document.createTextNode(lbl + ": "));
          span.appendChild(el("strong", "", String(val)));
          kpis.appendChild(span);
        });
        ev.appendChild(kpis);
        if (d.windows_preview && d.windows_preview.length) {
          ev.appendChild(
            makeStepTable(
              ["Fenêtre", "Transport", "Req.", "QPS", "Latence", "NXDOMAIN", "AD", "Err."],
              d.windows_preview.map((w) => [
                (w.timestamp || "").slice(11, 19),
                w.transport || "—",
                w.total_queries,
                fmtNum(w.client_query_rate, 2),
                fmtNum(w.client_avg_latency_ms, 2) + " ms",
                w.client_nxdomain_count || 0,
                w.dnssec_ad_count || 0,
                Number(w.client_error_count || 0) + Number(w.client_servfail_count || 0),
              ])
            )
          );
        }
      } else if (st.id === "prometheus_collect") {
        hasVisual = true;
        const kpis = el("div", "step-mini-kpis mono");
        const span = el("span", "");
        span.appendChild(document.createTextNode("Fenêtres Prometheus rapatriées: "));
        span.appendChild(el("strong", "", String(d.rows_count ?? "—")));
        kpis.appendChild(span);
        ev.appendChild(kpis);
        if (d.recent_windows && d.recent_windows.length) {
          ev.appendChild(
            makeStepTable(
              ["Horodatage", "Unbound QPS", "NXDOMAIN %", "SERVFAIL %", "Erreurs %", "CPU %", "RAM %"],
              d.recent_windows.map((r) => [
                (r.timestamp || "").slice(11, 19),
                fmtNum(r.unbound_qps, 2),
                fmtNum(r.nxdomain_pct, 1) + "%",
                fmtNum(r.servfail_pct, 1) + "%",
                fmtNum(r.error_pct, 1) + "%",
                fmtNum(r.cpu_pct, 1) + "%",
                fmtNum(r.ram_pct, 1) + "%",
              ])
            )
          );
        }
      } else if (st.id === "prepare_data") {
        hasVisual = true;
        const v = d.validation || {};
        const chips = el("div", "step-chips-row");
        chips.appendChild(makePill(`Acceptées: ${d.accepted_rows ?? 0}`, "ok"));
        chips.appendChild(makePill(`Rejetées: ${d.rejected_rows ?? 0}`, (d.rejected_rows || 0) > 0 ? "warn" : "neutral"));
        chips.appendChild(makePill(`sklearn ${v.installed_sklearn_version || "?"} (modèle ${v.expected_sklearn_version || "?"})`, v.sklearn_exact_match ? "ok" : "warn"));
        chips.appendChild(makePill(`Schéma ${v.valid ? "12/12 colonnes OK" : "Erreur"}`, v.valid ? "ok" : "err"));
        ev.appendChild(chips);
        if (d.ml_rows_preview && d.ml_rows_preview.length) {
          ev.appendChild(
            makeStepTable(
              ["Timestamp", "QPS", "NX %", "Err %", "Latence", "CPU %", "Uniq. ratio", "Rép. octets", "Transport", "DNSSEC"],
              d.ml_rows_preview.map((r) => [
                String(r.timestamp || "").slice(11, 19),
                fmtNum(r.query_rate ?? r.qps, 2),
                fmtNum(r.nxdomain_rate, 1),
                fmtNum(r.error_rate, 1),
                fmtNum(r.avg_latency ?? r.latency, 2) + " ms",
                fmtNum(r.cpu_usage, 1) + "%",
                fmtNum(r.unique_domain_ratio, 2),
                fmtNum(r.avg_response_size, 0),
                r.transport,
                r.dnssec,
              ])
            )
          );
        }
      } else if (st.id === "ml_detect") {
        hasVisual = true;
        const chips = el("div", "step-chips-row");
        chips.appendChild(makePill(`Observations: ${d.total_observations ?? 0}`, "neutral"));
        chips.appendChild(makePill(`Anomalies LOF: ${d.anomalies_detected ?? 0}`, (d.anomalies_detected || 0) > 0 ? "err" : "ok"));
        chips.appendChild(makePill(`Normales: ${d.normal_observations ?? 0}`, "ok"));
        ev.appendChild(chips);
        if (d.detections_preview && d.detections_preview.length) {
          ev.appendChild(
            makeStepTable(
              ["Horodatage", "Score LOF", "Seuil calibré", "Verdict", "Type", "Sévérité", "Détail"],
              d.detections_preview.map((r) => {
                const isAnom = String(r.anomaly_detected).toLowerCase() === "true" || String(r.prediction) === "-1";
                return [
                  String(r.timestamp || "").slice(11, 19),
                  fmtNum(r.score, 4),
                  fmtNum(r.threshold, 4),
                  isAnom ? "ANOMALIE (-1)" : "NORMAL (+1)",
                  r.anomaly_type || "—",
                  r.severity || "—",
                  r.anomaly_detail || "Dans la norme calibrée",
                ];
              })
            )
          );
          const hasLowLatencyOnly = d.detections_preview.some(
            (r) => String(r.severity) === "low" && String(r.anomaly_detail || "").includes("high_latency")
          );
          if (hasLowLatencyOnly) {
            ev.appendChild(
              el(
                "div",
                "banner-warn mono",
                "Note modèle LOF : alerte de faible gravité (low / high_latency). En mode interactif, envoyer 1 seule requête isolée ou à latence élevée (cache froid DoT) peut élever le score ; privilégiez 10 à 15 requêtes pour un trafic normal représentatif."
              )
            );
          }
        }
      } else if (st.id === "alerts_generated" && d.alerts && d.alerts.length) {
        hasVisual = true;
        ev.appendChild(
          makeStepTable(
            ["Alert ID", "Sévérité", "Type", "Transport", "Score", "QPS", "NXDOMAIN %", "CPU %"],
            d.alerts.map((a) => {
              const f = a.features || {};
              return [
                a.alert_id,
                a.severity,
                a.anomaly_type,
                a.transport || "—",
                fmtNum(a.score, 4),
                fmtNum(f.qps, 2),
                fmtNum(f.nxdomain_rate, 1) + "%",
                fmtNum(f.cpu_usage, 1) + "%",
              ];
            })
          )
        );
      } else if (st.id === "relay_alerts") {
        hasVisual = true;
        const chips = el("div", "step-chips-row");
        chips.appendChild(makePill(`Transmises: ${d.transmitted ?? 0}`, "ok"));
        chips.appendChild(makePill(`Doublons ignorés: ${d.duplicates_skipped ?? 0}`, "neutral"));
        chips.appendChild(makePill(`Invalides: ${d.invalid_skipped ?? 0}`, (d.invalid_skipped || 0) > 0 ? "warn" : "neutral"));
        if (d.output_file) chips.appendChild(makePill(String(d.output_file).split(/[\\/]/).pop(), "run"));
        ev.appendChild(chips);
      } else if (st.id === "agent_analyze" && d.proposals_preview && d.proposals_preview.length) {
        hasVisual = true;
        const rows = [];
        d.proposals_preview.forEach((al) => {
          (al.proposals || []).forEach((pr) => {
            rows.push([
              al.alert_id,
              al.severity,
              pr.action,
              pr.target_ip,
              pr.risk,
              pr.command || pr.justification,
            ]);
          });
        });
        if (rows.length) {
          ev.appendChild(makeStepTable(["Alerte", "Sévérité", "Action proposée", "Cible", "Risque", "Commande dry-run / Justification"], rows));
        }
      } else if ((st.id === "human_validation" || st.id === "history_recorded") && d.last_decision) {
        hasVisual = true;
        const ld = d.last_decision;
        const chips = el("div", "step-chips-row");
        chips.appendChild(makePill(`Alerte: ${ld.alert_id}`, "neutral"));
        (ld.outcomes || []).forEach((o) => {
          chips.appendChild(makePill(`${o.action}: ${o.result}`, o.approved ? "ok" : "warn"));
        });
        if (ld.file_archived_to) chips.appendChild(makePill(`Archive: ${String(ld.file_archived_to).split(/[\\/]/).pop()}`, "ok"));
        ev.appendChild(chips);
      }

      if (!hasVisual) return null;

      const rawToggle = el("details", "step-raw-toggle");
      rawToggle.appendChild(el("summary", "", "Inspecter les détails bruts JSON"));
      rawToggle.appendChild(el("pre", "code-box mono", JSON.stringify(d, null, 2)));
      ev.appendChild(rawToggle);
      return ev;
    }

    function updateSummaryStrip(run) {
      const strip = document.getElementById("pipeSummaryStrip");
      if (!strip || !run) return;
      strip.classList.remove("hidden");
      const byId = {};
      (run.steps || []).forEach((s) => { byId[s.id] = s; });

      const sc = (byId.scenario_campaign && byId.scenario_campaign.details) || null;
      document.getElementById("pipeSumTrafficPill").textContent = sc ? `${sc.source_vm || "client"} · ${run.params.transport}` : (byId.scenario_campaign ? byId.scenario_campaign.status : "—");
      document.getElementById("pipeSumTrafficVal").textContent = sc ? `${sc.total_queries} req.` : "—";
      document.getElementById("pipeSumTrafficFoot").textContent = sc ? `${sc.avg_qps} req/s · ${sc.avg_latency_ms} ms · ${sc.total_nxdomain} NX` : "En attente de campagne…";

      const pd = (byId.prepare_data && byId.prepare_data.details) || null;
      const pv = (pd && pd.validation) || {};
      document.getElementById("pipeSumDataPill").textContent = pd ? (pv.valid ? "Valide" : "Erreur") : (byId.prepare_data ? byId.prepare_data.status : "—");
      document.getElementById("pipeSumDataVal").textContent = pd ? `${pd.accepted_rows} / ${(pd.accepted_rows || 0) + (pd.rejected_rows || 0)} fen.` : "—";
      document.getElementById("pipeSumDataFoot").textContent = pd ? `sklearn ${pv.installed_sklearn_version || "?"} · 12 colonnes` : "Alignement Prometheus ↔ Client";

      const ml = (byId.ml_detect && byId.ml_detect.details) || null;
      const firstDet = ml && ml.detections_preview && ml.detections_preview[0];
      const mlPillEl = document.getElementById("pipeSumMlPill");
      mlPillEl.textContent = ml ? ((ml.anomalies_detected || 0) > 0 ? "Anomalie" : "Normal") : (byId.ml_detect ? byId.ml_detect.status : "—");
      mlPillEl.className = "pill " + (ml ? ((ml.anomalies_detected || 0) > 0 ? "pill-err" : "pill-ok") : "pill-neutral");
      document.getElementById("pipeSumMlVal").textContent = ml ? `${ml.anomalies_detected} / ${ml.total_observations}` : "—";
      document.getElementById("pipeSumMlFoot").textContent = firstDet ? `score ${fmtNum(firstDet.score, 4)} vs seuil ${fmtNum(firstDet.threshold, 4)}` : "Modèle LOF (sans réentraînement)";

      const rel = (byId.relay_alerts && byId.relay_alerts.details) || null;
      const hist = (byId.history_recorded && byId.history_recorded.details) || null;
      document.getElementById("pipeSumIaPill").textContent = run.status === "awaiting_human" ? "Validation" : (hist ? "Journalisé" : "Dry-run");
      document.getElementById("pipeSumIaVal").textContent = rel ? `${rel.transmitted} relayée(s)` : (ml && ml.anomalies_detected === 0 ? "0 alerte" : "—");
      document.getElementById("pipeSumIaFoot").textContent = hist && hist.last_decision ? `Décision ${hist.last_decision.alert_id}` : (run.status === "awaiting_human" ? "Approuver / Refuser ci-dessous" : "actions.jsonl");
    }

    function syncRunSelector(runsList, currentId) {
      const sel = document.getElementById("pipeRunSelect");
      if (!sel || !runsList || !runsList.length) return;
      clearChildren(sel);
      runsList.forEach((r) => {
        const opt = el("option", "", `${r.run_id} · ${r.params.source_vm || "client"} · ${r.params.transport} · ${r.status}`);
        opt.value = r.run_id;
        if (r.run_id === currentId) opt.selected = true;
        sel.appendChild(opt);
      });
    }

    function renderPipelineRun(run) {
      if (!run) return;
      currentRunId = run.run_id;
      document.getElementById("pipeRunIdBadge").textContent = run.run_id;
      const pill = document.getElementById("pipeOverallPill");
      const map = {
        running: ["En cours", "run"],
        awaiting_user_queries: ["Requêtes utilisateur en direct", "warn"],
        awaiting_human: ["Validation humaine requise", "warn"],
        completed: ["Terminé", "ok"],
        completed_no_alerts: ["Terminé (0 anomalie)", "ok"],
        error: ["Arrêté en erreur", "err"],
      };
      const [lbl, variant] = map[run.status] || [run.status, "neutral"];
      pill.className = "pill pill-" + variant;
      pill.textContent = lbl;
      document.getElementById("pipeOverallSub").textContent = run.error
        ? `Arrêt à l'étape ${run.failed_step} : ${run.error}`
        : `Démarré ${run.started_at} · Mode=${run.params.capture_mode || "auto"}, Source=${run.params.source_vm || "client"}, Transport=${run.params.transport}, DNSSEC=${run.params.dnssec}`;

      const crossLinks = document.getElementById("pipeCrossLinks");
      if (crossLinks) {
        crossLinks.classList.remove("hidden");
        const supLink = document.getElementById("linkToSupervision");
        const mlLink = document.getElementById("linkToMlDetection");
        if (supLink) supLink.href = `/supervision?campaign=${encodeURIComponent(run.run_id)}`;
        if (mlLink) mlLink.href = `/ml-detection?dataset=${encodeURIComponent("live:" + run.run_id)}`;
      }

      if (interactivePanel) {
        if (run.status === "awaiting_user_queries") {
          const wasHidden = interactivePanel.classList.contains("hidden");
          interactivePanel.classList.remove("hidden");
          if (wasHidden) {
            const itTr = document.getElementById("pipeIntTransport");
            const itDs = document.getElementById("pipeIntDnssec");
            if (itTr) itTr.value = run.params.transport || "classic";
            if (itDs) itDs.checked = Number(run.params.dnssec) === 1;
          }
          const iqs = run.interactive_queries || [];
          clearChildren(pipeIntQueriesWrap);
          if (!iqs.length) {
            pipeIntQueriesWrap.appendChild(el("div", "empty-panel", "Aucune requête envoyée pour l'instant. Utilisez les raccourcis ou le formulaire ci-dessus."));
          } else {
            pipeIntQueriesWrap.appendChild(
              makeStepTable(
                ["Heure", "Domaine", "Type", "Transport", "Statut DNS", "Latence", "AD", "Taille"],
                iqs.slice(-15).reverse().map((q) => [
                  (q.sent_iso || "").slice(11, 19),
                  q.domain,
                  q.rdtype,
                  q.transport,
                  q.rcode_name || q.rcode,
                  fmtNum(q.latency_ms, 2) + " ms",
                  q.ad_flag ? "AD" : "—",
                  q.size_bytes !== null && q.size_bytes !== undefined ? q.size_bytes + " B" : "—",
                ])
              )
            );
          }
        } else {
          interactivePanel.classList.add("hidden");
        }
      }

      updateSummaryStrip(run);

      const openRawIds = new Set(
        Array.from(stepsBox.querySelectorAll(".step-row[data-step-id] .step-raw-toggle[open]")).map((d) =>
          d.closest(".step-row").getAttribute("data-step-id")
        )
      );

      clearChildren(stepsBox);
      (run.steps || []).forEach((st) => {
        const row = el("div", `step-row step-${st.status}`);
        row.setAttribute("data-step-id", st.id);
        const head = el("div", "step-row-head");
        const left = el("div", "");
        left.appendChild(el("strong", "", st.label));
        left.appendChild(el("div", "panel-sub mono", st.message));
        head.appendChild(left);
        const stVar = st.status === "completed" ? "ok" : st.status === "error" ? "err" : st.status === "running" ? "run" : "neutral";
        head.appendChild(makePill(st.status.toUpperCase(), stVar));
        row.appendChild(head);

        const evidenceEl = renderStepEvidence(st);
        if (evidenceEl) {
          if (openRawIds.has(st.id)) {
            const det = evidenceEl.querySelector(".step-raw-toggle");
            if (det) det.setAttribute("open", "");
          }
          row.appendChild(evidenceEl);
        }
        stepsBox.appendChild(row);
      });

      const pending = run.pending_alerts || [];
      if (run.status === "awaiting_human" && pending.length) {
        humanPanel.classList.remove("hidden");
        clearChildren(humanAlerts);
        pending.forEach((item) => {
          const al = item.alert;
          const card = el("div", "alert-card");
          const head = el("div", "proposal-head");
          head.appendChild(el("strong", "mono", `${al.alert_id} · ${al.anomaly_type} (${al.severity})`));
          head.appendChild(el("span", "mono", `IP: ${al.source_ip} · transport: ${al.transport || "—"}`));
          card.appendChild(head);

          const form = el("form", "");
          const proposals = item.proposals || [];
          proposals.forEach((prop, pIdx) => {
            const pCard = el("div", "proposal-card");
            pCard.appendChild(el("div", "mono cyan", `${prop.action} → ${prop.target_ip} (risque: ${prop.risk})`));
            pCard.appendChild(el("div", "panel-sub", prop.justification));
            const radios = el("div", "decision-radios");
            const gName = `pdec_${item.filename}_${item.index}_${pIdx}`;
            const lY = el("label", "checkbox-label");
            const rY = document.createElement("input");
            rY.type = "radio"; rY.name = gName; rY.value = "true"; rY.required = true;
            lY.appendChild(rY); lY.appendChild(el("span", "", "Approuver (dry-run)"));
            const lN = el("label", "checkbox-label");
            const rN = document.createElement("input");
            rN.type = "radio"; rN.name = gName; rN.value = "false"; rN.required = true;
            lN.appendChild(rN); lN.appendChild(el("span", "", "Refuser"));
            radios.appendChild(lY); radios.appendChild(lN);
            pCard.appendChild(radios);
            form.appendChild(pCard);
          });
          const btnSub = el("button", "btn btn-primary btn-sm", "Valider (dry-run)");
          btnSub.type = "submit";
          btnSub.style.marginTop = "0.55rem";
          form.appendChild(btnSub);

          form.addEventListener("submit", async (ev) => {
            ev.preventDefault();
            const decisions = proposals.map((_, pIdx) => {
              const chk = form.querySelector(`input[name="pdec_${item.filename}_${item.index}_${pIdx}"]:checked`);
              return chk ? chk.value === "true" : null;
            });
            if (decisions.some((d) => d === null)) return;
            btnSub.disabled = true;
            const { ok, data } = await fetchJson(`/api/pipeline/runs/${encodeURIComponent(run.run_id)}/validate`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ filename: item.filename, index: item.index, decisions, real: false }),
            });
            if (ok && data && data.run) renderPipelineRun(data.run);
          });
          card.appendChild(form);
          humanAlerts.appendChild(card);
        });
      } else {
        humanPanel.classList.add("hidden");
      }
    }

    function refreshRunsList(selectedId) {
      fetchJson("/api/pipeline/runs").then(({ ok, data }) => {
        if (ok && data && data.runs && data.runs.length) {
          syncRunSelector(data.runs, selectedId || data.runs[0].run_id);
        }
      });
    }

    const pipeRunSelect = document.getElementById("pipeRunSelect");
    if (pipeRunSelect) {
      pipeRunSelect.addEventListener("change", async () => {
        const rid = pipeRunSelect.value;
        if (!rid) return;
        const { ok, data } = await fetchJson("/api/pipeline/runs/" + encodeURIComponent(rid));
        if (ok && data) {
          renderPipelineRun(data);
          if (data.status === "running") pollPipeline(data.run_id);
        }
      });
    }

    function pollPipeline(runId) {
      if (pipeTimer) clearInterval(pipeTimer);
      pipeTimer = setInterval(async () => {
        const { ok, data } = await fetchJson("/api/pipeline/runs/" + encodeURIComponent(runId));
        if (!ok || !data) return;
        renderPipelineRun(data);
        if (data.status !== "running") {
          clearInterval(pipeTimer);
          pipeTimer = null;
          document.getElementById("btnStartPipeline").disabled = false;
          refreshRunsList(data.run_id);
        }
      }, 1500);
    }

    fetchJson("/api/pipeline/runs").then(({ ok, data }) => {
      if (ok && data && data.runs && data.runs.length) {
        syncRunSelector(data.runs, data.runs[0].run_id);
        renderPipelineRun(data.runs[0]);
        if (data.runs[0].status === "running") pollPipeline(data.runs[0].run_id);
      }
    });

    async function sendInteractiveBatch(payload) {
      if (!currentRunId) return;
      const btn = document.getElementById("btnPipeSendQuery");
      btn.disabled = true;
      pipeIntStatus.classList.remove("hidden");
      pipeIntStatus.textContent = `Envoi de ${payload.count} requête(s) réelle(s) vers 10.10.10.20…`;
      try {
        const { ok, data } = await fetchJson(`/api/pipeline/runs/${encodeURIComponent(currentRunId)}/query`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!ok || !data) throw new Error((data && data.error) || "Échec envoi requête interactive.");
        pipeIntStatus.textContent = `Envoyées : ${data.sent.length} · Total dans la fenêtre : ${data.total_queries} requête(s).`;
        if (data.run) renderPipelineRun(data.run);
      } catch (err) {
        pipeIntStatus.textContent = "ERREUR : " + err.message;
      } finally {
        btn.disabled = false;
      }
    }

    document.querySelectorAll(".pipe-int-quick").forEach((btn) => {
      btn.addEventListener("click", () => {
        sendInteractiveBatch({
          domain: btn.getAttribute("data-dom"),
          rdtype: btn.getAttribute("data-qt"),
          transport: document.getElementById("pipeIntTransport").value,
          dnssec: document.getElementById("pipeIntDnssec").checked ? 1 : 0,
          count: Number(btn.getAttribute("data-cnt")),
          random_subdomain: btn.getAttribute("data-rnd") === "1",
        });
      });
    });

    const pipeIntForm = document.getElementById("pipeInteractiveForm");
    if (pipeIntForm) {
      pipeIntForm.addEventListener("submit", (e) => {
        e.preventDefault();
        sendInteractiveBatch({
          domain: document.getElementById("pipeIntDomain").value.trim(),
          rdtype: document.getElementById("pipeIntQtype").value,
          transport: document.getElementById("pipeIntTransport").value,
          dnssec: document.getElementById("pipeIntDnssec").checked ? 1 : 0,
          count: Number(document.getElementById("pipeIntCount").value || 1),
          random_subdomain: document.getElementById("pipeIntRandomSub").checked,
        });
      });
    }

    const btnFinishInt = document.getElementById("btnPipeFinishInteractive");
    if (btnFinishInt) {
      btnFinishInt.addEventListener("click", async () => {
        if (!currentRunId) return;
        btnFinishInt.disabled = true;
        pipeIntStatus.classList.remove("hidden");
        pipeIntStatus.textContent = "Clôture de la fenêtre et alignement Prometheus (0–25 s)…";
        const { ok, data } = await fetchJson(`/api/pipeline/runs/${encodeURIComponent(currentRunId)}/finish-queries`, {
          method: "POST",
        });
        btnFinishInt.disabled = false;
        if (!ok || !data) {
          pipeIntStatus.textContent = "ERREUR : " + ((data && data.error) || "Impossible de clôturer.");
          return;
        }
        if (data.run) {
          renderPipelineRun(data.run);
          pollPipeline(data.run.run_id);
        }
      });
    }

    pipeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const autoStart = document.getElementById("pipeAutoStartVms").checked;
      if (autoStart && !window.confirm("Confirmer le démarrage automatique des VMs manquantes si nécessaire ?")) {
        return;
      }
      errBox.classList.add("hidden");
      const btn = document.getElementById("btnStartPipeline");
      btn.disabled = true;
      const captureMode = (document.getElementById("pipeCaptureMode") || {}).value || "auto";
      const { ok, data } = await fetchJson("/api/pipeline/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          capture_mode: captureMode,
          source_vm: (document.getElementById("pipeSourceVm") || {}).value || "client",
          transport: document.getElementById("pipeTransport").value,
          dnssec: Number(document.getElementById("pipeDnssec").value),
          duration: Number(document.getElementById("pipeDuration").value),
          qps: Number(document.getElementById("pipeQps").value),
          nxdomain_ratio: Number(document.getElementById("pipeNxRatio").value),
          qtype: document.getElementById("pipeQtype").value,
          random_subdomain: document.getElementById("pipeRandomSub").checked,
          auto_start_vms: autoStart,
          confirmed: autoStart,
        }),
      });
      if (!ok || !data) {
        btn.disabled = false;
        errBox.classList.remove("hidden");
        errBox.textContent = (data && data.error) || "Impossible de lancer le pipeline.";
        return;
      }
      renderPipelineRun(data);
      refreshRunsList(data.run_id);
      pollPipeline(data.run_id);
    });
  }
})();
