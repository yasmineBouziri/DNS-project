(function () {
  "use strict";

  let currentWiresharkAvailable = false;

  // ------------------------------------------------------------------
  // DOM Utilities
  // ------------------------------------------------------------------
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makePill(label, variant) {
    return el("span", "pill pill-" + variant, label);
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function fetchJson(url, options) {
    const resp = await fetch(url, options);
    let data = null;
    try {
      data = await resp.json();
    } catch (_e) {
      data = null;
    }
    return { ok: resp.ok, status: resp.status, data };
  }

  window.DnsConsole = {
    el,
    makePill,
    clearChildren,
    fetchJson,
  };

  // ------------------------------------------------------------------
  // Light / Dark Theme Toggle
  // ------------------------------------------------------------------
  const btnThemeToggle = document.getElementById("btnThemeToggle");
  function syncThemeBtn() {
    if (!btnThemeToggle) return;
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    btnThemeToggle.textContent = isLight ? "Mode sombre" : "Mode clair";
  }
  syncThemeBtn();
  if (btnThemeToggle) {
    btnThemeToggle.addEventListener("click", () => {
      const isLight = document.documentElement.getAttribute("data-theme") === "light";
      if (isLight) {
        document.documentElement.removeAttribute("data-theme");
        try { localStorage.setItem("dns_console_theme", "dark"); } catch (_e) {}
      } else {
        document.documentElement.setAttribute("data-theme", "light");
        try { localStorage.setItem("dns_console_theme", "light"); } catch (_e) {}
      }
      syncThemeBtn();
    });
  }

  // ------------------------------------------------------------------
  // Mobile Sidebar
  // ------------------------------------------------------------------
  const sidebar = document.getElementById("sidebar");
  const menuToggle = document.getElementById("menuToggle");
  const sidebarClose = document.getElementById("sidebarClose");
  if (menuToggle && sidebar) {
    menuToggle.addEventListener("click", () => sidebar.classList.add("open"));
  }
  if (sidebarClose && sidebar) {
    sidebarClose.addEventListener("click", () => sidebar.classList.remove("open"));
  }

  // ------------------------------------------------------------------
  // Quick Domain Chips
  // ------------------------------------------------------------------
  document.querySelectorAll("[data-fill-domain]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const form = document.querySelector(".dns-query-form");
      if (!form) return;
      const domInput = form.querySelector("[name='domain']");
      const typeSelect = form.querySelector("[name='rdtype']");
      if (domInput) domInput.value = chip.getAttribute("data-fill-domain");
      if (typeSelect && chip.getAttribute("data-fill-type")) {
        typeSelect.value = chip.getAttribute("data-fill-type");
      }
    });
  });

  document.querySelectorAll("[data-cap-domain]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const domInput = document.getElementById("captureDomain");
      const typeSelect = document.getElementById("captureRdtype");
      if (domInput) domInput.value = chip.getAttribute("data-cap-domain");
      if (typeSelect && chip.getAttribute("data-cap-type")) {
        typeSelect.value = chip.getAttribute("data-cap-type");
      }
    });
  });

  document.querySelectorAll("[data-cap-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const filterInput = document.getElementById("captureFilter");
      if (filterInput) filterInput.value = chip.getAttribute("data-cap-filter");
    });
  });

  const capFilterField = document.getElementById("captureFilter");
  if (capFilterField) {
    const urlFilter = new URLSearchParams(window.location.search).get("filter");
    if (urlFilter) capFilterField.value = urlFilter;
  }

  // ------------------------------------------------------------------
  // Automatic Lab Overview Sync (VMs + DNS Services)
  // ------------------------------------------------------------------
  const btnCheckLab = document.getElementById("btnCheckLab");
  const labSyncStamp = document.getElementById("labSyncStamp");
  const labAutoMarker = document.querySelector("[data-lab-auto]");
  let labPollTimer = null;

  function applyLabSnapshot(snap) {
    if (!snap) return;

    if (labSyncStamp) {
      if (snap.refreshing) {
        labSyncStamp.textContent = "Synchro…";
      } else if (snap.checked_at) {
        labSyncStamp.textContent = "Synchro " + snap.checked_at.slice(11, 19);
      }
    }

    // Update VM KPI & topology nodes when checked
    if (snap.vms_ok !== null && snap.vms_ok !== undefined) {
      const vms = snap.vms || {};
      const vmsDisplay = snap.vms_display || {};
      document.querySelectorAll("[data-vm-state]").forEach((st) => {
        const vmName = st.getAttribute("data-vm-state");
        const dot = document.querySelector('[data-vm-dot="' + vmName + '"]');
        const disp = vmsDisplay[vmName];
        const state = vms[vmName];

        if (!snap.vms_ok) {
          st.textContent = "erreur";
          if (dot) dot.className = "node-dot dot-err";
        } else if (disp) {
          st.textContent = disp.label;
          if (dot) dot.className = "node-dot " + disp.dot;
        } else if (state === "running") {
          st.textContent = "Opérationnelle";
          if (dot) dot.className = "node-dot dot-ok";
        } else if (state === "saved") {
          st.textContent = "Suspendue (saved)";
          if (dot) dot.className = "node-dot dot-warn";
        } else if (state === "poweroff" || state === "stopped" || state === "aborted") {
          st.textContent = "Arrêtée (" + state + ")";
          if (dot) dot.className = "node-dot dot-err";
        } else if (state === "not_created" || state === "not created") {
          st.textContent = "Non créée";
          if (dot) dot.className = "node-dot dot-muted";
        } else if (state) {
          st.textContent = state;
          if (dot) dot.className = "node-dot dot-warn";
        } else {
          st.textContent = "Inconnu";
          if (dot) dot.className = "node-dot dot-muted";
        }
      });

      const kpiVmCount = document.getElementById("kpiVmCount");
      const kpiVmPill = document.getElementById("kpiVmPill");
      if (kpiVmCount) {
        kpiVmCount.textContent = snap.vms_ok
          ? snap.vms_running + " / " + snap.vms_total
          : "Erreur";
      }
      if (kpiVmPill) {
        if (!snap.vms_ok) {
          kpiVmPill.className = "pill pill-err";
          kpiVmPill.textContent = "Erreur";
        } else if (snap.vms_running > 0 && (snap.vms_saved || 0) === 0 && (snap.vms_stopped || 0) === 0) {
          kpiVmPill.className = "pill pill-ok";
          kpiVmPill.textContent = "Opérationnel";
        } else if (snap.vms_running > 0) {
          kpiVmPill.className = "pill pill-warn";
          kpiVmPill.textContent = "Partiel";
        } else {
          kpiVmPill.className = "pill pill-err";
          kpiVmPill.textContent = "Indisponible";
        }
      }
    }

    // Update DNS Services KPI & server cards
    const services = snap.services || {};
    if (snap.services_active !== null && snap.services_active !== undefined) {
      Object.keys(services).forEach((key) => {
        const svc = services[key];
        document.querySelectorAll('[data-service-badge="' + key + '"]').forEach((b) => {
          b.className = "pill " + (svc.active ? "pill-ok" : "pill-warn");
          b.textContent = svc.active ? "Opérationnel (" + svc.state + ")" : svc.state;
        });
        const stateTxt = document.querySelector('[data-service-state-text="' + key + '"]');
        if (stateTxt) {
          stateTxt.textContent = "systemd · " + svc.state;
        }
      });

      const kpiSvcCount = document.getElementById("kpiSvcCount");
      const kpiSvcPill = document.getElementById("kpiSvcPill");
      if (kpiSvcCount) {
        kpiSvcCount.textContent = snap.services_active + " / " + snap.services_total;
      }
      if (kpiSvcPill) {
        kpiSvcPill.className =
          "pill " +
          (snap.services_active === snap.services_total
            ? "pill-ok"
            : snap.services_active > 0
              ? "pill-warn"
              : "pill-err");
        kpiSvcPill.textContent =
          snap.services_active === snap.services_total
            ? "Tous actifs"
            : snap.services_active > 0
              ? "Partiel"
              : "Inactif";
      }
    }
  }

  async function syncLabOverview(force) {
    try {
      const url = force ? "/api/lab/overview?force=1" : "/api/lab/overview";
      const { ok, data } = await fetchJson(url);
      if (!ok || !data) return;

      applyLabSnapshot(data);

      if (data.refreshing) {
        if (!labPollTimer) {
          labPollTimer = setInterval(async () => {
            const res = await fetchJson("/api/lab/overview");
            if (!res.ok || !res.data) return;
            applyLabSnapshot(res.data);
            if (!res.data.refreshing) {
              clearInterval(labPollTimer);
              labPollTimer = null;
              if (btnCheckLab) {
                btnCheckLab.disabled = false;
                btnCheckLab.textContent = "Actualiser";
              }
            }
          }, 1500);
        }
      } else if (btnCheckLab) {
        btnCheckLab.disabled = false;
        btnCheckLab.textContent = "Actualiser";
      }
    } catch (_err) {
      if (btnCheckLab) {
        btnCheckLab.disabled = false;
        btnCheckLab.textContent = "Actualiser";
      }
    }
  }

  if (labAutoMarker) {
    syncLabOverview(false);
  }

  if (btnCheckLab) {
    btnCheckLab.addEventListener("click", () => {
      btnCheckLab.disabled = true;
      btnCheckLab.textContent = "Synchro…";
      if (labSyncStamp) labSyncStamp.textContent = "Synchro…";
      syncLabOverview(true);
    });
  }

  // ------------------------------------------------------------------
  // Direct DNS Query Forms (DNS classique & Resolver Unbound)
  // ------------------------------------------------------------------
  function loadSessionHistory(key) {
    try {
      const raw = sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : [];
    } catch (_e) {
      return [];
    }
  }

  function saveSessionHistory(key, items) {
    try {
      sessionStorage.setItem(key, JSON.stringify(items.slice(0, 15)));
    } catch (_e) {
      // Ignore storage quota errors
    }
  }

  function renderSessionHistory(listEl, key) {
    if (!listEl) return;
    const items = loadSessionHistory(key);
    clearChildren(listEl);
    if (!items.length) {
      listEl.appendChild(el("div", "empty-panel", "Aucune requête exécutée pour le moment."));
      return;
    }
    items.forEach((item) => {
      const row = el("div", "history-card");
      const main = el("div", "history-main");
      const top = el("div", "history-top");
      top.appendChild(el("span", "node-dot " + (item.status === "success" ? "dot-ok" : "dot-err")));
      top.appendChild(el("strong", "history-domain", item.domain));
      top.appendChild(makePill(item.rdtype, "neutral"));
      top.appendChild(
        el("span", "mono history-answer", item.addresses.length ? item.addresses.join(", ") : item.error || "Échec")
      );
      main.appendChild(top);

      const sub = el("div", "history-sub mono");
      sub.appendChild(el("span", "", item.serverLabel));
      sub.appendChild(el("span", "", "· " + item.duration_ms + " ms"));
      sub.appendChild(el("span", "", "· " + item.timestamp.slice(11, 19)));
      main.appendChild(sub);

      row.appendChild(main);
      row.appendChild(makePill(item.status === "success" ? "Succès" : "Erreur", item.status === "success" ? "ok" : "err"));
      listEl.appendChild(row);
    });
  }

  const queryHistoryList = document.getElementById("queryHistoryList");
  if (queryHistoryList) {
    renderSessionHistory(queryHistoryList, queryHistoryList.getAttribute("data-history-key"));
  }

  document.querySelectorAll(".btn-clear-query-history").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-history-key");
      saveSessionHistory(key, []);
      renderSessionHistory(document.getElementById("queryHistoryList"), key);
    });
  });

  document.querySelectorAll(".dns-query-form").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const submitBtn = form.querySelector("button[type='submit']");
      const stage = document.getElementById("dnsQueryResultStage");
      const historyKey = form.getAttribute("data-history-key");

      const domain = (form.querySelector("[name='domain']").value || "").trim();
      const rdtype = form.querySelector("[name='rdtype']").value;
      const nsField = form.querySelector("[name='nameserver']");
      const nameserver = nsField ? nsField.value : "";
      const serverLabel = nsField && nsField.selectedIndex >= 0
        ? nsField.options[nsField.selectedIndex].text
        : nameserver || "client";

      submitBtn.disabled = true;
      submitBtn.textContent = "Résolution…";

      try {
        const { ok, data } = await fetchJson("/api/dns-query", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ domain, rdtype, nameserver }),
        });

        const payload = data || {};
        const success = ok && payload.status === "success";

        if (stage) {
          stage.classList.remove("hidden");
          const statusEl = stage.querySelector('[data-qres="status"]');
          const domEl = stage.querySelector('[data-qres="domain"]');
          const rtEl = stage.querySelector('[data-qres="rdtype"]');
          const srvEl = stage.querySelector('[data-qres="server"]');
          const durEl = stage.querySelector('[data-qres="duration"]');
          const barEl = stage.querySelector('[data-qres="bar"]');
          const recEl = stage.querySelector('[data-qres="records"]');

          if (statusEl) {
            const dnsCode = payload.dns_status ? " (" + payload.dns_status + ")" : "";
            statusEl.className = "pill " + (success ? "pill-ok" : "pill-err");
            statusEl.textContent = (success ? "Succès" : "Erreur") + dnsCode;
          }
          if (domEl) domEl.textContent = payload.domain || domain;
          if (rtEl) rtEl.textContent = payload.rdtype || rdtype;
          if (srvEl) srvEl.textContent = "via " + serverLabel;
          if (durEl) durEl.textContent = (payload.duration_ms ?? 0) + " ms";
          if (barEl) {
            const pct = Math.min(100, Math.max(8, Math.round(((payload.duration_ms || 100) / 10000) * 100)));
            barEl.style.width = pct + "%";
          }
          if (recEl) {
            recEl.textContent = success
              ? (payload.addresses || []).join("   |   ")
              : payload.error || "Échec de la résolution DNS.";
          }
        }

        if (historyKey) {
          const hist = loadSessionHistory(historyKey);
          hist.unshift({
            domain: payload.domain || domain,
            rdtype: payload.rdtype || rdtype,
            status: success ? "success" : "error",
            addresses: payload.addresses || [],
            error: payload.error || "",
            duration_ms: payload.duration_ms ?? 0,
            serverLabel: serverLabel,
            timestamp: payload.timestamp || new Date().toISOString(),
          });
          saveSessionHistory(historyKey, hist);
          renderSessionHistory(document.getElementById("queryHistoryList"), historyKey);
        }
      } catch (err) {
        if (stage) {
          stage.classList.remove("hidden");
          const recEl = stage.querySelector('[data-qres="records"]');
          if (recEl) recEl.textContent = "Erreur réseau : " + err.message;
        }
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Lancer la requête";
      }
    });
  });

  // ------------------------------------------------------------------
  // Network Capture Page Logic
  // ------------------------------------------------------------------
  const captureForm = document.getElementById("captureTestForm");
  if (!captureForm) return;

  const wsBadge = document.getElementById("wiresharkStatusBadge");
  if (wsBadge) {
    currentWiresharkAvailable = wsBadge.classList.contains("pill-ok");
  }

  const jobBadge = document.getElementById("captureJobBadge");
  const progressBox = document.getElementById("captureProgressBox");
  const progressText = document.getElementById("captureProgressText");
  const elapsedEl = document.getElementById("captureElapsed");
  const errorBox = document.getElementById("captureErrorBox");
  const btnRun = document.getElementById("btnRunCaptureTest");

  let pollTimer = null;

  function renderCaptureDetail(detail) {
    if (!detail) return;

    const dnsPanel = document.getElementById("dnsResultPanel");
    if (dnsPanel) dnsPanel.classList.remove("hidden");

    const dnsStatusEl = document.getElementById("resDnsStatus");
    const dnsDomainEl = document.getElementById("resDnsDomain");
    const dnsAddrEl = document.getElementById("resDnsAddresses");
    const dnsDurEl = document.getElementById("resDnsDuration");

    if (dnsStatusEl) {
      clearChildren(dnsStatusEl);
      const ok = detail.dns_result && detail.dns_result.status === "success";
      dnsStatusEl.appendChild(makePill(ok ? "Succès" : "Erreur", ok ? "ok" : "err"));
    }
    if (dnsDomainEl) dnsDomainEl.textContent = detail.domain + " (" + detail.rdtype + ")";
    if (dnsAddrEl) {
      const addrs = (detail.dns_result && detail.dns_result.addresses) || [];
      dnsAddrEl.textContent = addrs.length
        ? addrs.join(", ")
        : (detail.dns_result && detail.dns_result.error) || "Aucun résultat";
    }
    if (dnsDurEl) {
      const qms = detail.dns_result && detail.dns_result.dns_query_ms !== undefined && detail.dns_result.dns_query_ms !== null
        ? detail.dns_result.dns_query_ms + " ms (VM)"
        : (detail.dns_result ? detail.dns_result.duration_ms + " ms" : "0 ms");
      const tot = detail.duration_s !== null && detail.duration_s !== undefined ? " · " + detail.duration_s.toFixed(2) + " s" : "";
      dnsDurEl.textContent = qms + tot;
    }

    const timingsBar = document.getElementById("stageTimingsBar");
    const t = detail.timings || null;
    if (timingsBar) {
      if (t) {
        timingsBar.classList.remove("hidden");
        const setT = (k, val) => {
          const node = timingsBar.querySelector('[data-timing="' + k + '"]');
          if (node) node.textContent = val;
        };
        setT("prepare", t.prepare_and_start_s !== undefined && t.prepare_and_start_s !== null ? t.prepare_and_start_s.toFixed(2) + " s" : "—");
        setT("dns_query", t.dns_query_ms !== undefined && t.dns_query_ms !== null ? t.dns_query_ms + " ms" : "—");
        setT("dns_step", t.dns_step_s !== undefined && t.dns_step_s !== null ? t.dns_step_s.toFixed(2) + " s" : "—");
        setT("stop", t.stop_s !== undefined && t.stop_s !== null ? t.stop_s.toFixed(2) + " s" : "—");
        setT("transfer", t.transfer_s !== undefined && t.transfer_s !== null ? t.transfer_s.toFixed(2) + " s" : "—");
        setT("validate", t.validate_s !== undefined && t.validate_s !== null ? t.validate_s.toFixed(2) + " s" : "—");
        setT("total", t.total_s !== undefined && t.total_s !== null ? t.total_s.toFixed(2) + " s" : "—");
      } else {
        timingsBar.classList.add("hidden");
      }
    }

    const selectedIdEl = document.getElementById("selectedTestId");
    if (selectedIdEl) selectedIdEl.textContent = detail.test_id;

    const subtitle = document.getElementById("selectedTestSubtitle");
    if (subtitle) {
      subtitle.textContent = detail.start_timestamp
        ? "Exécuté le " + detail.start_timestamp.slice(0, 19).replace("T", " ")
        : "";
    }

    const metaActions = document.getElementById("metadataActions");
    if (metaActions) {
      clearChildren(metaActions);
      const viewBtn = el("button", "btn btn-secondary btn-sm", "Consulter metadata.json");
      viewBtn.type = "button";
      viewBtn.id = "btnViewMetadata";
      viewBtn.setAttribute("data-test-id", detail.test_id);
      viewBtn.addEventListener("click", () => openMetadataModal(detail.test_id));
      metaActions.appendChild(viewBtn);

      const dlLink = el("a", "btn btn-ghost btn-sm", "Télécharger JSON");
      dlLink.href = "/captures/" + encodeURIComponent(detail.test_id) + "/metadata.json";
      metaActions.appendChild(dlLink);
    }

    ["client", "resolver"].forEach((role) => {
      const card = document.querySelector('[data-role-card="' + role + '"]');
      if (!card) return;
      const cap = (detail.captures && detail.captures[role]) || null;

      const statusBadge = card.querySelector("[data-role-status]");
      if (statusBadge) {
        if (!cap) {
          statusBadge.className = "pill pill-neutral";
          statusBadge.textContent = "Aucune donnée";
        } else if (cap.retrieved && cap.valid) {
          statusBadge.className = "pill pill-ok";
          statusBadge.textContent = "Valide";
        } else if (cap.retrieved) {
          statusBadge.className = "pill pill-err";
          statusBadge.textContent = "Invalide";
        } else {
          statusBadge.className = "pill pill-err";
          statusBadge.textContent = "Échec";
        }
      }

      const scopeEl = card.querySelector("[data-role-scope]");
      if (scopeEl && cap && cap.capture_scope) {
        scopeEl.textContent = cap.capture_scope;
      }

      const ifaceEl = card.querySelector('[data-field="interface"]');
      if (ifaceEl) ifaceEl.textContent = (cap && cap.interface) || "—";

      const pktsEl = card.querySelector('[data-field="packets"]');
      if (pktsEl) {
        pktsEl.textContent = cap && cap.packet_count !== null && cap.packet_count !== undefined ? cap.packet_count : "—";
      }

      const sizeEl = card.querySelector('[data-field="size"]');
      if (sizeEl) {
        sizeEl.textContent = cap && cap.file_exists ? cap.file_size + " B" : "Absent";
      }

      const validEl = card.querySelector('[data-field="valid"]');
      if (validEl) {
        clearChildren(validEl);
        if (!cap) {
          validEl.appendChild(makePill("—", "neutral"));
        } else if (cap.valid) {
          const suffix = cap.remote_tshark_valid ? " + TShark VM" : "";
          validEl.appendChild(makePill("Lisible (local" + suffix + ")", "ok"));
        } else {
          validEl.appendChild(makePill(cap.error || "Corrompu", "err"));
        }
      }

      const shaEl = card.querySelector('[data-field="sha256"]');
      if (shaEl) {
        clearChildren(shaEl);
        if (cap && cap.sha256_verified) {
          shaEl.appendChild(makePill("Vérifié", "ok"));
          shaEl.appendChild(el("span", "sha-digest mono", cap.sha256));
        } else if (cap && cap.sha256) {
          shaEl.appendChild(makePill("Écart détecté", "err"));
          shaEl.appendChild(el("span", "sha-digest mono", cap.sha256));
        } else {
          shaEl.appendChild(makePill("Non vérifié", "neutral"));
        }
      }

      const actionsEl = card.querySelector("[data-role-actions]");
      if (actionsEl) {
        clearChildren(actionsEl);
        if (cap && cap.file_exists) {
          const dl = el("a", "btn btn-primary btn-sm", "Télécharger " + role + ".pcap");
          dl.href = "/captures/" + encodeURIComponent(detail.test_id) + "/" + role + ".pcap";
          actionsEl.appendChild(dl);

          if (currentWiresharkAvailable) {
            const wsBtn = el("button", "btn btn-secondary btn-sm btn-open-wireshark", "Ouvrir dans Wireshark");
            wsBtn.type = "button";
            wsBtn.setAttribute("data-test-id", detail.test_id);
            wsBtn.setAttribute("data-filename", role + ".pcap");
            actionsEl.appendChild(wsBtn);
          }
        }
      }
    });

    document.querySelectorAll("#historyStream [data-history-id]").forEach((row) => {
      row.classList.toggle("is-selected", row.getAttribute("data-history-id") === detail.test_id);
    });
  }

  async function refreshHistory(selectTestId) {
    const stream = document.getElementById("historyStream");
    if (!stream) return;
    const { ok, data } = await fetchJson("/api/network-capture/history");
    if (!ok || !data) return;

    const tests = data.tests || [];
    clearChildren(stream);
    if (!tests.length) {
      stream.appendChild(el("div", "empty-panel", "Aucun test enregistré dans captures/."));
      return;
    }

    tests.forEach((item) => {
      const card = el("div", "history-card" + (selectTestId === item.test_id ? " is-selected" : ""));
      card.setAttribute("data-history-id", item.test_id);

      const main = el("div", "history-main");
      const top = el("div", "history-top");
      const dnsOk = item.dns_result && item.dns_result.status === "success";
      top.appendChild(el("span", "node-dot " + (dnsOk ? "dot-ok" : "dot-err")));
      top.appendChild(el("strong", "history-domain", item.domain));
      top.appendChild(makePill(item.rdtype || "A", "neutral"));
      top.appendChild(
        el(
          "span",
          "mono history-answer",
          dnsOk ? (item.dns_result.addresses || []).join(", ") : (item.dns_result && item.dns_result.error) || "Échec"
        )
      );
      main.appendChild(top);

      const sub = el("div", "history-sub mono");
      sub.appendChild(el("span", "", item.test_id));
      sub.appendChild(el("span", "", "· " + (item.start_timestamp ? item.start_timestamp.slice(0, 19).replace("T", " ") : "—")));
      if (item.duration_s !== null && item.duration_s !== undefined) {
        sub.appendChild(el("span", "", "· " + item.duration_s.toFixed(2) + " s"));
      }
      main.appendChild(sub);
      card.appendChild(main);

      const right = el("div", "history-right");
      const pills = el("div", "history-pills");
      const c = (item.captures && item.captures.client) || {};
      const r = (item.captures && item.captures.resolver) || {};
      pills.appendChild(makePill("Client " + (c.packet_count || 0) + " pkt", c.valid ? "ok" : "err"));
      pills.appendChild(makePill("Resolver " + (r.packet_count || 0) + " pkt", r.valid ? "ok" : "err"));
      right.appendChild(pills);

      const btns = el("div", "history-btns");
      const btnInspect = el("button", "btn btn-secondary btn-sm btn-select-test", "Inspecter");
      btnInspect.type = "button";
      btnInspect.setAttribute("data-test-id", item.test_id);
      btns.appendChild(btnInspect);

      const linkJson = el("a", "btn btn-ghost btn-sm", "JSON");
      linkJson.href = "/captures/" + encodeURIComponent(item.test_id) + "/metadata.json";
      btns.appendChild(linkJson);
      right.appendChild(btns);

      card.appendChild(right);
      stream.appendChild(card);
    });
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function startPollingJob(jobId) {
    stopPolling();
    pollTimer = setInterval(async () => {
      try {
        const { ok, data } = await fetchJson("/api/network-capture/jobs/" + encodeURIComponent(jobId));
        if (!ok || !data) return;

        if (elapsedEl) elapsedEl.textContent = (data.elapsed_s || 0).toFixed(1) + " s";

        if (data.status === "completed") {
          stopPolling();
          if (progressBox) progressBox.classList.add("hidden");
          if (jobBadge) {
            jobBadge.className = "pill pill-ok";
            jobBadge.textContent = "Terminé";
          }
          if (btnRun) btnRun.disabled = false;
          if (data.result) {
            renderCaptureDetail(data.result);
            await refreshHistory(data.result.test_id);
          }
        } else if (data.status === "error") {
          stopPolling();
          if (progressBox) progressBox.classList.add("hidden");
          if (jobBadge) {
            jobBadge.className = "pill pill-err";
            jobBadge.textContent = "Erreur";
          }
          if (errorBox) {
            errorBox.classList.remove("hidden");
            errorBox.textContent = data.error || "Une erreur est survenue pendant la capture.";
          }
          if (btnRun) btnRun.disabled = false;
        }
      } catch (_err) {
        // Retry on next interval
      }
    }, 1000);
  }

  if (progressBox) {
    const existingJobId = progressBox.getAttribute("data-active-job-id");
    if (existingJobId) startPollingJob(existingJobId);
  }

  captureForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = (document.getElementById("captureDomain").value || "").trim();
    const rdtype = document.getElementById("captureRdtype").value;
    const captureFilter = (document.getElementById("captureFilter").value || "port 53").trim();

    if (errorBox) {
      errorBox.classList.add("hidden");
      errorBox.textContent = "";
    }
    if (btnRun) btnRun.disabled = true;
    if (jobBadge) {
      jobBadge.className = "pill pill-run";
      jobBadge.textContent = "Capture en cours";
    }
    if (progressBox) progressBox.classList.remove("hidden");
    if (progressText) {
      progressText.textContent =
        "Orchestration en cours pour " + domain + " (" + rdtype + ") — captures TShark client & resolver…";
    }
    if (elapsedEl) elapsedEl.textContent = "0.0 s";

    try {
      const { ok, data } = await fetchJson("/api/network-capture/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain, rdtype, capture_filter: captureFilter }),
      });
      if (!ok || !data) {
        throw new Error((data && data.error) || "Impossible de démarrer le test.");
      }
      startPollingJob(data.job_id);
    } catch (err) {
      if (progressBox) progressBox.classList.add("hidden");
      if (jobBadge) {
        jobBadge.className = "pill pill-err";
        jobBadge.textContent = "Erreur";
      }
      if (errorBox) {
        errorBox.classList.remove("hidden");
        errorBox.textContent = err.message;
      }
      if (btnRun) btnRun.disabled = false;
    }
  });

  const historyStream = document.getElementById("historyStream");
  if (historyStream) {
    historyStream.addEventListener("click", async (e) => {
      const btn = e.target.closest(".btn-select-test");
      if (!btn) return;
      const testId = btn.getAttribute("data-test-id");
      const { ok, data } = await fetchJson("/api/network-capture/history/" + encodeURIComponent(testId));
      if (ok && data) {
        renderCaptureDetail(data);
      } else if (errorBox) {
        errorBox.classList.remove("hidden");
        errorBox.textContent = (data && data.error) || "Impossible de charger ce test.";
      }
    });
  }

  const btnRefreshHistory = document.getElementById("btnRefreshHistory");
  if (btnRefreshHistory) {
    btnRefreshHistory.addEventListener("click", () => {
      const activeIdEl = document.getElementById("selectedTestId");
      refreshHistory(activeIdEl ? activeIdEl.textContent : null);
    });
  }

  // Metadata Modal
  const modal = document.getElementById("metadataModal");
  const modalPre = document.getElementById("metadataModalPre");
  const modalClose = document.getElementById("metadataModalClose");
  const modalCloseBg = document.getElementById("metadataModalCloseBg");

  async function openMetadataModal(testId) {
    if (!modal || !modalPre) return;
    modalPre.textContent = "Chargement…";
    modal.classList.remove("hidden");
    try {
      const resp = await fetch("/captures/" + encodeURIComponent(testId) + "/metadata.json?inline=1");
      modalPre.textContent = await resp.text();
    } catch (err) {
      modalPre.textContent = "Erreur : " + err.message;
    }
  }

  const initialBtnViewMeta = document.getElementById("btnViewMetadata");
  if (initialBtnViewMeta) {
    initialBtnViewMeta.addEventListener("click", () => {
      openMetadataModal(initialBtnViewMeta.getAttribute("data-test-id"));
    });
  }
  if (modalClose && modal) modalClose.addEventListener("click", () => modal.classList.add("hidden"));
  if (modalCloseBg && modal) modalCloseBg.addEventListener("click", () => modal.classList.add("hidden"));

  // Wireshark Config & Launch
  const wsForm = document.getElementById("wiresharkConfigForm");
  const wsMsg = document.getElementById("wiresharkMessage");
  const wsActionMsg = document.getElementById("wiresharkActionMsg");

  if (wsForm) {
    wsForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("wiresharkPathInput");
      const { ok, data } = await fetchJson("/api/wireshark/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ wireshark_path: input.value }),
      });
      if (ok && data) {
        currentWiresharkAvailable = Boolean(data.available);
        if (wsBadge) {
          wsBadge.className = "pill " + (data.available ? "pill-ok" : "pill-warn");
          wsBadge.textContent = data.available ? "Détecté" : "Indisponible";
        }
        if (wsMsg) wsMsg.textContent = data.message;
        if (wsActionMsg) wsActionMsg.textContent = "";
        const activeIdEl = document.getElementById("selectedTestId");
        if (activeIdEl && activeIdEl.textContent && activeIdEl.textContent !== "—") {
          const detailResp = await fetchJson("/api/network-capture/history/" + encodeURIComponent(activeIdEl.textContent));
          if (detailResp.ok && detailResp.data) renderCaptureDetail(detailResp.data);
        }
      } else if (wsActionMsg) {
        wsActionMsg.textContent = (data && data.error) || "Configuration invalide.";
      }
    });
  }

  document.addEventListener("click", async (e) => {
    const btn = e.target.closest(".btn-open-wireshark");
    if (!btn) return;
    const testId = btn.getAttribute("data-test-id");
    const filename = btn.getAttribute("data-filename");
    const { ok, data } = await fetchJson(
      "/api/wireshark/open/" + encodeURIComponent(testId) + "/" + encodeURIComponent(filename),
      { method: "POST" }
    );
    if (wsActionMsg) {
      wsActionMsg.textContent = ok
        ? "Wireshark lancé pour " + filename + " (" + data.executable + ")."
        : (data && data.error) || "Impossible de lancer Wireshark.";
    }
  });
})();
