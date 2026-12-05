"""app.py

Flask web application for the DNS Sécurisé et Résilient laboratory.

Serves the web dashboard, module views (operational & upcoming), secure
capture artifact downloads, and JSON APIs backed by the existing domain
services (``DNSTestService``, ``CaptureService``, ``VMService``, ``dns_resolver``).
"""

import os
import re
import secrets
import sys
from pathlib import Path

# Ensure ``src/`` is importable when running from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_file, url_for

from capture_service import validate_capture_filter
from dns_resolver import (
    SUPPORTED_RDTYPES,
    is_valid_domain,
    resolve_domain,
    resolve_domain_on_vm,
    validate_nameserver_ip,
)
from lab_modules_service import (
    VMLifecycleManager,
    control_dns_service,
    get_bind9_status,
    get_dnssec_status,
    get_dot_doh_status,
    get_service_logs,
    get_unbound_details,
    list_log_sources,
    run_dnssec_query,
    run_dnssec_tamper,
    run_dot_doh_benchmark,
    run_dot_doh_test,
    verify_network_zones,
)
from ml_agent_service import (
    AgentIAService,
    get_ml_overview,
    get_ml_run_detail,
    run_ml_detection,
    validate_ml_dataset_file,
)
from pipeline_service import LIVE_CAMPAIGNS_DIR, PipelineManager, prepare_ml_from_live_data
from preflight import check_system_prerequisites, format_missing_system_alert, run_preflight
from supervision_service import (
    SupervisionJobManager,
    export_supervision_data,
    fetch_live_prepared_csv,
    get_campaigns_comparison,
    get_datasets_overview,
    get_degradation_periods,
    get_prometheus_timeseries,
    get_supervision_overview,
    list_attacker_profiles,
)
from ui_service import (
    LAB_TOPOLOGY,
    NAV_MODULES,
    CaptureJobManager,
    LabStatusCache,
    WiresharkService,
    check_dns_services_status,
    check_vagrant_statuses,
    get_capture_detail,
    list_capture_history,
    resolve_safe_capture_file,
)

BASE_DIR = Path(__file__).resolve().parent.parent


def create_app(
    capture_dir: Path = BASE_DIR / "captures",
    wireshark_config_path: Path = BASE_DIR / "data" / "wireshark_config.json",
    job_manager: CaptureJobManager = None,
    supervision_jobs: SupervisionJobManager = None,
    agent_service: AgentIAService = None,
    pipeline_manager: PipelineManager = None,
    vm_lifecycle: VMLifecycleManager = None,
    ml_runs_dir: Path = BASE_DIR / "data" / "ml_runs",
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
) -> Flask:
    flask_app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    flask_app.config["SECRET_KEY"] = os.environ.get("DNS_CONSOLE_SECRET_KEY") or secrets.token_hex(32)
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    capture_path = Path(capture_dir)
    lab_cache = LabStatusCache(ttl_seconds=120)
    agent_svc = agent_service or AgentIAService()
    flask_app.config["CAPTURE_DIR"] = capture_path
    flask_app.config["JOB_MANAGER"] = job_manager or CaptureJobManager(capture_dir=capture_path)
    flask_app.config["SUPERVISION_JOBS"] = supervision_jobs or SupervisionJobManager()
    flask_app.config["AGENT_IA"] = agent_svc
    flask_app.config["PIPELINE_MANAGER"] = pipeline_manager or PipelineManager(agent_service=agent_svc)
    flask_app.config["VM_LIFECYCLE"] = vm_lifecycle or VMLifecycleManager(lab_cache=lab_cache)
    flask_app.config["WIRESHARK_SERVICE"] = WiresharkService(config_path=Path(wireshark_config_path))
    flask_app.config["LAB_CACHE"] = lab_cache
    flask_app.config["ML_RUNS_DIR"] = Path(ml_runs_dir)
    flask_app.config["LIVE_CAMPAIGNS_DIR"] = Path(campaigns_dir)

    def _capture_dir() -> Path:
        return Path(flask_app.config["CAPTURE_DIR"])

    def _ml_runs_dir() -> Path:
        return Path(flask_app.config["ML_RUNS_DIR"])

    def _campaigns_dir() -> Path:
        return Path(flask_app.config["LIVE_CAMPAIGNS_DIR"])

    def _jobs() -> CaptureJobManager:
        return flask_app.config["JOB_MANAGER"]

    def _wireshark() -> WiresharkService:
        return flask_app.config["WIRESHARK_SERVICE"]

    def _lab_cache() -> LabStatusCache:
        return flask_app.config["LAB_CACHE"]

    def _sup_jobs() -> SupervisionJobManager:
        return flask_app.config["SUPERVISION_JOBS"]

    def _agent_ia() -> AgentIAService:
        return flask_app.config["AGENT_IA"]

    def _pipeline() -> PipelineManager:
        return flask_app.config["PIPELINE_MANAGER"]

    def _vm_life() -> VMLifecycleManager:
        return flask_app.config["VM_LIFECYCLE"]

    @flask_app.context_processor
    def inject_nav():
        return {
            "nav_modules": NAV_MODULES,
            "supported_rdtypes": SUPPORTED_RDTYPES,
            "lab_status": _lab_cache().get_snapshot(),
        }

    # ------------------------------------------------------------------
    # HTML Pages
    # ------------------------------------------------------------------
    @flask_app.route("/")
    @flask_app.route("/dashboard")
    def dashboard():
        history = list_capture_history(_capture_dir())
        ws_status = _wireshark().get_status()
        operational_count = sum(1 for m in NAV_MODULES if m["status"] == "operational")
        upcoming_count = sum(1 for m in NAV_MODULES if m["status"] == "upcoming")
        return render_template(
            "dashboard.html",
            active_module="dashboard",
            history=history[:5],
            total_captures=len(history),
            topology=LAB_TOPOLOGY,
            wireshark_status=ws_status,
            operational_count=operational_count,
            upcoming_count=upcoming_count,
        )

    @flask_app.route("/network-capture")
    def network_capture_page():
        history = list_capture_history(_capture_dir())
        ws_status = _wireshark().get_status()
        jobs = _jobs().list_jobs()
        active_job = next((j for j in jobs if j["status"] == "running"), None)
        selected_test_id = request.args.get("test_id")
        selected_detail = None
        selection_error = None
        if selected_test_id:
            try:
                selected_detail = get_capture_detail(_capture_dir(), selected_test_id)
            except (ValueError, FileNotFoundError, RuntimeError) as exc:
                selection_error = str(exc)
        elif history:
            selected_detail = history[0]

        return render_template(
            "network_capture.html",
            active_module="network-capture",
            history=history,
            selected_detail=selected_detail,
            selection_error=selection_error,
            wireshark_status=ws_status,
            active_job=active_job,
        )

    @flask_app.route("/dns-classic")
    def dns_classic_page():
        return render_template(
            "dns_classic.html",
            active_module="dns-classic",
        )

    @flask_app.route("/automation")
    def automation_page():
        return render_template(
            "automation.html",
            active_module="automation",
            topology=LAB_TOPOLOGY,
            log_sources=list_log_sources(),
            attacker_profiles=list_attacker_profiles(),
        )

    @flask_app.route("/unbound")
    def unbound_page():
        return render_template(
            "unbound.html",
            active_module="unbound",
        )

    @flask_app.route("/dnssec")
    def dnssec_page():
        return render_template(
            "dnssec.html",
            active_module="dnssec",
        )

    @flask_app.route("/dot-doh")
    def dot_doh_page():
        return render_template(
            "dot_doh.html",
            active_module="dot-doh",
        )

    @flask_app.route("/supervision")
    def supervision_page():
        return render_template(
            "supervision.html",
            active_module="supervision",
        )

    @flask_app.route("/ml-detection")
    def ml_detection_page():
        overview = get_ml_overview(
            ml_runs_dir=_ml_runs_dir(),
            campaigns_dir=_campaigns_dir(),
        )
        return render_template(
            "ml_detection.html",
            active_module="ml-detection",
            ml_overview=overview,
        )

    @flask_app.route("/ai-agent")
    def ai_agent_page():
        state = _agent_ia().get_state()
        return render_template(
            "ai_agent.html",
            active_module="ai-agent",
            agent_state=state,
        )

    @flask_app.route("/pipeline")
    def pipeline_page():
        runs = _pipeline().list_runs()
        return render_template(
            "pipeline.html",
            active_module="pipeline",
            runs=runs,
        )

    @flask_app.route("/module/<module_id>")
    def upcoming_page(module_id: str):
        mod = next((m for m in NAV_MODULES if m["id"] == module_id), None)
        if not mod:
            abort(404)
        if mod["status"] == "operational" and mod["endpoint"] != "upcoming_page":
            return redirect(url_for(mod["endpoint"]))
        return render_template(
            "upcoming.html",
            active_module=mod["id"],
            module=mod,
        )

    # ------------------------------------------------------------------
    # JSON Health & DNS APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/health")
    def api_health():
        return jsonify({"status": "ok", "service": "dns-lab"})

    @flask_app.route("/dns-test")
    def dns_test():
        """Resolve a domain name and return the result as JSON."""
        domain = (request.args.get("domain") or "").strip()
        if not is_valid_domain(domain):
            return jsonify({"error": "Missing or invalid 'domain' query parameter"}), 400
        rdtype = (request.args.get("type") or "A").strip().upper()
        if rdtype not in SUPPORTED_RDTYPES:
            return jsonify({"error": f"Unsupported DNS record type: {rdtype}"}), 400
        via = (request.args.get("via") or "vm").strip().lower()
        if via not in ("vm", "local"):
            return jsonify({"error": f"Invalid 'via' mode: {via}"}), 400
        if via == "local":
            result = resolve_domain(domain, rdtype)
        else:
            result = resolve_domain_on_vm(domain, vm="client", rdtype=rdtype)
        status_code = 200 if result["status"] == "success" else 502
        return jsonify(result), status_code

    @flask_app.route("/api/dns-query", methods=["POST"])
    def api_dns_query():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "").strip()
        rdtype = (payload.get("rdtype") or "A").strip().upper()
        nameserver_raw = (payload.get("nameserver") or "").strip() or None

        if not is_valid_domain(domain):
            return jsonify({"error": "Nom de domaine invalide ou manquant."}), 400
        if rdtype not in SUPPORTED_RDTYPES:
            return jsonify({"error": f"Type DNS non supporté : {rdtype}"}), 400
        try:
            nameserver = validate_nameserver_ip(nameserver_raw)
        except ValueError:
            return jsonify({"error": "Adresse de serveur DNS invalide."}), 400

        result = resolve_domain_on_vm(domain, vm="client", rdtype=rdtype, nameserver=nameserver)
        status_code = 200 if result["status"] == "success" else 502
        return jsonify(result), status_code

    # ------------------------------------------------------------------
    # Network Capture APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/network-capture/run", methods=["POST"])
    def api_run_capture_test():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "").strip()
        rdtype = (payload.get("rdtype") or "A").strip().upper()
        capture_filter_raw = (payload.get("capture_filter") or "port 53").strip()

        if not is_valid_domain(domain):
            return jsonify({"error": "Veuillez saisir un nom de domaine valide (ex: www.lab.test)."}), 400
        if rdtype not in SUPPORTED_RDTYPES:
            return jsonify({"error": f"Type de requête DNS non supporté : {rdtype}"}), 400
        try:
            capture_filter = validate_capture_filter(capture_filter_raw)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        job = _jobs().start_job(domain=domain, rdtype=rdtype, capture_filter=capture_filter)
        return jsonify(job), 202

    @flask_app.route("/api/network-capture/jobs/<job_id>")
    def api_capture_job_status(job_id: str):
        job = _jobs().get_job(job_id)
        if not job:
            return jsonify({"error": f"Tâche introuvable : {job_id}"}), 404
        return jsonify(job)

    @flask_app.route("/api/network-capture/history")
    def api_capture_history():
        return jsonify({"tests": list_capture_history(_capture_dir())})

    @flask_app.route("/api/network-capture/history/<test_id>")
    def api_capture_detail(test_id: str):
        try:
            detail = get_capture_detail(_capture_dir(), test_id)
            return jsonify(detail)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 500

    # ------------------------------------------------------------------
    # Secure file download / inspection
    # ------------------------------------------------------------------
    @flask_app.route("/captures/<test_id>/<filename>")
    def download_capture_file(test_id: str, filename: str):
        try:
            target = resolve_safe_capture_file(_capture_dir(), test_id, filename)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

        inline = request.args.get("inline") == "1" and filename == "metadata.json"
        if inline:
            return send_file(target, mimetype="application/json", as_attachment=False)
        mimetype = "application/json" if filename == "metadata.json" else "application/vnd.tcpdump.pcap"
        return send_file(
            target,
            mimetype=mimetype,
            as_attachment=True,
            download_name=f"{test_id}_{filename}",
        )

    # ------------------------------------------------------------------
    # Optional Wireshark integration
    # ------------------------------------------------------------------
    @flask_app.route("/api/wireshark/status")
    def api_wireshark_status():
        return jsonify(_wireshark().get_status())

    @flask_app.route("/api/wireshark/config", methods=["POST"])
    def api_wireshark_config():
        payload = request.get_json(silent=True) or {}
        exe_path = payload.get("wireshark_path", "")
        try:
            status = _wireshark().configure_path(exe_path)
            return jsonify(status)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/wireshark/open/<test_id>/<filename>", methods=["POST"])
    def api_wireshark_open(test_id: str, filename: str):
        if filename not in ("client.pcap", "resolver.pcap"):
            return jsonify({"error": "Seuls client.pcap et resolver.pcap peuvent être ouverts dans Wireshark."}), 400
        try:
            target = resolve_safe_capture_file(_capture_dir(), test_id, filename)
            exe = _wireshark().open_pcap(target)
            return jsonify({"status": "launched", "executable": exe, "file": filename})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 400

    # ------------------------------------------------------------------
    # Lab & VM status APIs (cached + on-demand refresh)
    # ------------------------------------------------------------------
    @flask_app.route("/api/lab/overview")
    def api_lab_overview():
        cache = _lab_cache()
        force = request.args.get("force") == "1"
        if force or (cache.is_stale() and not flask_app.config.get("TESTING")):
            cache.trigger_refresh(force=force)
        return jsonify(cache.get_snapshot())

    @flask_app.route("/api/lab/vms-status")
    def api_lab_vms_status():
        res = check_vagrant_statuses()
        _lab_cache().update_vms(res)
        return jsonify(res), (200 if res["ok"] else 503)

    @flask_app.route("/api/lab/dns-services")
    def api_lab_dns_services():
        res = check_dns_services_status()
        _lab_cache().update_services(res)
        return jsonify(res)

    # ------------------------------------------------------------------
    # Infrastructure, BIND9, Unbound & Network Control APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/bind9/status")
    def api_bind9_status():
        return jsonify(get_bind9_status())

    @flask_app.route("/api/unbound/status")
    def api_unbound_status():
        return jsonify(get_unbound_details())

    @flask_app.route("/api/dns-service/control", methods=["POST"])
    def api_dns_service_control():
        payload = request.get_json(silent=True) or {}
        target = (payload.get("target") or "").strip()
        action = (payload.get("action") or "").strip()
        try:
            res = control_dns_service(target, action)
            _lab_cache().trigger_refresh(force=True)
            return jsonify(res), (200 if res["ok"] else 502)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    @flask_app.route("/api/network/verify", methods=["POST"])
    def api_network_verify():
        return jsonify(verify_network_zones())

    # ------------------------------------------------------------------
    # DNSSEC APIs (Task 4)
    # ------------------------------------------------------------------
    @flask_app.route("/api/dnssec/status")
    def api_dnssec_status():
        return jsonify(get_dnssec_status())

    @flask_app.route("/api/dnssec/query", methods=["POST"])
    def api_dnssec_query():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "").strip()
        rdtype = (payload.get("rdtype") or "A").strip().upper()
        check_disabled = bool(payload.get("check_disabled", False))
        try:
            res = run_dnssec_query(domain, rdtype=rdtype, check_disabled=check_disabled)
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    @flask_app.route("/api/dnssec/tamper", methods=["POST"])
    def api_dnssec_tamper():
        payload = request.get_json(silent=True) or {}
        action = (payload.get("action") or "").strip()
        confirmed = bool(payload.get("confirmed", False))
        try:
            res = run_dnssec_tamper(action, confirmed=confirmed)
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    # ------------------------------------------------------------------
    # DoT / DoH APIs (Task 5)
    # ------------------------------------------------------------------
    @flask_app.route("/api/dot-doh/status")
    def api_dot_doh_status():
        return jsonify(get_dot_doh_status())

    @flask_app.route("/api/dot-doh/test", methods=["POST"])
    def api_dot_doh_test():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "").strip()
        rdtype = (payload.get("rdtype") or "A").strip().upper()
        protocols = payload.get("protocols")
        verify_ca = bool(payload.get("verify_ca", True))
        try:
            res = run_dot_doh_test(domain, rdtype=rdtype, protocols=protocols, verify_ca=verify_ca)
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    @flask_app.route("/api/dot-doh/benchmark", methods=["POST"])
    def api_dot_doh_benchmark():
        payload = request.get_json(silent=True) or {}
        domain = (payload.get("domain") or "www.lab.test").strip()
        try:
            count = int(payload.get("count", 8))
        except (TypeError, ValueError):
            return jsonify({"error": "Nombre de requêtes invalide."}), 400
        try:
            res = run_dot_doh_benchmark(domain=domain, count=count)
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    # ------------------------------------------------------------------
    # Task 6 — Supervision, Prometheus & Scenarios APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/supervision/overview")
    def api_supervision_overview():
        return jsonify(get_supervision_overview())

    @flask_app.route("/api/supervision/timeseries")
    def api_supervision_timeseries():
        try:
            minutes = int(request.args.get("minutes", 30))
            step = int(request.args.get("step", 15))
        except (TypeError, ValueError):
            return jsonify({"error": "Paramètres temporels invalides."}), 400
        return jsonify(get_prometheus_timeseries(minutes=minutes, step=step))

    @flask_app.route("/api/supervision/datasets")
    def api_supervision_datasets():
        return jsonify(get_datasets_overview())

    @flask_app.route("/api/supervision/collect", methods=["POST"])
    def api_supervision_collect():
        payload = request.get_json(silent=True) or {}
        try:
            window = int(payload.get("window", 300))
            step = int(payload.get("step", 15))
            job = _sup_jobs().start_collect_job(window=window, step=step)
            return jsonify(job), 202
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/supervision/scenario", methods=["POST"])
    def api_supervision_scenario():
        payload = request.get_json(silent=True) or {}
        try:
            job = _sup_jobs().start_scenario_job(
                transport=payload.get("transport", "classic"),
                dnssec=payload.get("dnssec", 0),
                duration=payload.get("duration", 15),
                qps=payload.get("qps", 4),
                qtype=payload.get("qtype", "A"),
                unique_pool=payload.get("unique_pool", 6),
                nxdomain_ratio=payload.get("nxdomain_ratio", 0.2),
                random_subdomain=bool(payload.get("random_subdomain", False)),
                source_vm=payload.get("source_vm", "client"),
            )
            return jsonify(job), 202
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/supervision/jobs/<job_id>")
    def api_supervision_job_status(job_id: str):
        job = _sup_jobs().get_job(job_id)
        if not job:
            return jsonify({"error": f"Tâche introuvable : {job_id}"}), 404
        return jsonify(job)

    # ------------------------------------------------------------------
    # Task 7 — ML Anomaly Detection APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/ml/overview")
    def api_ml_overview():
        severity = (request.args.get("severity") or "").strip() or None
        atype = (request.args.get("type") or "").strip() or None
        try:
            limit = int(request.args.get("limit", 100))
        except (TypeError, ValueError):
            limit = 100
        return jsonify(
            get_ml_overview(
                severity_filter=severity,
                type_filter=atype,
                limit=limit,
                ml_runs_dir=_ml_runs_dir(),
                campaigns_dir=_campaigns_dir(),
            )
        )

    @flask_app.route("/api/ml/runs/<run_id>")
    def api_ml_run_detail(run_id: str):
        severity = (request.args.get("severity") or "").strip() or None
        atype = (request.args.get("type") or "").strip() or None
        try:
            detail = get_ml_run_detail(
                run_id,
                ml_runs_dir=_ml_runs_dir(),
                campaigns_dir=_campaigns_dir(),
                severity_filter=severity,
                type_filter=atype,
            )
            return jsonify(detail)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

    @flask_app.route("/api/ml/detect", methods=["POST"])
    def api_ml_detect():
        payload = request.get_json(silent=True) or {}
        dataset_key = (payload.get("dataset") or "lab_test").strip()
        model_key = (payload.get("model") or "lab_without_memory_usage").strip()
        try:
            res = run_ml_detection(
                dataset_key=dataset_key,
                model_key=model_key,
                campaigns_dir=_campaigns_dir(),
                ml_runs_dir=_ml_runs_dir(),
            )
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 500

    # ------------------------------------------------------------------
    # Agent IA APIs (Dry-Run Strict + Human Validation)
    # ------------------------------------------------------------------
    @flask_app.route("/api/agent-ia/state")
    def api_agent_ia_state():
        return jsonify(_agent_ia().get_state())

    @flask_app.route("/api/agent-ia/relay", methods=["POST"])
    def api_agent_ia_relay():
        payload = request.get_json(silent=True) or {}
        source = (payload.get("source") or "lab_alerts").strip()
        try:
            res = _agent_ia().relay_from_source(source)
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

    @flask_app.route("/api/agent-ia/decide", methods=["POST"])
    def api_agent_ia_decide():
        payload = request.get_json(silent=True) or {}
        if payload.get("real"):
            return jsonify({
                "error": "Exécution réelle interdite : l'Agent IA fonctionne exclusivement en mode dry-run."
            }), 403
        filename = (payload.get("filename") or "").strip()
        try:
            index = int(payload.get("index", 0))
        except (TypeError, ValueError):
            return jsonify({"error": "Index d'alerte invalide."}), 400
        decisions = payload.get("decisions")
        if not isinstance(decisions, list):
            return jsonify({"error": "Liste 'decisions' requise (true/false par action)."}), 400
        try:
            res = _agent_ia().submit_human_decision(
                filename=filename,
                index=index,
                decisions=decisions,
                real=False,
            )
            return jsonify(res)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except (ValueError, IndexError) as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

    # ------------------------------------------------------------------
    # System Preflight, VM Lifecycle & Service Logs APIs
    # ------------------------------------------------------------------
    @flask_app.route("/api/system/preflight")
    def api_system_preflight():
        return jsonify(run_preflight())

    @flask_app.route("/api/lab/vm/control", methods=["POST"])
    def api_lab_vm_control():
        payload = request.get_json(silent=True) or {}
        target = (payload.get("target") or "").strip()
        action = (payload.get("action") or "").strip()
        confirmed = bool(payload.get("confirmed", False))
        try:
            job = _vm_life().start_action(target=target, action=action, confirmed=confirmed)
            return jsonify(job), 202
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/lab/vm/jobs/<job_id>")
    def api_lab_vm_job_status(job_id: str):
        job = _vm_life().get_job(job_id)
        if not job:
            return jsonify({"error": f"Tâche VM introuvable : {job_id}"}), 404
        return jsonify(job)

    @flask_app.route("/api/lab/attacker/profiles")
    def api_lab_attacker_profiles():
        return jsonify({"profiles": list_attacker_profiles()})

    @flask_app.route("/api/lab/attacker/attack", methods=["POST"])
    def api_lab_attacker_attack():
        payload = request.get_json(silent=True) or {}
        profile = (payload.get("profile") or "").strip().lower()
        confirmed = bool(payload.get("confirmed", False))
        try:
            duration = int(payload.get("duration", 30))
        except (TypeError, ValueError):
            return jsonify({"error": "Durée d'attaque invalide."}), 400
        if not confirmed:
            return jsonify({
                "error": "Confirmation requise pour exécuter une attaque DNS isolée depuis la VM attacker."
            }), 400

        vm_status = check_vagrant_statuses()
        if not vm_status.get("ok"):
            return jsonify({"error": vm_status.get("error") or "Impossible de vérifier l'état des VMs."}), 503
        vms = vm_status.get("vms", {})
        if vms.get("attacker") != "running":
            return jsonify({
                "error": (
                    f"La VM 'attacker' n'est pas active (état : {vms.get('attacker', 'inconnu')}). "
                    "Cliquez sur « Démarrer » dans la carte attacker (zone-clients) pour la créer et l'activer."
                )
            }), 409
        if vms.get("resolver") != "running":
            return jsonify({
                "error": "La VM cible 'resolver' (10.10.10.20) doit être démarrée pour tester une attaque isolée."
            }), 409

        try:
            job = _sup_jobs().start_attack_job(profile=profile, duration=duration)
            return jsonify(job), 202
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/lab/logs")
    def api_lab_logs():
        source = (request.args.get("source") or "unbound").strip()
        try:
            lines = int(request.args.get("lines", 40))
        except (TypeError, ValueError):
            lines = 40
        try:
            return jsonify(get_service_logs(source=source, lines=lines))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    # ------------------------------------------------------------------
    # Supervision Campaigns, Degradations, Export & Live ML Preparation
    # ------------------------------------------------------------------
    @flask_app.route("/api/supervision/campaigns")
    def api_supervision_campaigns():
        return jsonify(get_campaigns_comparison())

    @flask_app.route("/api/supervision/degradations")
    def api_supervision_degradations():
        return jsonify(get_degradation_periods())

    @flask_app.route("/api/supervision/export")
    def api_supervision_export():
        kind = (request.args.get("kind") or "campaigns").strip()
        fmt = (request.args.get("format") or "json").strip().lower()
        try:
            content, mimetype, filename = export_supervision_data(kind=kind, fmt=fmt)
            return Response(
                content,
                mimetype=mimetype,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    @flask_app.route("/api/ml/prepare-live", methods=["POST"])
    def api_ml_prepare_live():
        payload = request.get_json(silent=True) or {}
        campaign_id = (payload.get("campaign_id") or "").strip()
        if not campaign_id or not re.match(r"^[A-Za-z0-9_-]{1,64}$", campaign_id):
            return jsonify({"error": "Identifiant de campagne client invalide ou manquant."}), 400
        run_dir = (LIVE_CAMPAIGNS_DIR / campaign_id).resolve()
        if not run_dir.is_relative_to(LIVE_CAMPAIGNS_DIR.resolve()):
            return jsonify({"error": "Chemin de campagne non autorisé."}), 400
        scen_csv = run_dir / "client_scenario.csv"
        if not scen_csv.is_file():
            return jsonify({"error": f"CSV client introuvable pour la campagne {campaign_id}."}), 404
        try:
            sup_csv = run_dir / "supervision_prepared.csv"
            fetch_live_prepared_csv(sup_csv)
            res = prepare_ml_from_live_data(run_dir, sup_csv, scen_csv)
            return jsonify(res)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 503

    @flask_app.route("/api/ml/validate", methods=["POST"])
    def api_ml_validate():
        payload = request.get_json(silent=True) or {}
        dataset_key = (payload.get("dataset") or "lab_test").strip()
        model_key = (payload.get("model") or "lab_without_memory_usage").strip()
        from ml_agent_service import _ML_DATASETS
        try:
            if dataset_key.startswith("live:"):
                live_id = dataset_key.split(":", 1)[1]
                if not re.match(r"^[A-Za-z0-9_-]{1,64}$", live_id):
                    raise ValueError(f"Identifiant live invalide : {live_id!r}")
                target = _campaigns_dir() / live_id / "ml_ready.csv"
            elif dataset_key in _ML_DATASETS:
                target = _ML_DATASETS[dataset_key]["path"]
            else:
                raise ValueError(f"Dataset inconnu : {dataset_key!r}")
            return jsonify(validate_ml_dataset_file(target, model_key=model_key))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

    # ------------------------------------------------------------------
    # Full End-to-End Pipeline APIs (Tasks 1 -> 8)
    # ------------------------------------------------------------------
    @flask_app.route("/api/pipeline/start", methods=["POST"])
    def api_pipeline_start():
        payload = request.get_json(silent=True) or {}
        try:
            run = _pipeline().start_pipeline(
                transport=payload.get("transport", "classic"),
                dnssec=payload.get("dnssec", 0),
                duration=payload.get("duration", 30),
                qps=payload.get("qps", 4),
                qtype=payload.get("qtype", "A"),
                unique_pool=payload.get("unique_pool", 6),
                nxdomain_ratio=payload.get("nxdomain_ratio", 0.2),
                random_subdomain=bool(payload.get("random_subdomain", False)),
                source_vm=payload.get("source_vm", "client"),
                capture_mode=payload.get("capture_mode", "auto"),
                auto_start_vms=bool(payload.get("auto_start_vms", False)),
                confirmed=bool(payload.get("confirmed", False)),
            )
            return jsonify(run), 202
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @flask_app.route("/api/pipeline/runs/<run_id>/query", methods=["POST"])
    def api_pipeline_interactive_query(run_id: str):
        payload = request.get_json(silent=True) or {}
        try:
            res = _pipeline().send_interactive_queries(
                run_id=run_id,
                domain=payload.get("domain", ""),
                rdtype=payload.get("rdtype", "A"),
                transport=payload.get("transport"),
                dnssec=payload.get("dnssec"),
                count=payload.get("count", 1),
                random_subdomain=bool(payload.get("random_subdomain", False)),
            )
            return jsonify(res)
        except (ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

    @flask_app.route("/api/pipeline/runs/<run_id>/finish-queries", methods=["POST"])
    def api_pipeline_finish_interactive(run_id: str):
        try:
            run = _pipeline().finish_interactive_queries(run_id=run_id)
            return jsonify({"run": run})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

    @flask_app.route("/api/pipeline/runs")
    def api_pipeline_runs():
        return jsonify({"runs": _pipeline().list_runs()})

    @flask_app.route("/api/pipeline/runs/<run_id>")
    def api_pipeline_run_detail(run_id: str):
        run = _pipeline().get_run(run_id)
        if not run:
            return jsonify({"error": f"Pipeline introuvable : {run_id}"}), 404
        return jsonify(run)

    @flask_app.route("/api/pipeline/runs/<run_id>/validate", methods=["POST"])
    def api_pipeline_validate_human(run_id: str):
        payload = request.get_json(silent=True) or {}
        if payload.get("real"):
            return jsonify({
                "error": "Exécution réelle interdite : l'Agent IA fonctionne exclusivement en mode dry-run."
            }), 403
        filename = (payload.get("filename") or "").strip()
        try:
            index = int(payload.get("index", 0))
        except (TypeError, ValueError):
            return jsonify({"error": "Index d'alerte invalide."}), 400
        decisions = payload.get("decisions")
        if not isinstance(decisions, list):
            return jsonify({"error": "Liste 'decisions' requise (true/false par action)."}), 400
        try:
            res = _pipeline().submit_pipeline_decision(
                run_id=run_id,
                filename=filename,
                index=index,
                decisions=decisions,
                real=False,
            )
            return jsonify(res)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except (ValueError, IndexError) as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

    return flask_app


app = create_app()

if __name__ == "__main__":
    if os.environ.get("DNS_CONSOLE_SKIP_PREFLIGHT", "") != "1":
        sys_res = check_system_prerequisites()
        if not sys_res["ok"]:
            print(format_missing_system_alert(sys_res), file=sys.stderr)
            raise SystemExit(1)

    debug_mode = os.environ.get("DNS_CONSOLE_DEBUG", "").lower() in ("1", "true")
    host = os.environ.get("DNS_CONSOLE_HOST", "127.0.0.1")
    port = int(os.environ.get("DNS_CONSOLE_PORT", "5000"))
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not debug_mode:
        app.config["LAB_CACHE"].trigger_refresh(force=True)
    app.run(host=host, port=port, debug=debug_mode)
