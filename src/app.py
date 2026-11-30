"""app.py

Flask web application for the DNS Sécurisé et Résilient laboratory.

Serves the web dashboard, module views (operational & upcoming), secure
capture artifact downloads, and JSON APIs backed by the existing domain
services (``DNSTestService``, ``CaptureService``, ``VMService``, ``dns_resolver``).
"""

import os
import re
import sys
from pathlib import Path

# Ensure ``src/`` is importable when running from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from flask import Flask, abort, jsonify, render_template, request, send_file

from dns_resolver import SUPPORTED_RDTYPES, resolve_domain, resolve_domain_on_vm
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
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


def create_app(
    capture_dir: Path = BASE_DIR / "captures",
    wireshark_config_path: Path = BASE_DIR / "data" / "wireshark_config.json",
    job_manager: CaptureJobManager = None,
) -> Flask:
    flask_app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    capture_path = Path(capture_dir)
    flask_app.config["CAPTURE_DIR"] = capture_path
    flask_app.config["JOB_MANAGER"] = job_manager or CaptureJobManager(capture_dir=capture_path)
    flask_app.config["WIRESHARK_SERVICE"] = WiresharkService(config_path=Path(wireshark_config_path))
    flask_app.config["LAB_CACHE"] = LabStatusCache(ttl_seconds=120)

    def _capture_dir() -> Path:
        return Path(flask_app.config["CAPTURE_DIR"])

    def _jobs() -> CaptureJobManager:
        return flask_app.config["JOB_MANAGER"]

    def _wireshark() -> WiresharkService:
        return flask_app.config["WIRESHARK_SERVICE"]

    def _lab_cache() -> LabStatusCache:
        return flask_app.config["LAB_CACHE"]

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
        )

    @flask_app.route("/unbound")
    def unbound_page():
        return render_template(
            "unbound.html",
            active_module="unbound",
        )

    @flask_app.route("/module/<module_id>")
    def upcoming_page(module_id: str):
        mod = next((m for m in NAV_MODULES if m["id"] == module_id), None)
        if not mod:
            abort(404)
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
        domain = request.args.get("domain")
        if not domain:
            return jsonify({"error": "Missing 'domain' query parameter"}), 400
        rdtype = request.args.get("type", "A")
        via = request.args.get("via", "vm")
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
        nameserver = (payload.get("nameserver") or "").strip() or None

        if not domain or not _DOMAIN_RE.match(domain):
            return jsonify({"error": "Nom de domaine invalide ou manquant."}), 400
        if rdtype not in SUPPORTED_RDTYPES:
            return jsonify({"error": f"Type DNS non supporté : {rdtype}"}), 400
        if nameserver and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", nameserver):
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
        capture_filter = (payload.get("capture_filter") or "port 53").strip()

        if not domain or not _DOMAIN_RE.match(domain):
            return jsonify({"error": "Veuillez saisir un nom de domaine valide (ex: www.lab.test)."}), 400
        if rdtype not in SUPPORTED_RDTYPES:
            return jsonify({"error": f"Type de requête DNS non supporté : {rdtype}"}), 400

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

    return flask_app


app = create_app()

if __name__ == "__main__":
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug:
        app.config["LAB_CACHE"].trigger_refresh(force=True)
    app.run(host="0.0.0.0", port=5000, debug=True)
