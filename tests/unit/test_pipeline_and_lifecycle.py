"""test_pipeline_and_lifecycle.py

Unit and integration tests for:
- Preflight prerequisite checking & Flask security configuration
- VM lifecycle idempotency, confirmation checks & service logs allowlist
- 11-path network zone verification & DNS rcode/timeout distinction
- Supervision campaign comparison, degradation detection & CSV/JSON exports
- Live ML dataset preparation (`prepare_ml_dataset.py` + `validate_data.py`)
- Full 11-step verifiable Pipeline (Tâche 1 -> Tâche 8) with real ML + Relay + Agent IA dry-run
"""

import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src")))

from app import create_app
from dns_resolver import resolve_domain_on_vm
from lab_modules_service import (
    VMLifecycleManager,
    get_service_logs,
    verify_network_zones,
)
from ml_agent_service import AgentIAService, validate_ml_dataset_file
from pipeline_service import PipelineManager, prepare_ml_from_live_data
from preflight import check_python_dependencies, check_system_prerequisites, format_missing_system_alert
from supervision_service import (
    detect_degradation_periods_from_rows,
    export_supervision_data,
    get_campaigns_comparison,
    record_campaign_summary,
)


@pytest.fixture
def isolated_app(tmp_path):
    cap_dir = tmp_path / "captures"
    cap_dir.mkdir(parents=True, exist_ok=True)
    ws_cfg = tmp_path / "wireshark_config.json"
    agent_dir = tmp_path / "agent_ia"
    agent_svc = AgentIAService(
        inbox_dir=agent_dir / "alertes",
        journal_path=agent_dir / "journal" / "actions.jsonl",
        lock_path=agent_dir / "journal" / "agent.lock",
        relay_state_path=agent_dir / "journal" / "t7_relay_state.json",
        relay_log_path=agent_dir / "journal" / "transmission.jsonl",
    )
    pipe_mgr = PipelineManager(agent_service=agent_svc, campaigns_dir=tmp_path / "live_campaigns")
    app = create_app(
        capture_dir=cap_dir,
        wireshark_config_path=ws_cfg,
        agent_service=agent_svc,
        pipeline_manager=pipe_mgr,
    )
    app.config["TESTING"] = True
    return app, tmp_path


class TestPreflightAndSecurity:

    def test_missing_system_prereq_produces_clear_alert_no_install(self, monkeypatch):
        monkeypatch.setattr("preflight._find_binary", lambda names, paths: None)
        res = check_system_prerequisites()
        assert res["ok"] is False
        missing_ids = {i["id"] for i in res["missing_required"]}
        assert {"git", "virtualbox", "vagrant", "ssh"}.issubset(missing_ids)
        alert = format_missing_system_alert(res)
        assert "README.md" in alert
        assert "n'installe et ne modifie aucun logiciel" in alert

    def test_python_dependencies_and_security_headers(self, isolated_app):
        app, _ = isolated_app
        assert app.config["SESSION_COOKIE_HTTPONLY"] is True
        assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
        assert app.config["SECRET_KEY"]

        py_res = check_python_dependencies()
        assert py_res["ok"] is True
        assert py_res["expected_sklearn_version"] == "1.9.1"

        client = app.test_client()
        resp = client.get("/api/system/preflight")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "system" in data and "python" in data

        pipe_resp = client.get("/pipeline")
        assert pipe_resp.status_code == 200
        assert "Pipeline complet" in pipe_resp.get_data(as_text=True)


class TestVMLifecycleLogsAndNetwork:

    def test_vm_lifecycle_validation_and_idempotency(self):
        mgr = VMLifecycleManager()
        with pytest.raises(ValueError):
            mgr.start_action("unknown_vm", "up", confirmed=True)
        with pytest.raises(ValueError):
            mgr.start_action("client", "destroy", confirmed=True)
        with pytest.raises(ValueError):
            mgr.start_action("client", "halt", confirmed=False)
        with pytest.raises(ValueError):
            mgr.start_action("core", "up", confirmed=False)

        with (
            mock.patch(
                "lab_modules_service.check_vagrant_statuses",
                return_value={"ok": True, "vms": {"client": "running"}},
            ),
            mock.patch("lab_modules_service.subprocess.run") as m_sub,
        ):
            job = mgr.start_action("client", "up", confirmed=False)
            for _ in range(30):
                cur = mgr.get_job(job["job_id"])
                if cur["status"] != "running":
                    break
                time.sleep(0.05)
            cur = mgr.get_job(job["job_id"])
            assert cur["status"] == "completed"
            assert cur["skipped_idempotent"] is True
            m_sub.assert_not_called()

    def test_service_logs_allowlist_and_11_network_checks(self):
        with pytest.raises(ValueError):
            get_service_logs("arbitrary; rm -rf /")

        with mock.patch("lab_modules_service.vm_service.run_allow_nonzero", return_value=(0, "log line 1", "")):
            res = get_service_logs("unbound", lines=25)
            assert res["ok"] is True
            assert res["vm"] == "resolver"
            assert "log line 1" in res["output"]

        def fake_ping(vm, cmd, timeout=15):
            if "ip_forward" in cmd:
                return "1"
            return ""

        with (
            mock.patch(
                "lab_modules_service.vm_service.run_allow_nonzero",
                return_value=(0, "64 bytes from 10.10.20.30: icmp_seq=1 ttl=63 time=1.0 ms\n1 packets transmitted, 1 received, 0% packet loss", ""),
            ),
            mock.patch("lab_modules_service.vm_service.run", side_effect=fake_ping),
        ):
            net = verify_network_zones()
            assert net["total"] == 11
            assert net["router_ip_forward"] is True

    def test_dns_resolver_distinguishes_nxdomain_servfail_and_timeout(self):
        class FakeVM:
            def __init__(self, out):
                self.out = out
            def run(self, vm, cmd, **kwargs):
                return self.out

        nx = resolve_domain_on_vm("missing.lab.test", vm_service=FakeVM(";;VM_DNS_MS=2\n;;VM_DNS_STATUS=NXDOMAIN\n"))
        assert nx["status"] == "error"
        assert nx["dns_status"] == "NXDOMAIN"
        assert nx["error_kind"] == "nxdomain"

        sf = resolve_domain_on_vm("broken.lab.test", vm_service=FakeVM(";;VM_DNS_MS=3\n;;VM_DNS_STATUS=SERVFAIL\n"))
        assert sf["dns_status"] == "SERVFAIL"
        assert sf["error_kind"] == "servfail"

        to = resolve_domain_on_vm("timeout.lab.test", vm_service=FakeVM(";;VM_DNS_MS=4000\n;;VM_DNS_STATUS=TIMEOUT\n"))
        assert to["dns_status"] == "TIMEOUT"
        assert to["error_kind"] == "timeout"


class TestSupervisionAndLiveML:

    def test_campaigns_comparison_degradations_and_export(self, tmp_path):
        c_csv = tmp_path / "c1.csv"
        c_csv.write_text("window_start,window_end\n", encoding="utf-8")
        record_campaign_summary(
            "camp1",
            {"transport": "classic", "dnssec": 0, "qtype": "A"},
            [{"client_avg_latency_ms": "2.5", "client_query_rate": "4.0", "avg_response_size": "88", "total_queries": "60", "client_nxdomain_count": "2", "client_servfail_count": "0", "client_error_count": "0"}],
            c_csv,
            campaigns_dir=tmp_path,
        )
        comp = get_campaigns_comparison(campaigns_dir=tmp_path)
        assert len(comp["campaigns"]) == 1
        classic_row = next(p for p in comp["by_protocol"] if p["transport"] == "classic")
        assert classic_row["runs"] == 1
        assert classic_row["avg_latency_ms"] == 2.5

        csv_txt, mime, fname = export_supervision_data("campaigns", "csv", campaigns_dir=tmp_path)
        assert mime == "text/csv"
        assert "camp1" in csv_txt

        deg = detect_degradation_periods_from_rows(
            [
                {"timestamp": "2026-12-05T10:00:00Z", "unbound_available": "1", "unbound_error_percent": "0"},
                {"timestamp": "2026-12-05T10:00:15Z", "unbound_available": "0", "unbound_servfail_percent": "100", "has_gap": "True"},
            ],
            "test_source",
        )
        assert deg["degradation_count"] == 1
        assert deg["events"][0]["severity"] == "err"

    def test_prepare_ml_from_live_data_and_validate(self, tmp_path):
        sup_csv = tmp_path / "sup.csv"
        scen_csv = tmp_path / "scen.csv"
        sup_csv.write_text(
            "timestamp,prom_window_start,prom_window_end,has_gap,unbound_counter_reset,"
            "unbound_query_rate_per_sec,unbound_error_percent,unbound_servfail_percent,"
            "unbound_nxdomain_percent,resolver_cpu_usage_percent,resolver_memory_usage_percent\n"
            "2026-12-05T10:00:15Z,2026-12-05T10:00:00Z,2026-12-05T10:00:15Z,False,False,4.0,0.0,0.0,10.0,12.0,32.0\n",
            encoding="utf-8",
        )
        scen_csv.write_text(
            "timestamp,window_start,window_end,transport,dnssec,client_avg_latency_ms,avg_response_size,unique_domain_ratio\n"
            "2026-12-05T10:00:15Z,2026-12-05T10:00:00Z,2026-12-05T10:00:15Z,classic,0,2.5,95.0,0.25\n",
            encoding="utf-8",
        )
        res = prepare_ml_from_live_data(tmp_path / "out", sup_csv, scen_csv)
        assert res["accepted_rows"] == 1
        assert res["rejected_rows"] == 0
        assert res["validation"]["valid"] is True

        val = validate_ml_dataset_file(Path(res["ml_csv"]))
        assert val["valid"] is True
        assert val["rows"] == 1


class TestEndToEndPipelineIntegration:

    def test_full_11_step_pipeline_detects_real_anomaly_relays_and_validates(self, isolated_app):
        app, tmp_path = isolated_app
        client = app.test_client()

        # Realistic anomaly window (very high QPS + 95% NXDOMAIN + high CPU) that the real LOF model flags
        sup_csv_text = (
            "timestamp,prom_window_start,prom_window_end,has_gap,unbound_counter_reset,"
            "unbound_query_rate_per_sec,unbound_error_percent,unbound_servfail_percent,"
            "unbound_nxdomain_percent,resolver_cpu_usage_percent,resolver_memory_usage_percent\n"
            "2026-12-05T10:00:15Z,2026-12-05T10:00:00Z,2026-12-05T10:00:15Z,False,False,"
            "180.0,10.0,0.0,95.0,92.0,45.0\n"
        )
        scen_csv_text = (
            "timestamp,window_start,window_end,transport,dnssec,client_avg_latency_ms,avg_response_size,unique_domain_ratio,"
            "total_queries,client_nxdomain_count,client_servfail_count,client_error_count\n"
            "2026-12-05T10:00:15Z,2026-12-05T10:00:00Z,2026-12-05T10:00:15Z,classic,0,85.0,110.0,0.98,2700,2565,0,0\n"
        )

        def fake_run_allow(vm, cmd, timeout=30):
            if "timestamp(unbound_queries_total)" in cmd:
                return 0, "9999999999", ""
            return 0, "ok", ""

        def fake_run(vm, cmd, timeout=30):
            if "cat /tmp/t6_pipe_" in cmd:
                return scen_csv_text
            return ""

        def fake_fetch(dest_path):
            Path(dest_path).parent.mkdir(parents=True, exist_ok=True)
            Path(dest_path).write_text(sup_csv_text, encoding="utf-8")
            return Path(dest_path)

        with (
            mock.patch(
                "pipeline_service.check_vagrant_statuses",
                return_value={
                    "ok": True,
                    "vms": {
                        "router": "running", "primary": "running", "secondary": "running",
                        "resolver": "running", "client": "running", "supervision": "running",
                    },
                },
            ),
            mock.patch(
                "pipeline_service.check_dns_services_status",
                return_value={
                    "services": {
                        "primary": {"active": True, "state": "active"},
                        "secondary": {"active": True, "state": "active"},
                        "resolver": {"active": True, "state": "active"},
                    }
                },
            ),
            mock.patch(
                "pipeline_service.resolve_domain_on_vm",
                return_value={"status": "success", "addresses": ["10.10.20.30"]},
            ),
            mock.patch("pipeline_service.vm_service.run_allow_nonzero", side_effect=fake_run_allow),
            mock.patch("pipeline_service.vm_service.run", side_effect=fake_run),
            mock.patch("pipeline_service.fetch_live_prepared_csv", side_effect=fake_fetch),
        ):
            start_resp = client.post("/api/pipeline/start", json={"transport": "classic", "dnssec": 0, "duration": 15, "qps": 20})
            assert start_resp.status_code == 202
            run_id = start_resp.get_json()["run_id"]

            run_data = None
            for _ in range(120):
                poll = client.get(f"/api/pipeline/runs/{run_id}")
                assert poll.status_code == 200
                run_data = poll.get_json()
                if run_data["status"] != "running":
                    break
                time.sleep(0.1)

            assert run_data["status"] == "awaiting_human", f"Unexpected pipeline state: {run_data}"
            assert len(run_data["pending_alerts"]) >= 1

            pending = run_data["pending_alerts"][0]
            decisions = [True for _ in pending["proposals"]]
            val_resp = client.post(
                f"/api/pipeline/runs/{run_id}/validate",
                json={"filename": pending["filename"], "index": pending["index"], "decisions": decisions, "real": False},
            )
            assert val_resp.status_code == 200
            final_run = val_resp.get_json()["run"]
            assert final_run["status"] == "completed"
            step_statuses = {s["id"]: s["status"] for s in final_run["steps"]}
            assert all(st == "completed" for st in step_statuses.values())
            by_id = {s["id"]: s for s in final_run["steps"]}
            assert by_id["scenario_campaign"]["details"]["windows_preview"]
            assert by_id["prometheus_collect"]["details"]["recent_windows"]
            assert by_id["prepare_data"]["details"]["ml_rows_preview"]
            assert by_id["ml_detect"]["details"]["detections_preview"]
            assert by_id["agent_analyze"]["details"]["proposals_preview"]


class TestVBoxFastStatusLightCssAndAttacker:

    def test_vbox_fast_status_prefers_vboxmanage_over_slow_vagrant(self, tmp_path):
        from ui_service import _check_vbox_fallback, check_vagrant_statuses

        for vm, uid in (("router", "11111111-1111-1111-1111-111111111111"), ("client", "22222222-2222-2222-2222-222222222222")):
            p = tmp_path / ".vagrant" / "machines" / vm / "virtualbox"
            p.mkdir(parents=True)
            (p / "id").write_text(uid, encoding="utf-8")

        def fake_vbox(cmd, **kwargs):
            m = mock.Mock()
            m.returncode = 0
            if cmd[1:] == ["list", "runningvms"]:
                m.stdout = '"dns-project_router" {11111111-1111-1111-1111-111111111111}\n'
            elif cmd[1:] == ["list", "vms"]:
                m.stdout = (
                    '"dns-project_router" {11111111-1111-1111-1111-111111111111}\n'
                    '"dns-project_client" {22222222-2222-2222-2222-222222222222}\n'
                )
            elif len(cmd) >= 3 and cmd[1] == "showvminfo":
                m.stdout = 'name="dns-project_client"\nVMState="saved"\n'
            else:
                m.stdout = ""
            return m

        with (
            mock.patch("ui_service.shutil.which", return_value="VBoxManage"),
            mock.patch("ui_service.subprocess.run", side_effect=fake_vbox),
        ):
            fb = _check_vbox_fallback(base_dir=tmp_path)
            assert fb["router"] == "running"
            assert fb["client"] == "saved"
            assert fb["attacker"] == "not_created"

        with mock.patch("ui_service._check_vbox_fallback", return_value={"router": "running", "attacker": "not_created"}):
            res = check_vagrant_statuses()
            assert res["ok"] is True
            assert res["source"] == "vboxmanage_fast"
            assert res["vms"]["attacker"] == "not_created"

    def test_attacker_attack_api_validation_and_source_vm_guard(self, isolated_app):
        app, _ = isolated_app
        client = app.test_client()

        # Light theme CSS overrides must cover key components cleanly
        css_resp = client.get("/static/css/style.css")
        assert css_resp.status_code == 200
        css_text = css_resp.get_data(as_text=True)
        assert 'html[data-theme="light"] .pill-ok' in css_text
        assert 'html[data-theme="light"] .banner-error' in css_text
        assert 'html[data-theme="light"] .code-box' in css_text

        # Requires confirmation
        r_unconf = client.post("/api/lab/attacker/attack", json={"profile": "nxdomain_burst", "confirmed": False})
        assert r_unconf.status_code == 400

        # Rejects inactive attacker VM with 409
        with mock.patch("app.check_vagrant_statuses", return_value={"ok": True, "vms": {"attacker": "not_created", "resolver": "running"}}):
            r_down = client.post("/api/lab/attacker/attack", json={"profile": "nxdomain_burst", "confirmed": True})
            assert r_down.status_code == 409

        # Rejects DoH on attacker cleanly
        r_doh = client.post("/api/supervision/scenario", json={"source_vm": "attacker", "transport": "doh", "duration": 15})
        assert r_doh.status_code == 400
        r_pipe_doh = client.post("/api/pipeline/start", json={"source_vm": "attacker", "transport": "doh", "duration": 15})
        assert r_pipe_doh.status_code == 400

        # Runs classic isolated attack when attacker + resolver are running
        with (
            mock.patch("app.check_vagrant_statuses", return_value={"ok": True, "vms": {"attacker": "running", "resolver": "running"}}),
            mock.patch("supervision_service.vm_service.run_allow_nonzero", return_value=(0, "ok", "")),
            mock.patch(
                "supervision_service.vm_service.run",
                return_value="timestamp,window_start,window_end,total_queries,client_query_rate,client_avg_latency_ms,avg_response_size,client_nxdomain_count,client_servfail_count,client_error_count\n"
                             "2026-12-05T14:00:15Z,2026-12-05T14:00:00Z,2026-12-05T14:00:15Z,300,20.0,3.1,105,255,0,0\n",
            ),
        ):
            r_ok = client.post("/api/lab/attacker/attack", json={"profile": "nxdomain_burst", "duration": 15, "confirmed": True})
            assert r_ok.status_code == 202
            job_id = r_ok.get_json()["job_id"]
            for _ in range(40):
                jr = client.get(f"/api/supervision/jobs/{job_id}").get_json()
                if jr["status"] != "running":
                    break
                time.sleep(0.05)
            assert jr["status"] == "completed"
            assert jr["result"]["source_vm"] == "attacker"

    def test_vm_service_vbox_ssh_config_fast_resolution(self, tmp_path):
        from vm_service import VMService

        vm_dir = tmp_path / ".vagrant" / "machines" / "client" / "virtualbox"
        vm_dir.mkdir(parents=True)
        (vm_dir / "id").write_text("9b36f31d-c730-49bf-92ac-8ca3d72770ff", encoding="utf-8")
        (vm_dir / "private_key").write_text("dummy-key", encoding="utf-8")

        fake_proc = mock.Mock()
        fake_proc.returncode = 0
        fake_proc.stdout = 'VMState="running"\nForwarding(0)="ssh,tcp,127.0.0.1,2200,,22"\n'

        with (
            mock.patch("vm_service._find_vboxmanage", return_value="VBoxManage"),
            mock.patch("vm_service.subprocess.run", return_value=fake_proc),
        ):
            cfg = VMService._vbox_ssh_config("client", base_dir=tmp_path)
            assert cfg is not None
            assert cfg["hostname"] == "127.0.0.1"
            assert cfg["port"] == "2200"
            assert cfg["user"] == "vagrant"
            assert "private_key" in cfg["identityfile"]

    def test_interactive_pipeline_normal_traffic_completes_without_false_alert(self, isolated_app):
        app, _ = isolated_app
        client = app.test_client()

        base_ts = 1796479200.0  # 2026-12-05T14:00:00Z -> wait, exact iso check:
        from datetime import datetime, timezone
        t_s = "2026-12-05T14:00:00+00:00"
        t_e = "2026-12-05T14:00:15+00:00"
        ts_mid = datetime.fromisoformat(t_s).timestamp() + 5.0

        sup_csv_text = (
            "timestamp,prom_window_start,prom_window_end,has_gap,unbound_counter_reset,"
            "unbound_query_rate_per_sec,unbound_error_percent,unbound_servfail_percent,"
            "unbound_nxdomain_percent,resolver_cpu_usage_percent,resolver_memory_usage_percent\n"
            f"{t_e},{t_s},{t_e},False,False,4.0,0.0,0.0,10.0,10.0,35.0\n"
        )
        fake_batch = json.dumps([
            {
                "domain": "www.lab.test", "rdtype": "A", "transport": "classic", "dnssec": 0,
                "sent_at": ts_mid + i * 0.1, "latency_ms": 2.0, "rcode": 0, "ad_flag": False,
                "size_bytes": 95, "error": None,
            }
            for i in range(10)
        ])

        def fake_run_allow(vm, cmd, timeout=30):
            if "timestamp(unbound_queries_total)" in cmd:
                return 0, "9999999999 9999999999", ""
            return 0, "ok", ""

        def fake_fetch(dest_path):
            Path(dest_path).parent.mkdir(parents=True, exist_ok=True)
            Path(dest_path).write_text(sup_csv_text, encoding="utf-8")
            return Path(dest_path)

        with (
            mock.patch(
                "pipeline_service.check_vagrant_statuses",
                return_value={
                    "ok": True,
                    "vms": {
                        "router": "running", "primary": "running", "secondary": "running",
                        "resolver": "running", "client": "running", "supervision": "running",
                    },
                },
            ),
            mock.patch(
                "pipeline_service.check_dns_services_status",
                return_value={
                    "services": {
                        "primary": {"active": True, "state": "active"},
                        "secondary": {"active": True, "state": "active"},
                        "resolver": {"active": True, "state": "active"},
                    }
                },
            ),
            mock.patch(
                "pipeline_service.resolve_domain_on_vm",
                return_value={"status": "success", "addresses": ["10.10.20.30"]},
            ),
            mock.patch("pipeline_service.vm_service.run_allow_nonzero", side_effect=fake_run_allow),
            mock.patch("pipeline_service.vm_service.run", return_value=fake_batch),
            mock.patch("pipeline_service.fetch_live_prepared_csv", side_effect=fake_fetch),
        ):
            r0 = client.post(
                "/api/pipeline/start",
                json={"capture_mode": "interactive", "transport": "classic", "dnssec": 0},
            )
            assert r0.status_code == 202
            rid = r0.get_json()["run_id"]

            cur = None
            for _ in range(50):
                cur = client.get(f"/api/pipeline/runs/{rid}").get_json()
                if cur["status"] == "awaiting_user_queries":
                    break
                time.sleep(0.05)
            assert cur["status"] == "awaiting_user_queries"

            # Cannot finish before sending queries
            r_empty = client.post(f"/api/pipeline/runs/{rid}/finish-queries")
            assert r_empty.status_code == 400

            # Send 10 real-style normal classic queries
            rq = client.post(
                f"/api/pipeline/runs/{rid}/query",
                json={"domain": "www.lab.test", "rdtype": "A", "transport": "classic", "count": 10},
            )
            assert rq.status_code == 200
            assert rq.get_json()["total_queries"] == 10

            rf = client.post(f"/api/pipeline/runs/{rid}/finish-queries")
            assert rf.status_code == 200

            for _ in range(150):
                cur = client.get(f"/api/pipeline/runs/{rid}").get_json()
                if cur["status"] not in ("running", "awaiting_user_queries"):
                    break
                time.sleep(0.1)

            assert cur["status"] == "completed_no_alerts", f"Expected normal traffic completion: {cur}"
            by_id = {s["id"]: s for s in cur["steps"]}
            assert by_id["ml_detect"]["details"]["anomalies_detected"] == 0
            assert by_id["relay_alerts"]["status"] == "skipped"

    def test_prepare_ml_absorbs_minor_prometheus_scrape_jitter(self, tmp_path):
        sup_csv = tmp_path / "sup_jitter.csv"
        scen_csv = tmp_path / "scen_jitter.csv"
        # Prometheus scraped at +17.19s (2.19s jitter beyond 1.5s default)
        sup_csv.write_text(
            "timestamp,prom_window_start,prom_window_end,has_gap,unbound_counter_reset,"
            "unbound_query_rate_per_sec,unbound_error_percent,unbound_servfail_percent,"
            "unbound_nxdomain_percent,resolver_cpu_usage_percent,resolver_memory_usage_percent\n"
            "2026-12-05T14:42:42.190Z,2026-12-05T14:42:25Z,2026-12-05T14:42:42.190Z,False,False,4.0,0.0,0.0,10.0,8.0,37.9\n",
            encoding="utf-8",
        )
        scen_csv.write_text(
            "timestamp,window_start,window_end,transport,dnssec,client_avg_latency_ms,avg_response_size,unique_domain_ratio\n"
            "2026-12-05T14:42:40Z,2026-12-05T14:42:25Z,2026-12-05T14:42:40Z,classic,0,3.1,56.0,0.15\n",
            encoding="utf-8",
        )
        res = prepare_ml_from_live_data(tmp_path / "out_j", sup_csv, scen_csv)
        assert res["accepted_rows"] == 1
        assert res["rejected_rows"] == 0
        assert res["validation"]["valid"] is True
