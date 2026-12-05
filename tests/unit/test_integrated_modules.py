"""test_integrated_modules.py

Unit and API tests for security hardening and all integrated lab modules:
- Security: Wireshark binary allowlist, capture filter validation, domain/PID checks, dry-run enforcement
- BIND9 replication/SOA, Unbound control, Network zone checks
- DNSSEC (validated / unvalidated / rejected, confirmed tamper)
- DoT / DoH (kdig parsing, historical vs live separation)
- Task 6 Supervision (Prometheus targets, timeseries, datasets, async jobs)
- Task 7 ML Detection (real lab model overview & isolated detect.py execution)
- Agent IA (relay_alerts, human validation, checkpoints, PROTECTED_IPS, dry-run strict)
"""

import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src")))

from app import create_app
from capture_service import validate_capture_filter
from dns_resolver import is_valid_domain, resolve_domain_on_vm
from lab_modules_service import (
    parse_dig_dnssec_output,
    parse_kdig_output,
    parse_soa_record,
)
from ml_agent_service import AgentIAService
from ui_service import WiresharkService
from vm_service import vm_service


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
    app = create_app(
        capture_dir=cap_dir,
        wireshark_config_path=ws_cfg,
        agent_service=agent_svc,
        ml_runs_dir=tmp_path / "ml_runs",
        campaigns_dir=tmp_path / "live_campaigns",
    )
    app.config["TESTING"] = True
    return app, tmp_path


# ===================================================================
# 1. Security Hardening Tests
# ===================================================================

class TestSecurityHardening:

    def test_wireshark_rejects_scripts_and_arbitrary_binaries(self, tmp_path, monkeypatch):
        ws_cfg = tmp_path / "wireshark_config.json"
        ws = WiresharkService(config_path=ws_cfg)
        monkeypatch.delenv("WIRESHARK_PATH", raising=False)
        monkeypatch.setattr("ui_service._DEFAULT_WINDOWS_WIRESHARK_PATHS", ())
        monkeypatch.setattr("ui_service.shutil.which", lambda _: None)

        evil_bat = tmp_path / "wireshark.bat"
        evil_bat.write_text("@echo off\n", encoding="utf-8")
        with pytest.raises(ValueError):
            ws.configure_path(str(evil_bat))

        evil_exe = tmp_path / "wireshark-evil.exe"
        evil_exe.write_bytes(b"MZ")
        with pytest.raises(ValueError):
            ws.configure_path(str(evil_exe))

        # Tampered config file pointing to calc.exe / cmd.exe must be blocked at resolve time too
        calc = tmp_path / "calc.exe"
        calc.write_bytes(b"MZ")
        ws_cfg.write_text(json.dumps({"wireshark_path": str(calc)}), encoding="utf-8")
        assert ws.resolve_executable() is None
        status = ws.get_status()
        assert status["available"] is False
        assert "bloqué" in status["message"].lower()

    def test_capture_filter_and_domain_validation(self, isolated_app):
        app, _ = isolated_app
        client = app.test_client()

        with pytest.raises(ValueError):
            validate_capture_filter("-w /tmp/pwn")
        with pytest.raises(ValueError):
            validate_capture_filter("port 53; id")
        with pytest.raises(ValueError):
            validate_capture_filter("port 53 && $(whoami)")
        assert validate_capture_filter("port 53 or port 853") == "port 53 or port 853"

        resp = client.post("/api/network-capture/run", json={"domain": "www.lab.test", "capture_filter": "port 53; id"})
        assert resp.status_code == 400

        assert not is_valid_domain("-flag")
        assert not is_valid_domain("a..b.test")
        assert client.get("/dns-test?domain=-option").status_code == 400

        res = resolve_domain_on_vm("-option", vm="client", rdtype="A")
        assert res["status"] == "error"

    def test_vm_service_pid_validation(self):
        with pytest.raises(ValueError):
            vm_service.is_process_alive("client", -1)
        with pytest.raises(ValueError):
            vm_service.stop_process("client", "123; rm -rf /")  # type: ignore[arg-type]


# ===================================================================
# 2. BIND9, Unbound & Network APIs
# ===================================================================

class TestInfraAndDnsApis:

    def test_soa_parser_and_bind9_api(self, isolated_app, monkeypatch):
        parsed = parse_soa_record("ns1.lab.test. admin.lab.test. 3 604800 86400 2419200 604800")
        assert parsed["serial"] == 3
        assert parsed["mname"] == "ns1.lab.test."

        app, _ = isolated_app
        client = app.test_client()
        monkeypatch.setattr(
            "app.get_bind9_status",
            lambda: {
                "checked_at": "2026-12-03T12:00:00",
                "servers": {"primary": {"active": True}, "secondary": {"active": True}},
                "replication": {"primary_serial": 3, "secondary_serial": 3, "in_sync": True, "status": "Synchronisée"},
            },
        )
        r = client.get("/api/bind9/status")
        assert r.status_code == 200
        assert r.get_json()["replication"]["in_sync"] is True

    def test_dns_service_control_allowlist_and_error(self, isolated_app, monkeypatch):
        app, _ = isolated_app
        client = app.test_client()

        bad_target = client.post("/api/dns-service/control", json={"target": "router", "action": "restart"})
        assert bad_target.status_code == 400

        bad_action = client.post("/api/dns-service/control", json={"target": "primary", "action": "rm -rf /"})
        assert bad_action.status_code == 400

        monkeypatch.setattr(
            "app.control_dns_service",
            lambda target, action: {"ok": True, "target": target, "action": action, "state": "active", "active": True},
        )
        ok_resp = client.post("/api/dns-service/control", json={"target": "resolver", "action": "flush_cache"})
        assert ok_resp.status_code == 200
        assert ok_resp.get_json()["state"] == "active"

    def test_network_verify_api(self, isolated_app, monkeypatch):
        app, _ = isolated_app
        client = app.test_client()
        monkeypatch.setattr(
            "app.verify_network_zones",
            lambda: {"passed": 9, "total": 9, "all_passed": True, "router_ip_forward": True, "checks": []},
        )
        r = client.post("/api/network/verify")
        assert r.status_code == 200
        assert r.get_json()["all_passed"] is True


# ===================================================================
# 3. DNSSEC Tests
# ===================================================================

class TestDnssecModule:

    def test_parse_dig_dnssec_distinguishes_validated_unvalidated_rejected(self):
        validated_raw = """
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
;; ANSWER SECTION:
www.lab.test. 300 IN A 10.10.20.30
www.lab.test. 300 IN RRSIG A 13 3 300 20261231000000 20261201000000 12345 lab.test. ABC==
;; Query time: 3 msec
"""
        v = parse_dig_dnssec_output(validated_raw, "www.lab.test", "A", check_disabled=False)
        assert v["outcome"] == "validated"
        assert v["ad_flag"] is True
        assert len(v["rrsigs"]) == 1

        cd_res = parse_dig_dnssec_output(validated_raw.replace(" ad;", " cd;"), "www.lab.test", "A", check_disabled=True)
        assert cd_res["outcome"] == "unvalidated"

        servfail_raw = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 99\n;; flags: qr rd ra; QUERY: 1\n;; Query time: 4 msec\n"
        rej = parse_dig_dnssec_output(servfail_raw, "www.lab.test", "A", check_disabled=False)
        assert rej["outcome"] == "rejected"

    def test_dnssec_tamper_requires_confirmation(self, isolated_app, monkeypatch):
        app, _ = isolated_app
        client = app.test_client()

        unconfirmed = client.post("/api/dnssec/tamper", json={"action": "break", "confirmed": False})
        assert unconfirmed.status_code == 400

        monkeypatch.setattr(
            "app.run_dnssec_tamper",
            lambda action, confirmed=False: {"action": action, "tampered": True, "verification": {"dns_status": "SERVFAIL"}},
        )
        confirmed = client.post("/api/dnssec/tamper", json={"action": "break", "confirmed": True})
        assert confirmed.status_code == 200
        assert confirmed.get_json()["verification"]["dns_status"] == "SERVFAIL"


# ===================================================================
# 4. DoT / DoH Tests
# ===================================================================

class TestDotDohModule:

    def test_parse_kdig_doh_and_tls_error(self):
        doh_raw = """
;; TLS session (TLS1.3)-(ECDHE-SECP256R1)-(RSA-PSS-RSAE-SHA256)-(AES-256-GCM)
;; HTTP session (HTTP/2-POST)-(resolver.lab.test/dns-query)-(status: 200)
;; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 0
;; Flags: qr rd ra ad; QUERY: 1; ANSWER: 1; AUTHORITY: 0; ADDITIONAL: 1
;; ANSWER SECTION:
www.lab.test. 300 IN A 10.10.20.30
;; Received 72 B
;; From 10.10.10.20@443(HTTPS) in 3.3 ms
"""
        parsed = parse_kdig_output(doh_raw, "doh", "www.lab.test", "A", rc=0)
        assert parsed["ok"] is True
        assert parsed["latency_ms"] == 3.3
        assert parsed["bytes_received"] == 72
        assert "TLS1.3" in parsed["tls_session"]
        assert "status: 200" in parsed["http_session"]

        err_raw = ";; WARNING: TLS, handshake failed\n;; ERROR: failed to query server 10.10.10.20@853(TCP)\n"
        failed = parse_kdig_output(err_raw, "dot", "www.lab.test", "A", rc=1)
        assert failed["ok"] is False
        assert "handshake failed" in failed["error"]

    def test_dot_doh_status_exposes_historical_separately(self, isolated_app, monkeypatch):
        app, _ = isolated_app
        client = app.test_client()
        monkeypatch.setattr("lab_modules_service.vm_service.run_allow_nonzero", lambda *a, **kw: (0, "active", ""))
        r = client.get("/api/dot-doh/status")
        assert r.status_code == 200
        data = r.get_json()
        assert data["historical"]["is_historical"] is True
        assert len(data["historical"]["latency_summary"]) == 3


# ===================================================================
# 5. Task 6 Supervision APIs
# ===================================================================

class TestSupervisionModule:

    def test_supervision_datasets_and_invalid_scenario(self, isolated_app, monkeypatch):
        app, _ = isolated_app
        client = app.test_client()

        monkeypatch.setattr("supervision_service.vm_service.run_allow_nonzero", lambda *a, **kw: (1, "", "vm off"))
        ds = client.get("/api/supervision/datasets")
        assert ds.status_code == 200
        payload = ds.get_json()
        assert len(payload["historical_datasets"]) >= 4

        bad = client.post("/api/supervision/scenario", json={"transport": "quic", "qtype": "A"})
        assert bad.status_code == 400

    def test_run_scenario_with_ntp_retry_attacker_resyncs_on_clock_refusal(self, monkeypatch):
        from supervision_service import run_scenario_with_ntp_retry

        calls = []

        def fake_run(vm, cmd, timeout=None):
            calls.append((vm, cmd))
            if "timedatectl" in cmd:
                return 0, "", ""
            # First scenario call rejects due to clock offset, second succeeds
            scen_calls = [c for c in calls if "run_dns_scenario.py" in c[1]]
            if len(scen_calls) == 1:
                return 1, "", "[CLOCK] REFUS : Écart d'horloge (2.715s) > 1.20s."
            return 0, "SCENARIO OK", ""

        monkeypatch.setattr("supervision_service.vm_service.run_allow_nonzero", fake_run)
        rc, out, err = run_scenario_with_ntp_retry(
            "attacker",
            "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20",
            timeout=60,
        )
        assert rc == 0
        assert out == "SCENARIO OK"
        # 1 pre-sync check + 1 failed scenario + 1 forced NTP restart + 1 retried scenario
        assert len(calls) == 4
        assert "'1' = '1'" in calls[2][1]



# ===================================================================
# 6. Task 7 ML Detection Tests (Real Lab Model + detect.py)
# ===================================================================

class TestMlDetectionModule:

    def test_ml_overview_and_real_detect_isolated(self, isolated_app):
        app, _ = isolated_app
        client = app.test_client()

        ov = client.get("/api/ml/overview")
        assert ov.status_code == 200
        data = ov.get_json()
        assert data["historical_alerts"]["is_live"] is False
        assert data["historical_alerts"]["summary"]["total_alerts"] == 400
        assert len(data["limitations"]) >= 3

        # Reject unauthorized dataset key
        bad = client.post("/api/ml/detect", json={"dataset": "../../etc/passwd"})
        assert bad.status_code == 400

        # Execute real detect.py on 4-row ml_ready_v4 into isolated temp folder
        res = client.post("/api/ml/detect", json={"dataset": "ml_ready_v4", "model": "lab_without_memory_usage"})
        assert res.status_code == 200
        run_data = res.get_json()
        assert run_data["total_observations"] == 4
        assert run_data["source"] == "detect_run"
        assert len(run_data["detections_preview"]) == 4

        # Persisted run appears in /api/ml/overview history & is inspectable via /api/ml/runs/<run_id>
        ov2 = client.get("/api/ml/overview").get_json()
        assert any(r["run_id"] == run_data["run_id"] for r in ov2["run_history"])
        det = client.get(f"/api/ml/runs/{run_data['run_id']}")
        assert det.status_code == 200
        det_json = det.get_json()
        assert det_json["run_id"] == run_data["run_id"]
        assert len(det_json["detections_preview"]) == 4

        # Invalid or unknown run IDs are cleanly rejected
        assert client.get("/api/ml/runs/..%2Fetc").status_code in (400, 404)
        assert client.get("/api/ml/runs/nonexistent_run_123").status_code == 404


# ===================================================================
# 7. Agent IA Tests (Dry-Run Strict + Human Validation + Relay)
# ===================================================================

class TestAgentIaModule:

    def test_agent_ia_relay_human_decision_and_strict_dry_run(self, isolated_app):
        app, _ = isolated_app
        client = app.test_client()

        # 1. Relay flood_sans_ip sample (produces 2 actions: rate_limit_global + notify_only)
        r_relay = client.post("/api/agent-ia/relay", json={"source": "exemple_flood_sans_ip"})
        assert r_relay.status_code == 200
        assert r_relay.get_json()["transmitted"] == 1

        # 2. Check pending queue & proposals
        st = client.get("/api/agent-ia/state").get_json()
        assert st["mode"] == "dry-run"
        assert st["real_execution_blocked"] is True
        assert st["pending_count"] == 1
        pending = st["pending_alerts"][0]
        assert len(pending["proposals"]) == 2

        # 3. Attempting real=True must be forbidden (403)
        forb = client.post("/api/agent-ia/decide", json={
            "filename": pending["filename"],
            "index": pending["index"],
            "decisions": [True, False],
            "real": True,
        })
        assert forb.status_code == 403

        # 4. Submit explicit human decisions in dry-run
        dec = client.post("/api/agent-ia/decide", json={
            "filename": pending["filename"],
            "index": pending["index"],
            "decisions": [True, False],
            "real": False,
        })
        assert dec.status_code == 200
        dec_data = dec.get_json()
        assert dec_data["mode"] == "dry-run"
        assert dec_data["outcomes"][0]["result"] == "dry-run (non exécuté)"
        assert dec_data["outcomes"][1]["result"] == "refused"
        assert dec_data["file_archived_to"] is not None

        # 5. Protected IP safeguard: relay exemple_ip_protegee -> only notify_only allowed
        r_prot = client.post("/api/agent-ia/relay", json={"source": "exemple_ip_protegee"})
        assert r_prot.status_code == 200
        st2 = client.get("/api/agent-ia/state").get_json()
        prot_alert = st2["pending_alerts"][0]
        assert prot_alert["protected_ip"] is True
        assert all(p["action"] == "notify_only" for p in prot_alert["proposals"])
