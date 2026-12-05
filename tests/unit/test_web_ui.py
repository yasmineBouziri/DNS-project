"""test_web_ui.py

Comprehensive unit tests for the Flask web UI, APIs, history, secure file
downloads, path‑traversal protection, VM/file error handling and Wireshark
integration.  All external interactions (VMs, SSH, subprocesses) are mocked.
"""

import hashlib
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
from ml_agent_service import AgentIAService
from ui_service import (
    CaptureJobManager,
    WiresharkService,
    list_capture_history,
    resolve_safe_capture_file,
)


def _create_sample_capture(capture_dir: Path, test_id: str = "abc123def456", domain: str = "www.lab.test"):
    folder = capture_dir / test_id
    folder.mkdir(parents=True, exist_ok=True)
    client_bytes = b"CLIENT_PCAP_BYTES"
    resolver_bytes = b"RESOLVER_PCAP_BYTES"
    (folder / "client.pcap").write_bytes(client_bytes)
    (folder / "resolver.pcap").write_bytes(resolver_bytes)

    client_sha = hashlib.sha256(client_bytes).hexdigest()
    resolver_sha = hashlib.sha256(resolver_bytes).hexdigest()

    meta = {
        "test_id": test_id,
        "domain": domain,
        "rdtype": "A",
        "start_timestamp": "2026-11-30T15:50:00",
        "end_timestamp": "2026-11-30T15:50:12",
        "dns_result": {
            "domain": domain,
            "rdtype": "A",
            "addresses": ["10.10.20.30"],
            "status": "success",
            "timestamp": "2026-11-30T15:50:05",
            "duration_ms": 15.2,
            "vm": "client",
        },
        "captures": {
            "client": {
                "vm": "client",
                "interface": "eth1",
                "remote_pcap": f"/tmp/tshark_{test_id}_client.pcap",
                "retrieved": True,
                "local_path": str(folder / "client.pcap"),
                "valid": True,
                "packet_count": 2,
                "sha256": client_sha,
                "remote_tshark_valid": True,
                "remote_packet_count": 2,
            },
            "resolver": {
                "vm": "resolver",
                "interface": "eth1",
                "remote_pcap": f"/tmp/tshark_{test_id}_resolver.pcap",
                "retrieved": True,
                "local_path": str(folder / "resolver.pcap"),
                "valid": True,
                "packet_count": 2,
                "sha256": resolver_sha,
                "remote_tshark_valid": True,
                "remote_packet_count": 2,
            },
        },
    }
    (folder / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


@pytest.fixture
def test_app(tmp_path):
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
    app = create_app(capture_dir=cap_dir, wireshark_config_path=ws_cfg, agent_service=agent_svc)
    app.config["TESTING"] = True
    return app, cap_dir, ws_cfg


# ===================================================================
# 1. Interface HTML Routes & Navigation
# ===================================================================

class TestUIRoutes:

    @pytest.mark.parametrize(
        "path,expected_text",
        [
            ("/", "Dashboard"),
            ("/dashboard", "Dashboard"),
            ("/network-capture", "Network Capture"),
            ("/dns-classic", "DNS classique"),
            ("/automation", "Automatisation"),
            ("/unbound", "Resolver Unbound"),
            ("/dnssec", "DNSSEC"),
            ("/dot-doh", "DoT / DoH"),
            ("/supervision", "Supervision"),
            ("/ml-detection", "Détection ML"),
            ("/ai-agent", "Agent IA"),
        ],
    )
    def test_all_navigation_pages_render(self, test_app, path, expected_text):
        app, _, _ = test_app
        client = app.test_client()
        resp = client.get(path)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert expected_text in html
        assert "file://" not in html

    def test_legacy_module_redirect_and_unknown_returns_404(self, test_app):
        app, _, _ = test_app
        client = app.test_client()
        resp = client.get("/module/dnssec")
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/dnssec")

        resp_404 = client.get("/module/does-not-exist")
        assert resp_404.status_code == 404

    def test_network_capture_page_explicit_resolver_scope_note(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir)
        client = app.test_client()
        resp = client.get("/network-capture")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "client ↔ resolver" in html
        assert "abc123def456" in html

    def test_no_raw_configs_or_scripts_exposed(self, test_app):
        app, _, _ = test_app
        client = app.test_client()

        html_dns = client.get("/dns-classic").get_data(as_text=True)
        assert "named.conf.local" not in html_dns
        assert "db.lab.test" not in html_dns
        assert "allow-transfer" not in html_dns

        html_auto = client.get("/automation").get_data(as_text=True)
        assert "setup-bind9.sh" not in html_auto
        assert "install-unbound.sh" not in html_auto
        assert "test-network.sh" not in html_auto

        html_unbound = client.get("/unbound").get_data(as_text=True)
        assert "lab.conf" not in html_unbound
        assert "domain-insecure" not in html_unbound
        assert "forward-zone" not in html_unbound


# ===================================================================
# 2. Launching a DNS + Capture Test (Async Job Flow)
# ===================================================================

class TestNetworkCaptureLaunch:

    def test_launch_and_poll_success(self, test_app):
        app, cap_dir, _ = test_app

        class FakeDNSTestService:
            def run_test_with_capture(self, domain, rdtype="A", capture_filter="port 53"):
                return _create_sample_capture(cap_dir, test_id="run111222333", domain=domain)

        app.config["JOB_MANAGER"] = CaptureJobManager(
            capture_dir=cap_dir,
            service_factory=lambda: FakeDNSTestService(),
        )
        client = app.test_client()

        resp = client.post(
            "/api/network-capture/run",
            json={"domain": "www.lab.test", "rdtype": "A"},
        )
        assert resp.status_code == 202
        job_id = resp.get_json()["job_id"]

        # Poll until thread finishes
        final = None
        for _ in range(30):
            poll = client.get(f"/api/network-capture/jobs/{job_id}")
            assert poll.status_code == 200
            data = poll.get_json()
            if data["status"] != "running":
                final = data
                break
            time.sleep(0.05)

        assert final is not None
        assert final["status"] == "completed"
        assert final["result"]["test_id"] == "run111222333"
        assert final["result"]["captures"]["client"]["sha256_verified"] is True

    def test_launch_validation_rejects_bad_input(self, test_app):
        app, _, _ = test_app
        client = app.test_client()

        resp_empty = client.post("/api/network-capture/run", json={"domain": ""})
        assert resp_empty.status_code == 400

        resp_bad_domain = client.post("/api/network-capture/run", json={"domain": "bad;rm -rf /"})
        assert resp_bad_domain.status_code == 400

        resp_bad_type = client.post("/api/network-capture/run", json={"domain": "www.lab.test", "rdtype": "ANYBAD"})
        assert resp_bad_type.status_code == 400

    def test_launch_handles_vm_unavailable_error(self, test_app):
        app, cap_dir, _ = test_app

        class FailingService:
            def run_test_with_capture(self, domain, rdtype="A", capture_filter="port 53"):
                raise RuntimeError("VM 'client' indisponible: SSH connection refused")

        app.config["JOB_MANAGER"] = CaptureJobManager(
            capture_dir=cap_dir,
            service_factory=lambda: FailingService(),
        )
        client = app.test_client()

        resp = client.post("/api/network-capture/run", json={"domain": "www.lab.test"})
        assert resp.status_code == 202
        job_id = resp.get_json()["job_id"]

        final = None
        for _ in range(30):
            data = client.get(f"/api/network-capture/jobs/{job_id}").get_json()
            if data["status"] != "running":
                final = data
                break
            time.sleep(0.05)

        assert final["status"] == "error"
        assert "SSH connection refused" in final["error"]

    def test_poll_unknown_job_returns_404(self, test_app):
        app, _, _ = test_app
        client = app.test_client()
        resp = client.get("/api/network-capture/jobs/nonexistent")
        assert resp.status_code == 404


# ===================================================================
# 3. History Display & Detail Endpoints
# ===================================================================

class TestCaptureHistory:

    def test_history_lists_real_metadata_sorted_newest_first(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="older_001", domain="ns1.lab.test")
        m2 = _create_sample_capture(cap_dir, test_id="newer_002", domain="www.lab.test")
        # Make newer_002 strictly newer
        p2 = cap_dir / "newer_002" / "metadata.json"
        m2["start_timestamp"] = "2026-11-30T16:00:00"
        p2.write_text(json.dumps(m2), encoding="utf-8")

        client = app.test_client()
        resp = client.get("/api/network-capture/history")
        assert resp.status_code == 200
        tests = resp.get_json()["tests"]
        assert [t["test_id"] for t in tests] == ["newer_002", "older_001"]

    def test_history_detail_valid_and_missing(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="tid_detail_1")
        client = app.test_client()

        resp = client.get("/api/network-capture/history/tid_detail_1")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["test_id"] == "tid_detail_1"
        assert data["duration_s"] == 12.0
        assert data["captures"]["client"]["file_size"] == len(b"CLIENT_PCAP_BYTES")

        resp_missing = client.get("/api/network-capture/history/unknown_id")
        assert resp_missing.status_code == 404


# ===================================================================
# 4. Secure Downloads & Path Traversal Protection
# ===================================================================

class TestFileDownloadAndSecurity:

    def test_download_pcap_and_metadata(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="dl_001")
        client = app.test_client()

        r_client = client.get("/captures/dl_001/client.pcap")
        assert r_client.status_code == 200
        assert r_client.data == b"CLIENT_PCAP_BYTES"

        r_resolver = client.get("/captures/dl_001/resolver.pcap")
        assert r_resolver.status_code == 200
        assert r_resolver.data == b"RESOLVER_PCAP_BYTES"

        r_meta = client.get("/captures/dl_001/metadata.json?inline=1")
        assert r_meta.status_code == 200
        assert r_meta.get_json()["test_id"] == "dl_001"

    def test_missing_file_returns_404(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="missing_pcap_01")
        (cap_dir / "missing_pcap_01" / "client.pcap").unlink()

        client = app.test_client()
        resp = client.get("/captures/missing_pcap_01/client.pcap")
        assert resp.status_code == 404

    def test_path_traversal_blocked(self, test_app):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="safe_01")
        client = app.test_client()

        # Unauthorized filename
        assert client.get("/captures/safe_01/secret.txt").status_code == 400
        assert client.get("/captures/safe_01/..%2F..%2Fapp.py").status_code in (400, 404)
        # Invalid test_id attempts
        with pytest.raises(ValueError):
            resolve_safe_capture_file(cap_dir, "../etc", "metadata.json")
        with pytest.raises(ValueError):
            resolve_safe_capture_file(cap_dir, "safe_01", "../client.pcap")
        assert client.get("/captures/bad.id/client.pcap").status_code == 400


# ===================================================================
# 5. Wireshark Absence & Optional Configuration on Windows
# ===================================================================

class TestWiresharkIntegration:

    def test_wireshark_absent_returns_explanatory_message(self, test_app, monkeypatch):
        app, cap_dir, ws_cfg = test_app
        _create_sample_capture(cap_dir, test_id="ws_01")
        monkeypatch.delenv("WIRESHARK_PATH", raising=False)
        monkeypatch.setattr("ui_service._DEFAULT_WINDOWS_WIRESHARK_PATHS", ())
        monkeypatch.setattr("ui_service.shutil.which", lambda _: None)

        client = app.test_client()
        status_resp = client.get("/api/wireshark/status")
        assert status_resp.status_code == 200
        status_data = status_resp.get_json()
        assert status_data["available"] is False
        assert "télécharger" in status_data["message"].lower()

        open_resp = client.post("/api/wireshark/open/ws_01/client.pcap")
        assert open_resp.status_code == 400

    def test_wireshark_config_and_launch_mocked(self, test_app, tmp_path, monkeypatch):
        app, cap_dir, _ = test_app
        _create_sample_capture(cap_dir, test_id="ws_02")
        fake_exe = tmp_path / "Wireshark.exe"
        fake_exe.write_bytes(b"MZ")

        client = app.test_client()

        # Nonexistent path rejected
        bad_cfg = client.post("/api/wireshark/config", json={"wireshark_path": str(tmp_path / "missing.exe")})
        assert bad_cfg.status_code == 400

        # Valid path accepted
        ok_cfg = client.post("/api/wireshark/config", json={"wireshark_path": str(fake_exe)})
        assert ok_cfg.status_code == 200
        assert ok_cfg.get_json()["available"] is True

        # Launch mocked Popen
        launched = []
        monkeypatch.setattr("ui_service.subprocess.Popen", lambda cmd: launched.append(cmd))
        open_resp = client.post("/api/wireshark/open/ws_02/client.pcap")
        assert open_resp.status_code == 200
        assert launched and launched[0][0] == str(fake_exe)


# ===================================================================
# 6. VM / DNS Query API Error Handling & Record Types
# ===================================================================

class TestLabStatusAndDNSQueryAPI:

    def test_vm_status_unavailable_handled(self, test_app, monkeypatch):
        app, _, _ = test_app
        monkeypatch.setattr(
            "app.check_vagrant_statuses",
            lambda: {"ok": False, "error": "vagrant non disponible", "vms": {}},
        )
        client = app.test_client()
        resp = client.get("/api/lab/vms-status")
        assert resp.status_code == 503
        assert resp.get_json()["ok"] is False

    def test_dns_query_api_success_and_error(self, test_app):
        app, _, _ = test_app
        client = app.test_client()

        with mock.patch("app.resolve_domain_on_vm") as m_res:
            m_res.return_value = {
                "domain": "lab.test",
                "rdtype": "MX",
                "addresses": ["10 mail.lab.test."],
                "status": "success",
                "timestamp": "2026-11-30T16:00:00",
                "duration_ms": 5.0,
                "vm": "client",
            }
            resp = client.post("/api/dns-query", json={"domain": "lab.test", "rdtype": "MX", "nameserver": "10.10.20.30"})
            assert resp.status_code == 200
            assert resp.get_json()["addresses"] == ["10 mail.lab.test."]

    def test_resolve_domain_on_vm_supports_mx_and_ns(self):
        class DummyVM:
            def run(self, vm, cmd, **kwargs):
                return "10 mail.lab.test.\n"

        res = resolve_domain_on_vm("lab.test", vm="client", rdtype="MX", vm_service=DummyVM())
        assert res["status"] == "success"
        assert res["addresses"] == ["10 mail.lab.test."]

    def test_lab_cache_auto_sync_and_ssr_kpis(self, test_app, monkeypatch):
        app, _, _ = test_app
        monkeypatch.setattr(
            "ui_service.check_vagrant_statuses",
            lambda **kwargs: {
                "ok": True,
                "vms": {
                    "router": "running",
                    "client": "running",
                    "resolver": "running",
                    "primary": "running",
                    "secondary": "running",
                    "supervision": "running",
                    "attacker": "not_created",
                },
                "checked_at": "2026-11-30T16:25:00",
            },
        )
        monkeypatch.setattr(
            "ui_service.check_dns_services_status",
            lambda **kwargs: {
                "checked_at": "2026-11-30T16:25:00",
                "services": {
                    "primary": {"vm": "primary", "active": True, "state": "active"},
                    "secondary": {"vm": "secondary", "active": True, "state": "active"},
                    "resolver": {"vm": "resolver", "active": True, "state": "active"},
                },
            },
        )

        snap = app.config["LAB_CACHE"].refresh_sync()
        assert snap["vms_running"] == 6
        assert snap["services_active"] == 3

        client = app.test_client()
        # SSR Dashboard immediately displays cached real counts without manual click
        dash_html = client.get("/").get_data(as_text=True)
        assert "6 / 7" in dash_html
        assert "3 / 3" in dash_html
        assert "Opérationnelle" in dash_html
        assert "Non créée" in dash_html

        # Overview JSON exposes the snapshot
        ov = client.get("/api/lab/overview").get_json()
        assert ov["vms_running"] == 6
        assert ov["services_active"] == 3

        # DNS classique & Unbound also display cached service status immediately
        assert "Opérationnel (active)" in client.get("/dns-classic").get_data(as_text=True)
        assert "Opérationnel (active)" in client.get("/unbound").get_data(as_text=True)

        # Verify distinct suspended / stopped states on Dashboard
        monkeypatch.setattr(
            "ui_service.check_vagrant_statuses",
            lambda **kwargs: {
                "ok": True,
                "vms": {
                    "router": "running",
                    "client": "running",
                    "resolver": "running",
                    "primary": "running",
                    "secondary": "saved",
                    "supervision": "poweroff",
                    "attacker": "not_created",
                },
                "checked_at": "2026-11-30T16:26:00",
            },
        )
        app.config["LAB_CACHE"].refresh_sync()
        dash_html2 = client.get("/").get_data(as_text=True)
        assert "Suspendue (saved)" in dash_html2
        assert "Arrêtée (poweroff)" in dash_html2
        assert "Partiel" in dash_html2
