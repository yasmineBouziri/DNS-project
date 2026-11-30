"""test_dns_test_service.py

Unit tests for:
  - ``dns_resolver.resolve_domain``  (success & failure)
  - ``CaptureService.discover_interface``
  - ``DNSTestService.run_test_with_capture``  (all paths)

All external interactions (VM SSH, subprocess, socket) are mocked.
"""

import json
import sys
import os
from pathlib import Path
from typing import Optional
from unittest import mock

import pytest

# Add src to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src")))


# ===================================================================
# 1. Tests for dns_resolver.resolve_domain
# ===================================================================
from dns_resolver import resolve_domain, resolve_domain_on_vm


class TestResolveSuccess:
    """DNS resolution returns addresses."""

    def test_resolve_domain_success(self):
        fake_infos = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("93.184.216.34", 0)),  # duplicate
        ]
        with mock.patch("dns_resolver.socket.getaddrinfo", return_value=fake_infos):
            result = resolve_domain("example.com")
        assert result["status"] == "success"
        assert result["domain"] == "example.com"
        assert result["addresses"] == ["93.184.216.34"]
        assert "timestamp" in result
        assert result["duration_ms"] >= 0

    def test_resolve_domain_multiple_addresses(self):
        fake_infos = [
            (2, 1, 6, "", ("1.1.1.1", 0)),
            (2, 1, 6, "", ("2.2.2.2", 0)),
        ]
        with mock.patch("dns_resolver.socket.getaddrinfo", return_value=fake_infos):
            result = resolve_domain("multi.example.com")
        assert result["status"] == "success"
        assert result["addresses"] == ["1.1.1.1", "2.2.2.2"]


class TestResolveFailure:
    """DNS resolution fails gracefully."""

    def test_resolve_domain_failure(self):
        import socket
        with mock.patch(
            "dns_resolver.socket.getaddrinfo",
            side_effect=socket.gaierror("[Errno 8] nodename nor servname provided"),
        ):
            result = resolve_domain("nonexistent.invalid")
        assert result["status"] == "error"
        assert result["addresses"] == []
        assert "error" in result
        assert result["domain"] == "nonexistent.invalid"


# ===================================================================
# 1b. Tests for dns_resolver.resolve_domain_on_vm
# ===================================================================

class MockVMServiceForDig:
    def __init__(self, dig_output: str = "", should_fail: bool = False):
        self._dig_output = dig_output
        self._should_fail = should_fail

    def run(self, vm, cmd, **kwargs):
        if self._should_fail:
            raise RuntimeError("SSH connection refused")
        return self._dig_output


class TestResolveDomainOnVM:

    def test_success_single_ip(self):
        vm_svc = MockVMServiceForDig("10.10.20.30\n")
        result = resolve_domain_on_vm("lab.test", vm="client", vm_service=vm_svc)
        assert result["status"] == "success"
        assert result["addresses"] == ["10.10.20.30"]
        assert result["vm"] == "client"

    def test_success_multiple_ips(self):
        vm_svc = MockVMServiceForDig("10.10.20.30\n10.10.20.31\n")
        result = resolve_domain_on_vm("lab.test", vm="client", vm_service=vm_svc)
        assert result["addresses"] == ["10.10.20.30", "10.10.20.31"]

    def test_no_result_returns_error(self):
        vm_svc = MockVMServiceForDig("")
        result = resolve_domain_on_vm("nope.test", vm="client", vm_service=vm_svc)
        assert result["status"] == "error"
        assert result["addresses"] == []

    def test_ssh_failure(self):
        vm_svc = MockVMServiceForDig(should_fail=True)
        result = resolve_domain_on_vm("lab.test", vm="client", vm_service=vm_svc)
        assert result["status"] == "error"
        assert "dig failed" in result["error"]

    def test_parses_vm_dns_ms_marker(self):
        vm_svc = MockVMServiceForDig("10.10.20.30\n;;VM_DNS_MS=4\n")
        result = resolve_domain_on_vm("www.lab.test", vm="client", vm_service=vm_svc)
        assert result["status"] == "success"
        assert result["addresses"] == ["10.10.20.30"]
        assert result["dns_query_ms"] == 4.0


# ===================================================================
# 2. Tests for CaptureService.discover_interface
# ===================================================================
from capture_service import CaptureService


class DummyVMServiceForDiscover:
    """Minimal mock of vm_service for discover_interface tests."""

    def __init__(self, addr_output: str):
        self._addr_output = addr_output

    def run(self, vm, cmd, **kwargs):
        if "ip -o addr show" in cmd:
            return self._addr_output
        return ""


class TestDiscoverInterface:

    def test_discover_client_interface(self, monkeypatch):
        addr_output = (
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
            "2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope global enp0s3\n"
            "3: enp0s8    inet 10.10.10.10/24 brd 10.10.10.255 scope global enp0s8\n"
        )
        dummy = DummyVMServiceForDiscover(addr_output)
        monkeypatch.setattr("capture_service.vm_service", dummy)
        cs = CaptureService()
        iface = cs.discover_interface("client")
        assert iface == "enp0s8"

    def test_discover_resolver_interface(self, monkeypatch):
        addr_output = (
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
            "2: eth0    inet 10.0.2.15/24 scope global eth0\n"
            "3: eth1    inet 10.10.10.20/24 scope global eth1\n"
        )
        dummy = DummyVMServiceForDiscover(addr_output)
        monkeypatch.setattr("capture_service.vm_service", dummy)
        cs = CaptureService()
        iface = cs.discover_interface("resolver")
        assert iface == "eth1"

    def test_discover_fallback_to_first_non_lo(self, monkeypatch):
        addr_output = (
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
            "2: ens33    inet 192.168.1.5/24 scope global ens33\n"
        )
        dummy = DummyVMServiceForDiscover(addr_output)
        monkeypatch.setattr("capture_service.vm_service", dummy)
        cs = CaptureService()
        # "client" expects 10.10.10.x — not found, so fall back to ens33
        iface = cs.discover_interface("client")
        assert iface == "ens33"

    def test_discover_no_interfaces_raises(self, monkeypatch):
        addr_output = "1: lo    inet 127.0.0.1/8 scope host lo\n"
        dummy = DummyVMServiceForDiscover(addr_output)
        monkeypatch.setattr("capture_service.vm_service", dummy)
        cs = CaptureService()
        with pytest.raises(RuntimeError, match="No suitable capture interface"):
            cs.discover_interface("client")

    def test_discover_ssh_failure_raises(self, monkeypatch):
        class FailingVM:
            def run(self, vm, cmd, **kwargs):
                raise RuntimeError("SSH timeout")

        monkeypatch.setattr("capture_service.vm_service", FailingVM())
        cs = CaptureService()
        with pytest.raises(RuntimeError, match="Cannot list interfaces"):
            cs.discover_interface("client")


# ===================================================================
# 3. Tests for DNSTestService.run_test_with_capture
# ===================================================================
from dns_test_service import DNSTestService


class MockCaptureService:
    """Full mock of CaptureService for orchestrator tests."""

    def __init__(self, capture_dir: Optional[Path] = None):
        self._capture_dir = capture_dir or Path("captures")
        self._sessions = {}
        self._start_calls = []
        self._stop_calls = []
        self._retrieve_calls = []
        self._fail_start_role = None      # set to "client" or "resolver" to simulate failure
        self._fail_stop_role = None
        self._fail_retrieve_role = None

    def discover_interface(self, vm):
        return {"client": "enp0s8", "resolver": "eth1"}.get(vm, "eth0")

    def start_capture(self, vm, test_id, role, iface, capture_filter=""):
        self._start_calls.append((vm, test_id, role, iface))
        if self._fail_start_role == role:
            raise RuntimeError(f"Simulated start failure for {role}")
        import time as _time
        self._sessions.setdefault(test_id, {})[role] = {
            "vm": vm,
            "iface": iface,
            "pid": 9999,
            "remote_pcap": f"/tmp/tshark_{test_id}_{role}.pcap",
            "start_ts": _time.time(),
        }
        return 9999, f"/tmp/tshark_{test_id}_{role}.pcap"

    def stop_capture(self, test_id, role, timeout=10):
        self._stop_calls.append((test_id, role, timeout))
        if self._fail_stop_role == role:
            raise RuntimeError(f"Simulated stop failure for {role}")
        sess = self._sessions.get(test_id, {}).get(role)
        if sess:
            import time as _time
            sess["end_ts"] = _time.time()

    def validate_remote_capture(self, test_id, role):
        return {"valid": True, "packet_count": 5}

    def retrieve_capture(self, test_id, role):
        self._retrieve_calls.append((test_id, role))
        if self._fail_retrieve_role == role:
            raise RuntimeError(f"Simulated retrieve failure for {role}")
        p = self._capture_dir / test_id / f"{role}.pcap"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"PCAP_MOCK_DATA")
        return p

    def validate_capture(self, pcap_path):
        if pcap_path.exists():
            return {"valid": True, "packet_count": 5}
        return {"valid": False, "error": "file not found"}


class TestDNSTestServiceSuccess:

    def test_full_success(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            mock_resolve.return_value = {
                "domain": "www.lab.test",
                "addresses": ["10.10.20.30"],
                "status": "success",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 1.5,
            }
            result = svc.run_test_with_capture("www.lab.test", settle_delay=0)

        assert result["test_id"]
        assert result["dns_result"]["status"] == "success"
        assert len(mock_cs._start_calls) == 2
        assert len(mock_cs._stop_calls) == 2
        assert len(mock_cs._retrieve_calls) == 2
        # metadata.json should exist and contain SHA-256
        meta_path = Path(result["metadata_path"])
        assert meta_path.exists()
        meta = json.loads(meta_path.read_text())
        assert meta["domain"] == "www.lab.test"
        assert meta["captures"]["client"]["sha256"]
        assert meta["captures"]["resolver"]["sha256"]
        assert "timings" in meta
        for key in ("prepare_and_start_s", "dns_step_s", "stop_s", "transfer_s", "validate_s", "total_s"):
            assert key in meta["timings"]


class TestDNSTestServiceClientStartFailure:

    def test_client_start_failure_aborts(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        mock_cs._fail_start_role = "client"
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            with pytest.raises(RuntimeError, match="client capture"):
                svc.run_test_with_capture("www.lab.test", settle_delay=0)
        # DNS resolution should NOT have been called
        mock_resolve.assert_not_called()
        # No stop calls should have been made (nothing to stop)
        assert len(mock_cs._stop_calls) == 0


class TestDNSTestServiceResolverStartFailure:

    def test_resolver_start_failure_stops_client(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        mock_cs._fail_start_role = "resolver"
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            with pytest.raises(RuntimeError, match="resolver capture"):
                svc.run_test_with_capture("www.lab.test", settle_delay=0)
        mock_resolve.assert_not_called()
        # Client capture must have been stopped (rollback)
        assert any(role == "client" for _, role, _ in mock_cs._stop_calls)


class TestDNSTestServiceDNSFailure:

    def test_dns_failure_still_stops_captures(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            mock_resolve.return_value = {
                "domain": "fail.test",
                "addresses": [],
                "status": "error",
                "error": "NXDOMAIN",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 0,
            }
            result = svc.run_test_with_capture("fail.test", settle_delay=0)

        # Both captures should still be stopped
        assert len(mock_cs._stop_calls) == 2
        assert result["dns_result"]["status"] == "error"


class TestDNSTestServiceStopFailure:

    def test_stop_failure_still_retrieves(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        mock_cs._fail_stop_role = "resolver"
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            mock_resolve.return_value = {
                "domain": "www.lab.test",
                "addresses": ["10.10.20.30"],
                "status": "success",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 1.0,
            }
            result = svc.run_test_with_capture("www.lab.test", settle_delay=0)

        # Both retrieval attempts should happen
        assert len(mock_cs._retrieve_calls) == 2
        # metadata should record the error
        assert "error" in result["captures"]["resolver"] or "stop_error" in result["captures"].get("resolver", {}).get("error", "")


class TestDNSTestServiceRetrieveFailure:

    def test_retrieve_failure_recorded_in_metadata(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        mock_cs._fail_retrieve_role = "client"
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            mock_resolve.return_value = {
                "domain": "www.lab.test",
                "addresses": ["10.10.20.30"],
                "status": "success",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 1.0,
            }
            result = svc.run_test_with_capture("www.lab.test", settle_delay=0)

        client_cap = result["captures"]["client"]
        assert client_cap["retrieved"] is False
        assert "error" in client_cap


class TestDNSTestServiceMetadata:

    def test_metadata_file_content(self, tmp_path):
        mock_cs = MockCaptureService(capture_dir=tmp_path)
        svc = DNSTestService(capture_service=mock_cs, capture_dir=tmp_path)

        with mock.patch("dns_test_service.resolve_domain_on_vm") as mock_resolve:
            mock_resolve.return_value = {
                "domain": "www.lab.test",
                "addresses": ["10.10.20.30"],
                "status": "success",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 1.5,
            }
            result = svc.run_test_with_capture("www.lab.test", settle_delay=0)

        meta_path = Path(result["metadata_path"])
        meta = json.loads(meta_path.read_text())
        assert meta["test_id"] == result["test_id"]
        assert meta["domain"] == "www.lab.test"
        assert "start_timestamp" in meta
        assert "end_timestamp" in meta
        assert "client" in meta["captures"]
        assert "resolver" in meta["captures"]
        assert meta["captures"]["client"]["interface"] == "enp0s8"
        assert meta["captures"]["resolver"]["interface"] == "eth1"


# ===================================================================
# 4. Tests for binary PCAP/PCAPNG validation & Flask /dns-test route
# ===================================================================
import struct


class TestPcapBinaryValidation:

    def test_valid_classic_pcap(self, tmp_path):
        # 24-byte LE PCAP global header + 2 tiny packet records
        global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        pkt_payload = b"\x00" * 10
        pkt_hdr = struct.pack("<IIII", 1, 0, len(pkt_payload), len(pkt_payload))
        pcap_file = tmp_path / "valid.pcap"
        pcap_file.write_bytes(global_hdr + pkt_hdr + pkt_payload + pkt_hdr + pkt_payload)

        count = CaptureService._count_pcap_packets_binary(pcap_file)
        assert count == 2

    def test_valid_pcapng(self, tmp_path):
        # SHB (type=0x0a0d0d0a, len=28, BOM=0x1a2b3c4d LE -> bytes 4d 3c 2b 1a, major=1, minor=0, sec_len=-1, len=28)
        shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
        # EPB (type=0x00000006, len=32, 0-byte body padding + trailer)
        epb = struct.pack("<IIIIIII", 0x00000006, 32, 0, 0, 0, 0, 0) + struct.pack("<I", 32)
        pcapng_file = tmp_path / "valid.pcapng"
        pcapng_file.write_bytes(shb + epb)

        count = CaptureService._count_pcap_packets_binary(pcapng_file)
        assert count == 1

    def test_corrupt_pcap_raises(self, tmp_path):
        bad_file = tmp_path / "bad.pcap"
        bad_file.write_bytes(b"NOT_A_PCAP_FILE_AT_ALL_1234567890")
        with pytest.raises(RuntimeError, match="Invalid PCAP magic"):
            CaptureService._count_pcap_packets_binary(bad_file)


class TestFlaskAppRoutes:

    def test_index_and_dns_test_route(self):
        from app import app as flask_app
        client = flask_app.test_client()

        resp_health = client.get("/api/health")
        assert resp_health.status_code == 200
        assert resp_health.get_json()["status"] == "ok"

        resp_home = client.get("/")
        assert resp_home.status_code == 200
        assert b"Network Capture" in resp_home.data

        resp_missing = client.get("/dns-test")
        assert resp_missing.status_code == 400

        with mock.patch("app.resolve_domain_on_vm") as mock_vm_res:
            mock_vm_res.return_value = {
                "domain": "www.lab.test",
                "addresses": ["10.10.20.30"],
                "status": "success",
                "timestamp": "2026-11-30T15:00:00",
                "duration_ms": 2.0,
                "vm": "client",
            }
            resp_ok = client.get("/dns-test?domain=www.lab.test")
            assert resp_ok.status_code == 200
            assert resp_ok.get_json()["addresses"] == ["10.10.20.30"]
            mock_vm_res.assert_called_once_with("www.lab.test", vm="client", rdtype="A")

