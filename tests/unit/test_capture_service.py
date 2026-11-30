import sys
import os
# Add project root to sys.path for imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src")))

import json
import types
from pathlib import Path

import pytest

from capture_service import capture_service, CaptureService


# Helper to create a dummy vm_service mock
class DummyVMService:
    def __init__(self):
        self.commands = []
        self.run_async_calls = []
        self.is_process_alive_calls = []
        self.stop_process_calls = []
        self.download_file_calls = []
        self.remote_sha256_calls = []
        self.file_exists_calls = []

    def run(self, vm, cmd, timeout=None, **kwargs):
        self.commands.append((vm, cmd, timeout))
        # Simulate tshark presence or interface check based on cmd content
        if "command -v tshark" in cmd:
            return "tshark"
        if "ip -o link show" in cmd:
            return "1: lo: <LOOPBACK>"
        if "tshark -i" in cmd and "-c 1" in cmd:
            return ""
        if "tshark -r" in cmd:
            # This is called by _tshark_packet_count fallback; return dummy
            return "Frames: 5"
        raise RuntimeError(f"Unexpected command in mock: {cmd}")

    def run_async(self, vm, cmd, test_id, role):
        self.run_async_calls.append((vm, cmd, test_id, role))
        # Return a fake PID and dummy output
        return 12345, ""

    def is_process_alive(self, vm, pid):
        self.is_process_alive_calls.append((vm, pid))
        return True

    def stop_process(self, vm, pid, timeout=10):
        self.stop_process_calls.append((vm, pid, timeout))
        # simulate immediate stop
        return

    def download_file(self, vm, remote_path, local_path):
        self.download_file_calls.append((vm, remote_path, local_path))
        # Write dummy content to local_path
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(b"dummy pcap content")
        return

    def remote_sha256(self, vm, remote_path):
        self.remote_sha256_calls.append((vm, remote_path))
        return "dummyhash"

    def file_exists(self, vm, remote_path):
        self.file_exists_calls.append((vm, remote_path))
        return True

# Patch the vm_service used inside capture_service
@pytest.fixture(autouse=True)
def patch_vm_service(monkeypatch):
    dummy = DummyVMService()
    monkeypatch.setattr("capture_service.vm_service", dummy)
    yield dummy

def test_verify_vm_success(patch_vm_service):
    cs = CaptureService()
    # Should not raise
    cs.verify_vm("client", "eth0")
    # Commands should include tshark check and interface checks
    assert any("command -v tshark" in cmd for _, cmd, _ in patch_vm_service.commands)
    assert any("ip -o link show" in cmd for _, cmd, _ in patch_vm_service.commands)

def test_verify_vm_tshark_missing(patch_vm_service):
    # Make run raise for tshark check
    def run_fail(vm, cmd, timeout=None, **kwargs):
        if "command -v tshark" in cmd:
            raise RuntimeError("not found")
        return ""
    patch_vm_service.run = run_fail
    cs = CaptureService()
    with pytest.raises(RuntimeError, match="TShark not found"):
        cs.verify_vm("client", "eth0")

def test_start_capture_and_is_running(patch_vm_service):
    cs = CaptureService()
    pid, remote = cs.start_capture("client", "test1", "client", "eth0")
    assert pid == 12345
    assert remote.endswith("client.pcap")
    assert cs.is_capture_running("test1", "client") is True
    # Session should be stored
    sess = cs._sessions["test1"]["client"]
    assert sess["pid"] == 12345
    assert sess["vm"] == "client"

def test_stop_capture(patch_vm_service):
    cs = CaptureService()
    cs.start_capture("client", "tid", "client", "eth0")
    cs.stop_capture("tid", "client", timeout=5)
    assert any(call[0] == "client" and call[1] == 12345 for call in patch_vm_service.stop_process_calls)
    assert "end_ts" in cs._sessions["tid"]["client"]

def test_retrieve_capture(patch_vm_service, tmp_path):
    cs = CaptureService()
    cs.start_capture("client", "tid2", "client", "eth0")
    # Override capture_dir to a temporary location
    cs.capture_dir = tmp_path
    local = cs.retrieve_capture("tid2", "client")
    assert local.exists()
    # Ensure download called with correct parameters
    vm, remote, local_path = patch_vm_service.download_file_calls[-1]
    assert vm == "client"
    assert local_path == local

def test_validate_capture_success(patch_vm_service, monkeypatch):
    cs = CaptureService()
    # Mock internal packet count method to return a number
    monkeypatch.setattr(cs, "_tshark_packet_count", lambda p: 7)
    result = cs.validate_capture(Path("dummy.pcap"))
    assert result["valid"] is True
    assert result["packet_count"] == 7

def test_validate_capture_failure(patch_vm_service, monkeypatch):
    cs = CaptureService()
    def raise_err(p):
        raise RuntimeError("corrupt")
    monkeypatch.setattr(cs, "_tshark_packet_count", raise_err)
    result = cs.validate_capture(Path("dummy.pcap"))
    assert result["valid"] is False
    assert "corrupt" in result["error"]

def test_build_metadata(patch_vm_service, tmp_path, monkeypatch):
    cs = CaptureService()
    cs.capture_dir = tmp_path
    test_id = "tid3"
    # Manually craft a session entry
    cs._sessions[test_id] = {
        "client": {
            "vm": "client",
            "iface": "eth0",
            "pid": 111,
            "remote_pcap": "/tmp/pcap",
            "start_ts": 1.0,
        },
        "resolver": {
            "vm": "resolver",
            "iface": "eth1",
            "pid": 222,
            "remote_pcap": "/tmp/pcap2",
            "start_ts": 2.0,
            "end_ts": 3.0,
        },
    }
    # Mock validate_capture to return fixed values
    monkeypatch.setattr(cs, "validate_capture", lambda p: {"valid": True, "packet_count": 10})
    meta_path = cs.build_metadata(test_id)
    assert meta_path.exists()
    data = json.loads(meta_path.read_text())
    assert data["test_id"] == test_id
    assert "client" in data["captures"]
    assert data["captures"]["client"]["packet_count"] == 10
