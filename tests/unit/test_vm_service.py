import hashlib

import io
import os
import sys
from pathlib import Path
import types
import pytest
from unittest import mock

# Import the vm_service module from the src package
src_path = Path(__file__).resolve().parents[2] / 'src'
sys.path.insert(0, str(src_path))

from vm_service import vm_service, VMService

# Helper to build a CompletedProcess like object
class DummyCompletedProcess:
    def __init__(self, stdout=b'', stderr=b'', returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode

# ---------------------------------------------------------------------------
# Mock subprocess.run used inside VMService._run_ssh
# ---------------------------------------------------------------------------

def _mock_run_success(cmd, capture_output, text=False, timeout=None, check=False, **kwargs):
    # cmd is a list like ['vagrant','ssh','client','-c','<command>']
    remote_cmd = cmd[-1]
    # Helper to return appropriate type based on ``text`` flag
    def make_result(out):
        if text:
            return DummyCompletedProcess(stdout=out, stderr='', returncode=0)
        else:
            return DummyCompletedProcess(stdout=out.encode() if isinstance(out, str) else out, stderr=b'', returncode=0)
    if 'echo ok' in remote_cmd:
        return make_result('ok')
    if 'test -e' in remote_cmd:
        return make_result('YES')
    if 'sha256sum' in remote_cmd:
        return make_result('abcdef1234567890abcdef1234567890abcdef12  /tmp/file.pcap')
    if remote_cmd.startswith('cat '):
        return DummyCompletedProcess(stdout=b'PCAPDATA'*10, stderr=b'', returncode=0)
    if remote_cmd.startswith('nohup'):
        return make_result('12345')
    if remote_cmd.startswith('ps -p'):
        return make_result('tshark')
    if remote_cmd.startswith('kill'):
        return make_result('')
    return make_result('')
    # cmd is a list like ['vagrant','ssh','client','-c','<command>']
    # For simplicity we treat the last element as the remote command.
    remote_cmd = cmd[-1]
    if 'echo ok' in remote_cmd:
        return DummyCompletedProcess(stdout=b'ok' if text else b'ok')
    if 'test -e' in remote_cmd:
        # Simulate file exists
        return DummyCompletedProcess(stdout=b'YES' if text else b'YES')
    if 'sha256sum' in remote_cmd:
        # Return a deterministic hash
        return DummyCompletedProcess(stdout=b'abcdef1234567890abcdef1234567890abcdef12  /tmp/file.pcap' if text else b'abcdef1234567890abcdef1234567890abcdef12  /tmp/file.pcap')
    if remote_cmd.startswith('cat '):
        # Return binary data for download_file
        return DummyCompletedProcess(stdout=b'PCAPDATA'*10, text=False)
    if remote_cmd.startswith('nohup'):
        # Simulate returning a PID (12345)
        return DummyCompletedProcess(stdout=b'12345', text=True)
    if remote_cmd.startswith('ps -p'):
        # Return "tshark" to indicate process alive
        return DummyCompletedProcess(stdout=b'tshark', text=True)
    if remote_cmd.startswith('kill'):
        return DummyCompletedProcess(stdout=b'', text=True)
    # Default fallback
    return DummyCompletedProcess(stdout=b'', text=True)

@pytest.fixture(autouse=True)
def mock_subprocess_run(monkeypatch):
    monkeypatch.setattr('subprocess.run', _mock_run_success)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_run_success():
    out = vm_service.run('client', 'echo ok')
    assert out == 'ok'

def test_file_exists_true():
    assert vm_service.file_exists('client', '/tmp/file.pcap') is True

def test_remote_sha256():
    h = vm_service.remote_sha256('client', '/tmp/file.pcap')
    assert h == 'abcdef1234567890abcdef1234567890abcdef12'

def test_download_file(tmp_path):
    local_file = tmp_path / 'downloaded.pcap'
    vm_service.download_file('client', '/tmp/file.pcap', local_file)
    # Verify the file exists and content matches what the mock returned
    assert local_file.read_bytes() == b'PCAPDATA'*10
    # Verify SHA256 matches the remote hash (computed via the service)
    local_hash = hashlib.sha256(local_file.read_bytes()).hexdigest()
    remote_hash = vm_service.remote_sha256('client', '/tmp/file.pcap')
    assert local_hash == remote_hash

def test_run_async_returns_pid_and_path():
    pid, remote_path = vm_service.run_async('client', 'tshark -i eth0 -w /tmp/tmp.pcap', 'test123', 'client')
    assert pid == 12345
    assert remote_path == '/tmp/tshark_test123_client.pcap'

def test_is_process_alive_true():
    assert vm_service.is_process_alive('client', 12345) is True

def test_stop_process_success(monkeypatch):
    # Ensure stop_process does not raise
    vm_service.stop_process('client', 12345, timeout=2)
    # No exception means success

def test_run_async_invalid_pid(monkeypatch):
    # Simulate a bad PID output
    def bad_pid_run(cmd, capture_output, text, timeout, check):
        return DummyCompletedProcess(stdout=b'not-a-number')
    monkeypatch.setattr('subprocess.run', bad_pid_run)
    monkeypatch.setattr('subprocess.run', bad_pid_run)
    with pytest.raises(RuntimeError):
        vm_service.run_async('client', 'tshark -i eth0 -w /tmp/tmp.pcap', 'test123', 'client')
