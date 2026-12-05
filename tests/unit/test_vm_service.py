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
    with pytest.raises(RuntimeError):
        vm_service.run_async('client', 'tshark -i eth0 -w /tmp/tmp.pcap', 'test123', 'client')


def test_download_file_crlf_fallback_to_base64(tmp_path, monkeypatch):
    """Regression: TTY LF->CRLF mangling during cat triggers base64 fallback."""
    import base64
    svc = VMService()
    raw_pcap = b'\x0a\x0d\x0d\x0a\x1c\x00\x00\x00PCAP\nDATA\n'
    true_hash = hashlib.sha256(raw_pcap).hexdigest()
    mangled_cat = raw_pcap.replace(b'\n', b'\r\n')
    b64_payload = base64.b64encode(raw_pcap).decode('ascii')

    def mock_tty_run(cmd, capture_output, text=False, timeout=None, check=False, **kwargs):
        remote_cmd = cmd[-1]
        if remote_cmd.startswith('sha256sum '):
            return DummyCompletedProcess(stdout=f'{true_hash}  /tmp/tty.pcap', stderr='', returncode=0)
        if remote_cmd.startswith('cat '):
            return DummyCompletedProcess(stdout=mangled_cat, stderr=b'', returncode=0)
        if remote_cmd.startswith('stat -c %s '):
            return DummyCompletedProcess(stdout=str(len(raw_pcap)), stderr='', returncode=0)
        if remote_cmd.startswith('base64 '):
            return DummyCompletedProcess(stdout=b64_payload, stderr='', returncode=0)
        return DummyCompletedProcess(stdout='' if text else b'', stderr='' if text else b'', returncode=0)

    monkeypatch.setattr('subprocess.run', mock_tty_run)
    local_file = tmp_path / 'recovered.pcap'
    svc.download_file('client', '/tmp/tty.pcap', local_file)
    assert local_file.read_bytes() == raw_pcap
    assert svc.remote_sha256('client', '/tmp/tty.pcap') == true_hash


def test_download_file_persistent_mismatch_cleans_up(tmp_path, monkeypatch):
    """Regression: failed integrity must not leave corrupt .pcap or cache bad hash."""
    import base64
    svc = VMService()
    true_hash = '0' * 64
    bad_bytes = b'CORRUPT'
    b64_bad = base64.b64encode(bad_bytes).decode('ascii')

    def mock_bad_run(cmd, capture_output, text=False, timeout=None, check=False, **kwargs):
        remote_cmd = cmd[-1]
        if remote_cmd.startswith('sha256sum '):
            return DummyCompletedProcess(stdout=f'{true_hash}  /tmp/bad.pcap', stderr='', returncode=0)
        if remote_cmd.startswith('cat '):
            return DummyCompletedProcess(stdout=bad_bytes, stderr=b'', returncode=0)
        if remote_cmd.startswith('stat -c %s '):
            return DummyCompletedProcess(stdout=str(len(bad_bytes)), stderr='', returncode=0)
        if remote_cmd.startswith('base64 '):
            return DummyCompletedProcess(stdout=b64_bad, stderr='', returncode=0)
        return DummyCompletedProcess(stdout='' if text else b'', stderr='' if text else b'', returncode=0)

    monkeypatch.setattr('subprocess.run', mock_bad_run)
    local_file = tmp_path / 'bad.pcap'
    with pytest.raises(RuntimeError, match='SHA-256 mismatch'):
        svc.download_file('client', '/tmp/bad.pcap', local_file)
    assert not local_file.exists()
    assert ('client', '/tmp/bad.pcap') not in svc._hash_cache


def test_direct_ssh_config_caching_and_transport(monkeypatch):
    """Cached vagrant ssh-config switches commands to direct ssh -T."""
    svc = VMService()
    ssh_cfg_text = (
        "Host client\n"
        "  HostName 127.0.0.1\n"
        "  User vagrant\n"
        "  Port 2200\n"
        "  IdentityFile \"C:/keys/client_key\"\n"
    )
    calls = []

    def mock_run(cmd, capture_output=True, text=False, timeout=None, check=False):
        calls.append(cmd)
        if cmd[:2] == ['vagrant', 'ssh-config']:
            return DummyCompletedProcess(stdout=ssh_cfg_text, stderr='', returncode=0)
        if cmd[0] == 'ssh':
            return DummyCompletedProcess(stdout='direct_ok\n', stderr='', returncode=0)
        return DummyCompletedProcess(stdout='', stderr='', returncode=0)

    monkeypatch.setattr('shutil.which', lambda name: 'C:/Windows/System32/OpenSSH/ssh.exe')
    monkeypatch.setattr('subprocess.run', mock_run)

    out1 = svc.run('client', 'echo hi')
    out2 = svc.run('client', 'echo again')
    assert out1 == 'direct_ok'
    assert out2 == 'direct_ok'
    # vagrant ssh-config called once, direct ssh -T called twice
    cfg_calls = [c for c in calls if c[:2] == ['vagrant', 'ssh-config']]
    ssh_calls = [c for c in calls if c[0] == 'ssh']
    assert len(cfg_calls) == 1
    assert len(ssh_calls) == 2
    assert '-T' in ssh_calls[0]
    assert '2200' in ssh_calls[0]


def test_exec_subprocess_uses_utf8_encoding(monkeypatch):
    """Real Popen path requests UTF-8 decoding so accented VM logs never mojibake on Windows."""
    from vm_service import _ORIG_SUBPROCESS_RUN

    captured = {}

    class DummyProc:
        pid = 999
        returncode = 0

        def communicate(self, timeout=None):
            return "[CLOCK] Écart vérifié ±1.20s", ""

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return DummyProc()

    monkeypatch.setattr("vm_service.os.name", "nt")
    monkeypatch.setattr("vm_service.subprocess.run", _ORIG_SUBPROCESS_RUN)
    monkeypatch.setattr("vm_service.subprocess.Popen", fake_popen)

    res = vm_service._exec_subprocess(["ssh", "attacker", "echo"], timeout=10, binary=False)
    assert res.stdout == "[CLOCK] Écart vérifié ±1.20s"
    assert captured["kwargs"].get("encoding") == "utf-8"
    assert captured["kwargs"].get("errors") == "replace"

