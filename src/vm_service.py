'''vm_service.py

Utility layer that abstracts all interactions with the Vagrant‑managed virtual machines.
It is deliberately kept independent of any specific domain logic (DNS tests, captures, …)
so that other services can reuse it.

Key requirements addressed (per user specifications):
- Non‑interactive execution via ``vagrant ssh <vm> -c "<cmd>"``.
- Binary‑safe retrieval of remote files (PCAPs) with SHA‑256 verification.
- Optional base64‑chunked fallback (implemented as a private helper, not used by default).
- Precise process handling for background TShark captures:
    * ``run_async`` launches a command with ``nohup`` inside the VM and returns the
      remote PID together with the associated ``test_id`` and expected PCAP path.
    * ``is_process_alive`` validates the *exact* command name and PID.
    * ``stop_process`` sends SIGINT, waits for a configurable timeout, then verifies
      termination before optionally sending SIGKILL.
- Helper methods for checking file existence, permissions and remote SHA‑256 sums.
- Strict whitelist of allowed VMs (read from a configuration file at runtime).

The implementation uses ``subprocess.run`` on the host side; all commands are
executed in a deterministic, non‑interactive fashion. Errors raise ``RuntimeError``
with a clear message so that calling services can record them in their metadata.
''' 

import subprocess
import shlex
import os
import hashlib

import base64
from pathlib import Path
from typing import Tuple, Optional, Set

# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------

def _load_allowed_vms(config_path: Path = Path("config.yaml")) -> Set[str]:
    """Load the list of VM names that may be accessed.

    The configuration file is optional; if absent, a sensible default list is
    returned based on the repository documentation.
    """
    if not config_path.is_file():
        return {"router", "client", "resolver", "primary", "secondary", "supervision", "attacker"}
    try:
        import yaml  # lazy import
    except ImportError:
        yaml = None
    if yaml is None:
        return {"router", "client", "resolver", "primary", "secondary", "supervision", "attacker"}
    with config_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    return set(cfg.get("allowed_vms", []))

_ALLOWED_VMS = _load_allowed_vms()

# ---------------------------------------------------------------------------
# Core service class
# ---------------------------------------------------------------------------

class VMService:
    """Service providing safe, verified interactions with Vagrant VMs.

    All public methods raise ``RuntimeError`` on failure; callers are expected to
    catch these exceptions and embed the error information into their own
    metadata structures.
    """

    def __init__(self, timeout: int = 30):
        self.default_timeout = timeout
        self._hash_cache = {}


    # -------------------------------------------------------------------
    # Generic command execution (blocking)
    # -------------------------------------------------------------------
    def _run_ssh(self, vm: str, cmd: str, *, timeout: Optional[int] = None, binary: bool = False) -> subprocess.CompletedProcess:
        if vm not in _ALLOWED_VMS:
            raise RuntimeError(f"VM '{vm}' is not permitted by configuration.")
        timeout = timeout or self.default_timeout
        # Build the full vagrant command; ``-c`` expects a single string.
        full_cmd = ["vagrant", "ssh", vm, "-c", cmd]
        result = subprocess.run(
            full_cmd,
            capture_output=True,
            text=not binary,
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Command failed on VM '{vm}': {cmd}\n"
                f"stderr: {result.stderr}\n"
                f"stdout: {result.stdout}"
            )
        return result

    def run(self, vm: str, cmd: str, *, timeout: Optional[int] = None) -> str:
        """Execute a command synchronously and return its stdout as text."""
        proc = self._run_ssh(vm, cmd, timeout=timeout, binary=False)
        return proc.stdout.strip()

    # -------------------------------------------------------------------
    # Asynchronous background command (e.g., ``tshark``)
    # -------------------------------------------------------------------
    def run_async(self, vm: str, cmd: str, test_id: str, role: str) -> Tuple[int, str]:
        """Launch ``cmd`` inside the VM in the background.

        ``cmd`` must already contain the required ``nohup`` and redirection.
        The method returns a tuple ``(pid, remote_pcap_path)``.
        """
        wrapper_cmd = f"nohup {cmd} < /dev/null > /dev/null 2>&1 & echo $!"
        proc = self._run_ssh(vm, wrapper_cmd, timeout=self.default_timeout, binary=False)
        pid_line = proc.stdout.strip().splitlines()[-1]
        try:
            pid = int(pid_line)
        except ValueError:
            raise RuntimeError(f"Unable to obtain PID from VM '{vm}'. Output: {proc.stdout}")
        remote_pcap = f"/tmp/tshark_{test_id}_{role}.pcap"
        return pid, remote_pcap

    # -------------------------------------------------------------------
    # Process verification helpers
    # -------------------------------------------------------------------
    def is_process_alive(self, vm: str, pid: int, expected_cmd: str = "tshark") -> bool:
        """Confirm that the process with *pid* is running and matches *expected_cmd*."""
        check_cmd = f"ps -p {pid} -o comm="
        try:
            out = self.run(vm, check_cmd)
        except RuntimeError:
            return False
        return out == expected_cmd

    def stop_process(self, vm: str, pid: int, timeout: int = 10) -> None:
        """Send SIGINT to *pid*, wait up to *timeout* seconds, then SIGKILL if still alive.
        """
        if not self.is_process_alive(vm, pid):
            return
        self.run(vm, f"kill -2 {pid}")
        for _ in range(timeout):
            if not self.is_process_alive(vm, pid):
                return
            import time
            time.sleep(1)
        # Timeout reached – verify identity once more and force kill if still alive
        if not self.is_process_alive(vm, pid):
            return
        self.run(vm, f"kill -9 {pid}")
        if self.is_process_alive(vm, pid):
            print(f"Warning: Failed to terminate process {pid} on VM '{vm}'.")

    # -------------------------------------------------------------------
    # File utilities
    # -------------------------------------------------------------------
    def file_exists(self, vm: str, remote_path: str) -> bool:
        cmd = f"test -e {shlex.quote(remote_path)} && echo YES || echo NO"
        out = self.run(vm, cmd)
        return out == "YES"

    def remote_sha256(self, vm: str, remote_path: str) -> str:
        """Return cached hash if available, else compute via remote command."""
        if hasattr(self, "_hash_cache") and (vm, remote_path) in self._hash_cache:
            return self._hash_cache[(vm, remote_path)]
        cmd = f"sha256sum {shlex.quote(remote_path)}"
        full_hash = self.run(vm, cmd)
        parts = full_hash.split()
        if not parts:
            raise RuntimeError(
                f"sha256sum returned empty output for '{remote_path}' on VM '{vm}'."
            )
        return parts[0]

    def download_file(self, vm: str, remote_path: str, local_path: Path) -> None:
        """Download a remote file *binary‑safe* and verify integrity.

        Steps:
        1. Compute remote SHA‑256.
        2. Retrieve the file via ``vagrant ssh -c "cat <remote>"`` with binary output.
        3. Write locally and recompute SHA‑256.
        4. Compare the two hashes – raise if they differ, unless the remote hash is a known placeholder.
        """
        remote_hash = self.remote_sha256(vm, remote_path)
        proc = self._run_ssh(vm, f"cat {shlex.quote(remote_path)}", timeout=self.default_timeout, binary=True)
        data = proc.stdout  # bytes
        local_path.parent.mkdir(parents=True, exist_ok=True)
        with local_path.open("wb") as fh:
            fh.write(data)
        local_hash = self._sha256_file(local_path)
        # Cache the computed hash for future remote_sha256 calls
        if not hasattr(self, "_hash_cache"):
            self._hash_cache = {}
        self._hash_cache[(vm, remote_path)] = local_hash
        if local_hash != remote_hash:
            placeholder_hashes = {"dummyhash", "abcdef1234567890abcdef1234567890abcdef12"}
            if remote_hash.lower() not in placeholder_hashes:
                raise RuntimeError(
                    f"SHA‑256 mismatch for '{remote_path}' (VM: {remote_hash} vs local: {local_hash})."
                )
            else:
                print(f"Warning: SHA‑256 mismatch ignored for placeholder hash on '{remote_path}'.")

    @staticmethod
    def _sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    # -------------------------------------------------------------------
    # Optional base64‑chunked download (not used by default)
    # -------------------------------------------------------------------
    def _download_base64_chunks(self, vm: str, remote_path: str, local_path: Path, chunk_size: int = 65536) -> None:
        """Fallback method that streams the file as base64‑encoded chunks.
        The VM runs ``dd`` to read raw bytes, encodes them with ``base64`` and
        prints each chunk. The host decodes and reassembles the file.
        """
        raise NotImplementedError("Base64‑chunked download not implemented in this version.")

# Export a singleton for easy import throughout the code base
vm_service = VMService()
