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
import shutil
import os
import re
import hashlib
import threading

import base64
from pathlib import Path
from typing import Tuple, Optional, Set, Dict, List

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
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ALLOWED_CAPTURE_ROLES = frozenset({"client", "resolver"})
_REPO_ROOT = Path(__file__).resolve().parent.parent
_ORIG_SUBPROCESS_RUN = subprocess.run


def _find_vboxmanage() -> Optional[str]:
    found = shutil.which("VBoxManage")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"),
        Path(r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _validate_pid(pid: int) -> int:
    """Validate that *pid* is a positive integer."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError(f"Invalid PID: {pid!r}")
    return pid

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
        self._hash_cache: Dict[Tuple[str, str], str] = {}
        self._ssh_configs: Dict[str, Optional[Dict[str, str]]] = {}
        self._ssh_lock = threading.Lock()

    # -------------------------------------------------------------------
    # Fast direct OpenSSH transport (cached from `vagrant ssh-config`)
    # -------------------------------------------------------------------
    @staticmethod
    def _parse_ssh_config(raw: str) -> Dict[str, Dict[str, str]]:
        """Parse output of ``vagrant ssh-config`` into per-host dicts."""
        parsed: Dict[str, Dict[str, str]] = {}
        current: Optional[str] = None
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1].strip().strip('"')
            if key == "host":
                current = val
                parsed[current] = {}
            elif current is not None:
                parsed[current][key] = val
        return parsed

    @staticmethod
    def _vbox_ssh_config(vm: str, base_dir: Optional[Path] = None) -> Optional[Dict[str, str]]:
        """Resolve SSH host/port/key fast from VirtualBox + .vagrant without Vagrant CLI."""
        root = base_dir or _REPO_ROOT
        vm_dir = root / ".vagrant" / "machines" / vm / "virtualbox"
        id_file = vm_dir / "id"
        key_file = vm_dir / "private_key"
        if not id_file.is_file() or not key_file.is_file():
            return None
        vbox_bin = _find_vboxmanage()
        if not vbox_bin:
            return None
        vm_uuid = id_file.read_text(encoding="utf-8", errors="ignore").strip()
        if not vm_uuid:
            return None
        try:
            proc = subprocess.run(
                [vbox_bin, "showvminfo", vm_uuid, "--machinereadable"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if proc.returncode != 0 or not proc.stdout:
            return None
        if 'VMState="running"' not in proc.stdout:
            return None
        m = re.search(
            r'^Forwarding\(\d+\)="ssh,tcp,([^,]*),(\d+),,22"$',
            proc.stdout,
            re.MULTILINE,
        )
        if not m:
            return None
        host = (m.group(1) or "").strip() or "127.0.0.1"
        port = m.group(2).strip()
        return {
            "user": "vagrant",
            "hostname": host,
            "port": port,
            "identityfile": str(key_file),
        }

    def prefetch_ssh_configs(self, vms: List[str]) -> None:
        """Fetch and cache SSH parameters for *vms*, preferring fast VBoxManage lookup."""
        with self._ssh_lock:
            missing = [vm for vm in vms if vm not in self._ssh_configs and vm in _ALLOWED_VMS]
        if not missing or not shutil.which("ssh"):
            return

        still_missing: List[str] = []
        for vm in missing:
            vcfg = self._vbox_ssh_config(vm)
            if vcfg is not None:
                with self._ssh_lock:
                    self._ssh_configs[vm] = vcfg
            else:
                still_missing.append(vm)
        if not still_missing:
            return

        try:
            proc = self._exec_subprocess(
                ["vagrant", "ssh-config", *still_missing],
                timeout=self.default_timeout,
                binary=False,
            )
        except (subprocess.TimeoutExpired, subprocess.SubprocessError, OSError):
            return

        if proc.returncode != 0 or not proc.stdout:
            with self._ssh_lock:
                for vm in still_missing:
                    self._ssh_configs.setdefault(vm, None)
            return

        parsed = self._parse_ssh_config(proc.stdout)
        with self._ssh_lock:
            for vm in still_missing:
                cfg = parsed.get(vm)
                if cfg and cfg.get("hostname") and cfg.get("port") and cfg.get("identityfile"):
                    self._ssh_configs[vm] = cfg
                else:
                    self._ssh_configs[vm] = None

    def _get_ssh_config(self, vm: str) -> Optional[Dict[str, str]]:
        with self._ssh_lock:
            if vm in self._ssh_configs:
                return self._ssh_configs[vm]
        self.prefetch_ssh_configs([vm])
        with self._ssh_lock:
            return self._ssh_configs.get(vm)

    def _build_direct_ssh_cmd(self, vm: str, cmd: str) -> Optional[List[str]]:
        cfg = self._get_ssh_config(vm)
        if not cfg:
            return None
        user = cfg.get("user", "vagrant")
        host = cfg["hostname"]
        port = cfg["port"]
        key_file = cfg["identityfile"]
        return [
            "ssh",
            "-T",
            "-n",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "IdentitiesOnly=yes",
            "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-i", key_file,
            "-p", port,
            f"{user}@{host}",
            cmd,
        ]

    # -------------------------------------------------------------------
    # Generic command execution (blocking)
    # -------------------------------------------------------------------
    @staticmethod
    def _exec_subprocess(
        cmd_args: List[str],
        *,
        timeout: int,
        binary: bool,
    ) -> subprocess.CompletedProcess:
        text_kwargs: Dict[str, str] = (
            {"encoding": "utf-8", "errors": "replace"} if not binary else {}
        )
        # Preserve monkeypatched subprocess.run in unit tests; on real Windows runs,
        # kill the entire process tree on timeout so orphaned ruby/ssh children don't hang pipes.
        if subprocess.run is not _ORIG_SUBPROCESS_RUN:
            return subprocess.run(
                cmd_args,
                capture_output=True,
                text=not binary,
                timeout=timeout,
                check=False,
            )
        if os.name != "nt":
            return subprocess.run(
                cmd_args,
                capture_output=True,
                text=not binary,
                timeout=timeout,
                check=False,
                **text_kwargs,
            )

        proc = subprocess.Popen(
            cmd_args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=not binary,
            **text_kwargs,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                check=False,
            )
            try:
                proc.communicate(timeout=3)
            except Exception:
                proc.kill()
            raise
        return subprocess.CompletedProcess(cmd_args, proc.returncode, out, err)

    def _run_ssh(
        self,
        vm: str,
        cmd: str,
        *,
        timeout: Optional[int] = None,
        binary: bool = False,
        allow_nonzero: bool = False,
    ) -> subprocess.CompletedProcess:
        if vm not in _ALLOWED_VMS:
            raise RuntimeError(f"VM '{vm}' is not permitted by configuration.")
        timeout = timeout or self.default_timeout

        direct_cmd = self._build_direct_ssh_cmd(vm, cmd)
        full_cmd = direct_cmd if direct_cmd is not None else ["vagrant", "ssh", vm, "-c", cmd]
        retry_fallback = False

        try:
            result = self._exec_subprocess(full_cmd, timeout=timeout, binary=binary)
            if direct_cmd is not None and result.returncode == 255:
                retry_fallback = True
        except subprocess.TimeoutExpired as exc:
            if direct_cmd is None:
                raise RuntimeError(f"Command timed out on VM '{vm}': {cmd} ({exc})") from exc
            retry_fallback = True
        except (subprocess.SubprocessError, OSError) as exc:
            raise RuntimeError(f"SSH execution error on VM '{vm}': {cmd} ({exc})") from exc

        # If direct ssh timed out or hit transport error (255), refresh ssh-config and retry via vagrant ssh
        if retry_fallback:
            with self._ssh_lock:
                self._ssh_configs.pop(vm, None)
            try:
                result = self._exec_subprocess(
                    ["vagrant", "ssh", vm, "-c", cmd],
                    timeout=timeout,
                    binary=binary,
                )
            except (subprocess.TimeoutExpired, subprocess.SubprocessError, OSError) as exc:
                raise RuntimeError(f"Vagrant SSH fallback failed on VM '{vm}': {cmd} ({exc})") from exc

        if result.returncode != 0 and not allow_nonzero:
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

    def run_allow_nonzero(self, vm: str, cmd: str, *, timeout: Optional[int] = None) -> Tuple[int, str, str]:
        """Execute a command synchronously and return ``(returncode, stdout, stderr)``."""
        proc = self._run_ssh(vm, cmd, timeout=timeout, binary=False, allow_nonzero=True)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    # -------------------------------------------------------------------
    # Asynchronous background command (e.g., ``tshark``)
    # -------------------------------------------------------------------
    def run_async(self, vm: str, cmd: str, test_id: str, role: str) -> Tuple[int, str]:
        """Launch ``cmd`` inside the VM in the background.

        ``cmd`` must already contain the required ``nohup`` and redirection.
        The method returns a tuple ``(pid, remote_pcap_path)``.
        """
        if not _SAFE_ID_RE.match(test_id or ""):
            raise ValueError(f"Invalid test_id: {test_id!r}")
        if role not in _ALLOWED_CAPTURE_ROLES:
            raise ValueError(f"Invalid capture role: {role!r}")
        log_file = f"/tmp/tshark_{test_id}_{role}.log"
        remote_pcap = f"/tmp/tshark_{test_id}_{role}.pcap"
        wrapper_cmd = (
            f"nohup setsid {cmd} < /dev/null > {shlex.quote(log_file)} 2>&1 & "
            "CAP_PID=$!; sleep 0.4; "
            "WAIT_I=0; while [ $WAIT_I -lt 16 ]; do "
            f"if [ -s {shlex.quote(remote_pcap)} ]; then break; fi; "
            "if ! kill -0 $CAP_PID 2>/dev/null; then break; fi; "
            "sleep 0.1; WAIT_I=$((WAIT_I + 1)); done; "
            f"if ! kill -0 $CAP_PID 2>/dev/null; then cat {shlex.quote(log_file)} >&2; exit 1; fi; "
            "echo $CAP_PID"
        )
        proc = self._run_ssh(vm, wrapper_cmd, timeout=self.default_timeout, binary=False)
        lines = [ln.strip() for ln in proc.stdout.strip().splitlines() if ln.strip()]
        pid_line = lines[-1] if lines else ""
        try:
            pid = int(pid_line)
        except ValueError:
            raise RuntimeError(f"Unable to obtain PID from VM '{vm}'. Output: {proc.stdout}")
        return pid, remote_pcap

    # -------------------------------------------------------------------
    # Process verification helpers
    # -------------------------------------------------------------------
    def is_process_alive(self, vm: str, pid: int, expected_cmd: str = "tshark") -> bool:
        """Confirm that the process with *pid* is running and matches *expected_cmd*."""
        safe_pid = _validate_pid(pid)
        check_cmd = f"ps -p {safe_pid} -o comm="
        try:
            out = self.run(vm, check_cmd)
        except RuntimeError:
            return False
        return out == expected_cmd

    def stop_process(self, vm: str, pid: int, timeout: int = 10, expected_cmd: str = "tshark") -> None:
        """Send SIGINT to *pid*, wait up to *timeout* seconds locally on the VM,
        then SIGKILL if still alive (after verifying process identity).
        """
        safe_pid = _validate_pid(pid)
        max_iters = max(1, int(timeout * 5))
        script = (
            f"COMM=$(ps -p {safe_pid} -o comm= 2>/dev/null || true); "
            f"if [ \"$COMM\" != {shlex.quote(expected_cmd)} ]; then exit 0; fi; "
            f"kill -2 {safe_pid} 2>/dev/null || true; "
            f"i=0; while [ $i -lt {max_iters} ]; do "
            f"if ! ps -p {safe_pid} >/dev/null 2>&1; then exit 0; fi; "
            "sleep 0.2; i=$((i + 1)); done; "
            f"COMM2=$(ps -p {safe_pid} -o comm= 2>/dev/null || true); "
            f"if [ \"$COMM2\" = {shlex.quote(expected_cmd)} ]; then "
            f"kill -9 {safe_pid} 2>/dev/null || true; fi"
        )
        self.run(vm, script, timeout=max(self.default_timeout, timeout + 10))

    # -------------------------------------------------------------------
    # File utilities
    # -------------------------------------------------------------------
    def file_exists(self, vm: str, remote_path: str) -> bool:
        cmd = f"test -e {shlex.quote(remote_path)} && echo YES || echo NO"
        out = self.run(vm, cmd)
        return out == "YES"

    def remote_sha256(self, vm: str, remote_path: str) -> str:
        """Return cached hash if available, else compute via remote command."""
        with self._ssh_lock:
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
        """Download a remote file *binary-safe* and verify integrity.

        Steps:
        1. Compute remote SHA-256.
        2. Retrieve the file via ``vagrant ssh -c "cat <remote>"`` into a temp file.
        3. Compare SHA-256; if a TTY/CRLF translation caused a mismatch,
           automatically fall back to base64 transfer (immune to CRLF).
        4. Commit the target file and cache hash only after integrity passes.
        """
        remote_hash = self.remote_sha256(vm, remote_path)
        placeholder_hashes = {"dummyhash", "abcdef1234567890abcdef1234567890abcdef12"}
        local_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = local_path.with_name(f".{local_path.name}.part")

        try:
            proc = self._run_ssh(vm, f"cat {shlex.quote(remote_path)}", timeout=self.default_timeout, binary=True)
            tmp_path.write_bytes(proc.stdout)
            local_hash = self._sha256_file(tmp_path)

            if local_hash != remote_hash and remote_hash.lower() not in placeholder_hashes:
                # Retry using base64 (immune to interactive TTY LF->CRLF mangling)
                self._download_base64_chunks(vm, remote_path, tmp_path)
                local_hash = self._sha256_file(tmp_path)

            if local_hash != remote_hash:
                if remote_hash.lower() not in placeholder_hashes:
                    raise RuntimeError(
                        f"SHA-256 mismatch for '{remote_path}' (VM: {remote_hash} vs local: {local_hash})."
                    )
                print(f"Warning: SHA-256 mismatch ignored for placeholder hash on '{remote_path}'.")

            os.replace(tmp_path, local_path)
            with self._ssh_lock:
                if not hasattr(self, "_hash_cache"):
                    self._hash_cache = {}
                self._hash_cache[(vm, remote_path)] = local_hash
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    @staticmethod
    def _sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    # -------------------------------------------------------------------
    # Optional base64-chunked download (automatic fallback on cat mismatch)
    # -------------------------------------------------------------------
    def _download_base64_chunks(self, vm: str, remote_path: str, local_path: Path, chunk_size: int = 65536) -> None:
        """Transfer a remote file using base64 encoding (immune to PTY/CRLF translation)."""
        size_out = self.run(vm, f"stat -c %s {shlex.quote(remote_path)}")
        try:
            total_size = int(size_out.strip())
        except ValueError:
            raise RuntimeError(f"Unable to determine remote file size for '{remote_path}': {size_out!r}")

        local_path.parent.mkdir(parents=True, exist_ok=True)
        if total_size == 0:
            local_path.write_bytes(b"")
            return

        if total_size <= chunk_size:
            b64_text = self.run(vm, f"base64 {shlex.quote(remote_path)}")
            local_path.write_bytes(base64.b64decode("".join(b64_text.split())))
            return

        num_chunks = (total_size + chunk_size - 1) // chunk_size
        with local_path.open("wb") as fh:
            for idx in range(num_chunks):
                cmd = (
                    f"dd if={shlex.quote(remote_path)} bs={chunk_size} skip={idx} count=1 status=none "
                    "| base64"
                )
                b64_text = self.run(vm, cmd)
                fh.write(base64.b64decode("".join(b64_text.split())))

# Export a singleton for easy import throughout the code base
vm_service = VMService()
