'''capture_service.py

Network Capture Service – orchestrates TShark captures on the client and resolver VMs.
It relies on ``vm_service`` for all low‑level interactions (SSH execution, file download,
process handling, hash verification).

Key responsibilities:
1️⃣ Verify that TShark is installed on the target VM.
2️⃣ Verify that the requested network interface exists and that the VM has permission
   to capture on it (quick dry‑run of TShark with ``-c 1``).
3️⃣ Start a capture asynchronously (``nohup tshark … & echo $!``) and keep track of
   the process PID together with the expected PCAP path.
4️⃣ Stop the capture gracefully (SIGINT) and, after a configurable timeout, force‑kill
   if still alive.
5️⃣ Validate the resulting PCAP file using ``tshark -r <pcap> -q -z io,stat,0`` to obtain
   the packet count and detect corruption.
6️⃣ Pull the PCAP from the VM to the host using ``vm_service.download_file`` (binary‑safe,
   SHA‑256 verified).
7️⃣ Build a ``metadata.json`` file that records timestamps, the test identifier, the VM
   role, interface, packet count and any errors.

All operations are *fail‑safe*: any exception is captured and re‑raised as a
``RuntimeError`` with a clear message, allowing upper‑level code to surface the error
in the UI.
''' 

import json
import re
import shutil
import struct
import subprocess
import shlex
import os
import threading
import time
import hashlib
from pathlib import Path
from typing import Dict, Tuple, Optional

from vm_service import vm_service

DEFAULT_TSHARK_FILTER = ""
_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_SAFE_TEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_BPF_RE = re.compile(r"^[A-Za-z0-9 .:_/()-]{0,128}$")
_ALLOWED_ROLES = frozenset({"client", "resolver"})


def validate_capture_filter(capture_filter: str) -> str:
    """Validate a BPF capture filter to prevent shell or TShark flag injection."""
    cleaned = (capture_filter or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith("-") or not _SAFE_BPF_RE.match(cleaned):
        raise ValueError(f"Filtre de capture TShark non autorisé : {capture_filter!r}")
    return cleaned

# Map VM names to the internal networks they participate in, based on the
# Vagrantfile topology.  Each VM's private_network interface is on a
# VirtualBox internal network; the first interface (eth0 / enp0s3) is the
# NAT adapter managed by Vagrant.  We want the *private* interface that
# carries the DNS traffic.
#
# From the Vagrantfile:
#   client   → zone-clients (10.10.10.10)
#   resolver → zone-clients (10.10.10.20)
#
# The private‑network interface is typically the second adapter
# (eth1 / enp0s8), but we discover it dynamically.
_VM_EXPECTED_SUBNETS = {
    "client":   "10.10.10.",
    "resolver": "10.10.10.",
}


class CaptureService:
    """Service handling network captures on the client and resolver VMs.

    The public API is deliberately small – the UI layer will call the high‑level
    methods ``prepare_captures``, ``start_captures``, ``stop_captures``,
    ``retrieve_and_validate`` and ``build_metadata``.
    """

    def __init__(self, capture_dir: Path = Path("captures")):
        self.capture_dir = capture_dir
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        # Internal state maps ``test_id`` → dict with per‑role info
        self._sessions: Dict[str, Dict[str, Dict]] = {}
        self._iface_cache: Dict[str, str] = {}
        self._lock = threading.Lock()

    # -------------------------------------------------------------------
    # 1. Verification utilities
    # -------------------------------------------------------------------
    def _check_tshark(self, vm: str) -> bool:
        """Return True if ``tshark`` is available on *vm*.
        Raises ``RuntimeError`` if the command fails.
        """
        try:
            vm_service.run(vm, "command -v tshark")
            return True
        except RuntimeError as exc:
            raise RuntimeError(f"TShark not found on VM '{vm}': {exc}")

    def _check_interface(self, vm: str, iface: str) -> bool:
        """Ensure *iface* exists on *vm* and that a one‑packet capture succeeds.
        This is a quick permission test – we run ``tshark -i <iface> -c 1`` which
        should exit with code 0 (or 1 if no packets arrive, but the command itself
        must be executable).  Any non‑zero exit code is considered a failure.
        """
        if not iface or not _SAFE_IFACE_RE.match(iface):
            raise RuntimeError(f"Invalid network interface name: {iface!r}")
        # Verify interface presence via ``ip link``
        try:
            vm_service.run(vm, f"ip -o link show {shlex.quote(iface)}")
        except RuntimeError as exc:
            raise RuntimeError(f"Interface '{iface}' not present on VM '{vm}': {exc}")
        # Dry‑run a capture of a single packet – discard output
        try:
            vm_service.run(vm, f"tshark -i {shlex.quote(iface)} -c 1 -w /dev/null")
            return True
        except RuntimeError as exc:
            raise RuntimeError(
                f"Unable to capture on interface '{iface}' of VM '{vm}': {exc}"
            )

    # -------------------------------------------------------------------
    # 2. Public verification entry point
    # -------------------------------------------------------------------
    def verify_vm(self, vm: str, iface: str) -> None:
        """Verify that *vm* is ready for capture on *iface*.
        Raises ``RuntimeError`` with a descriptive message on the first failure.
        """
        self._check_tshark(vm)
        self._check_interface(vm, iface)

    # -------------------------------------------------------------------
    # 2b. Interface discovery
    # -------------------------------------------------------------------
    def discover_interface(
        self,
        vm: str,
        expected_subnet: Optional[str] = None,
        use_cache: bool = True,
    ) -> str:
        """Discover the best capture interface on *vm* by matching the
        expected subnet (from *expected_subnet* or ``_VM_EXPECTED_SUBNETS``).

        Falls back to the first non‑loopback interface if the subnet
        is unknown or no address matches.

        Returns the interface name (e.g. ``"eth1"`` or ``"enp0s8"``).
        """
        if use_cache and expected_subnet is None:
            with self._lock:
                cached = self._iface_cache.get(vm)
            if cached:
                return cached

        # Get all interfaces with their addresses
        try:
            addr_output = vm_service.run(vm, "ip -o addr show")
        except RuntimeError as exc:
            raise RuntimeError(f"Cannot list interfaces on VM '{vm}': {exc}")

        if expected_subnet is None:
            expected_subnet = _VM_EXPECTED_SUBNETS.get(vm)
        fallback_iface = None

        for line in addr_output.splitlines():
            # Format: "2: eth1    inet 10.10.10.10/24 ..."
            parts = line.split()
            if len(parts) < 4:
                continue
            iface_name = parts[1].rstrip(":")
            if iface_name == "lo":
                continue
            # Record first non‑lo interface as fallback
            if fallback_iface is None:
                fallback_iface = iface_name
            # Check if this line has an inet address matching the expected subnet
            for i, part in enumerate(parts):
                if part == "inet" and i + 1 < len(parts):
                    addr = parts[i + 1].split("/")[0]
                    if expected_subnet and addr.startswith(expected_subnet):
                        with self._lock:
                            self._iface_cache[vm] = iface_name
                        return iface_name

        if fallback_iface:
            with self._lock:
                self._iface_cache[vm] = fallback_iface
            return fallback_iface
        raise RuntimeError(
            f"No suitable capture interface found on VM '{vm}'."
        )

    # -------------------------------------------------------------------
    # 3. Capture lifecycle management
    # -------------------------------------------------------------------
    def _build_remote_pcap_path(self, test_id: str, role: str) -> str:
        return f"/tmp/tshark_{test_id}_{role}.pcap"

    def start_capture(
        self,
        vm: str,
        test_id: str,
        role: str,
        iface: str,
        capture_filter: str = DEFAULT_TSHARK_FILTER,
    ) -> Tuple[int, str]:
        """Start TShark on *vm* for the given *test_id* and *role*.

        Returns ``(pid, remote_pcap_path)``. The caller should store this in the
        session dictionary returned by ``prepare_captures``.
        """
        if not _SAFE_TEST_ID_RE.match(test_id or ""):
            raise RuntimeError(f"Invalid test_id: {test_id!r}")
        if role not in _ALLOWED_ROLES:
            raise RuntimeError(f"Invalid capture role: {role!r}")
        if not iface or not _SAFE_IFACE_RE.match(iface):
            raise RuntimeError(f"Invalid network interface: {iface!r}")
        safe_filter = validate_capture_filter(capture_filter)

        remote_pcap = self._build_remote_pcap_path(test_id, role)
        # Build the tshark command – redirect output to the temporary pcap file.
        # ``-w`` writes the capture, ``-f`` applies an optional BPF filter.
        filter_opt = f"-f {shlex.quote(safe_filter)}" if safe_filter else ""
        cmd = (
            f"tshark -i {shlex.quote(iface)} {filter_opt} -w {shlex.quote(remote_pcap)}"
        )
        pid, _ = vm_service.run_async(vm, cmd, test_id, role)
        # Store session information for later reference.
        with self._lock:
            session = self._sessions.setdefault(test_id, {})
            session[role] = {
                "vm": vm,
                "iface": iface,
                "pid": pid,
                "remote_pcap": remote_pcap,
                "start_ts": time.time(),
            }
        return pid, remote_pcap

    def is_capture_running(self, test_id: str, role: str) -> bool:
        with self._lock:
            sess = self._sessions.get(test_id, {}).get(role)
        if not sess:
            return False
        return vm_service.is_process_alive(sess["vm"], sess["pid"])

    def stop_capture(self, test_id: str, role: str, timeout: int = 10) -> None:
        with self._lock:
            sess = self._sessions.get(test_id, {}).get(role)
        if not sess:
            raise RuntimeError(f"No capture session for test_id={test_id}, role={role}")
        vm_service.stop_process(sess["vm"], sess["pid"], timeout=timeout)
        with self._lock:
            sess["end_ts"] = time.time()

    # -------------------------------------------------------------------
    # 4. Retrieval & validation
    # -------------------------------------------------------------------
    def _local_capture_path(self, test_id: str, role: str) -> Path:
        return self.capture_dir / test_id / f"{role}.pcap"

    def retrieve_capture(self, test_id: str, role: str) -> Path:
        """Download the remote PCAP to the local ``captures/<test_id>`` directory.
        Returns the local ``Path`` object.
        """
        sess = self._sessions.get(test_id, {}).get(role)
        if not sess:
            raise RuntimeError(f"No session for test_id={test_id}, role={role}")
        local_path = self._local_capture_path(test_id, role)
        vm_service.download_file(sess["vm"], sess["remote_pcap"], local_path)
        return local_path

    @staticmethod
    def _count_pcap_packets_binary(pcap_path: Path) -> int:
        """Validate a classic PCAP or PCAPNG file structurally in pure Python
        and return the exact number of captured packets.
        Raises ``RuntimeError`` if the file is missing, empty or malformed.
        """
        data = pcap_path.read_bytes()
        if len(data) < 24:
            raise RuntimeError(f"PCAP file '{pcap_path}' is too small ({len(data)} bytes).")

        magic = data[:4]
        # Classic PCAP magic numbers (microsecond or nanosecond, LE or BE)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            # PCAPNG format
            return CaptureService._count_pcapng_packets(data, pcap_path)
        else:
            raise RuntimeError(f"Invalid PCAP magic bytes {magic!r} in '{pcap_path}'.")

        offset = 24
        count = 0
        while offset < len(data):
            if offset + 16 > len(data):
                raise RuntimeError(f"Truncated packet header in PCAP '{pcap_path}' at offset {offset}.")
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[offset:offset + 16])
            offset += 16
            if offset + incl_len > len(data):
                raise RuntimeError(f"Truncated packet payload in PCAP '{pcap_path}' at offset {offset}.")
            offset += incl_len
            count += 1
        return count

    @staticmethod
    def _count_pcapng_packets(data: bytes, pcap_path: Path) -> int:
        """Validate PCAPNG blocks and count Enhanced/Simple Packet Blocks."""
        # Byte-order magic at offset 8 inside the first Section Header Block
        if len(data) < 28:
            raise RuntimeError(f"Truncated PCAPNG header in '{pcap_path}'.")
        bom = data[8:12]
        if bom == b"\x4d\x3c\x2b\x1a":
            endian = "<"
        elif bom == b"\x1a\x2b\x3c\x4d":
            endian = ">"
        else:
            raise RuntimeError(f"Invalid PCAPNG byte-order magic in '{pcap_path}'.")

        offset = 0
        count = 0
        while offset < len(data):
            if offset + 12 > len(data):
                raise RuntimeError(f"Truncated PCAPNG block in '{pcap_path}' at offset {offset}.")
            block_type, block_len = struct.unpack(f"{endian}II", data[offset:offset + 8])
            if block_len < 12 or offset + block_len > len(data):
                raise RuntimeError(f"Corrupt PCAPNG block length ({block_len}) in '{pcap_path}' at offset {offset}.")
            trailing_len, = struct.unpack(f"{endian}I", data[offset + block_len - 4:offset + block_len])
            if trailing_len != block_len:
                raise RuntimeError(f"Mismatched PCAPNG block trailer in '{pcap_path}' at offset {offset}.")
            # 0x00000006 = Enhanced Packet Block, 0x00000003 = Simple Packet Block
            if block_type in (0x00000006, 0x00000003):
                count += 1
            offset += block_len
        return count

    def _tshark_packet_count(self, pcap_path: Path) -> int:
        """Determine the packet count of *pcap_path* and verify readability.

        Uses local ``tshark`` when available on the host; otherwise falls back to
        strict binary PCAP/PCAPNG validation.  Raises ``RuntimeError`` if the
        file is missing, unreadable or corrupted.
        """
        if not pcap_path.is_file():
            raise RuntimeError(f"PCAP file not found: '{pcap_path}'")

        tshark_bin = shutil.which("tshark")
        if tshark_bin:
            try:
                completed = subprocess.run(
                    [tshark_bin, "-r", str(pcap_path), "-q", "-z", "io,stat,0"],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=30,
                )
                out = completed.stdout
            except (subprocess.SubprocessError, OSError) as exc:
                raise RuntimeError(f"Failed to read PCAP '{pcap_path}' with tshark: {exc}")

            for line in out.splitlines():
                if "Frames:" in line or "Packets:" in line:
                    parts = line.strip().split()
                    try:
                        return int(parts[-1])
                    except ValueError:
                        continue
                # TShark 4.x io,stat table row: "| 0.000 <> 1.234 |   4 |   356 |"
                m = re.match(r"^\|\s*[\d.]+\s*<>\s*[\d.]+\s*\|\s*(\d+)\s*\|", line.strip())
                if m:
                    return int(m.group(1))
            if "IO Statistics" in out:
                return 0
            raise RuntimeError(f"Unable to parse tshark packet count for '{pcap_path}'.")

        # Local tshark is not installed on the host: perform strict binary validation
        return self._count_pcap_packets_binary(pcap_path)

    def validate_remote_capture(self, test_id: str, role: str) -> Dict:
        """Validate the remote PCAP directly on the VM using ``tshark -r``.

        Returns ``{"valid": True, "packet_count": int}`` or
        ``{"valid": False, "error": str}``.
        """
        sess = self._sessions.get(test_id, {}).get(role)
        if not sess:
            return {"valid": False, "error": f"No session for test_id={test_id}, role={role}"}
        try:
            out = vm_service.run(
                sess["vm"],
                f"tshark -r {shlex.quote(sess['remote_pcap'])} -T fields -e frame.number",
                timeout=30,
            )
            lines = [ln for ln in out.splitlines() if ln.strip()]
            return {"valid": True, "packet_count": len(lines)}
        except RuntimeError as exc:
            return {"valid": False, "error": str(exc)}

    def validate_capture(self, pcap_path: Path) -> Dict:
        """Validate the PCAP file and return a dict with ``packet_count`` and ``valid``.
        ``valid`` is ``True`` when the capture can be read without error.
        """
        try:
            count = self._tshark_packet_count(pcap_path)
            return {"valid": True, "packet_count": count}
        except RuntimeError as exc:
            return {"valid": False, "error": str(exc)}

    # -------------------------------------------------------------------
    # 5. Metadata handling
    # -------------------------------------------------------------------
    def build_metadata(self, test_id: str) -> Path:
        """Create ``metadata.json`` under ``captures/<test_id>/``.
        The file contains per‑role entries with timestamps, interface, packet count
        and any error messages.
        """
        session = self._sessions.get(test_id)
        if not session:
            raise RuntimeError(f"No capture session recorded for test_id={test_id}")
        meta = {"test_id": test_id, "captures": {}}
        for role, info in session.items():
            local_path = self._local_capture_path(test_id, role)
            validation = self.validate_capture(local_path)
            entry = {
                "vm": info["vm"],
                "interface": info["iface"],
                "remote_pcap": info["remote_pcap"],
                "local_pcap": str(local_path),
                "start_ts": info.get("start_ts"),
                "end_ts": info.get("end_ts"),
                "packet_count": validation.get("packet_count"),
                "valid": validation.get("valid"),
            }
            if not validation.get("valid"):
                entry["error"] = validation.get("error")
            meta["captures"][role] = entry
        meta_path = self.capture_dir / test_id / "metadata.json"
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        with meta_path.open("w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
        return meta_path

    # -------------------------------------------------------------------
    # 6. Convenience wrapper for the whole flow
    # -------------------------------------------------------------------
    def run_full_capture_flow(
        self,
        test_id: str,
        client_iface: str,
        resolver_iface: str,
        capture_filter: str = DEFAULT_TSHARK_FILTER,
        timeout: int = 10,
    ) -> Tuple[Path, Path, Path]:
        """High‑level helper that performs the full capture lifecycle.
        Returns a tuple ``(client_pcap_path, resolver_pcap_path, metadata_path)``.
        Any failure aborts the flow and raises ``RuntimeError``; callers should
        handle cleanup (stopping captures) as needed.
        """
        # Verify VMs
        self.verify_vm("client", client_iface)
        self.verify_vm("resolver", resolver_iface)
        # Start captures
        self.start_capture("client", test_id, "client", client_iface, capture_filter)
        self.start_capture("resolver", test_id, "resolver", resolver_iface, capture_filter)
        # At this point the caller is expected to run the DNS test.
        # Capture stopping & retrieval will be performed later by the UI.
        return (
            self._local_capture_path(test_id, "client"),
            self._local_capture_path(test_id, "resolver"),
            self.capture_dir / test_id / "metadata.json",
        )

# Export a singleton for convenience
capture_service = CaptureService()
