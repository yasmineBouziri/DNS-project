"""dns_test_service.py

Orchestrator that ties DNS resolution with network captures on the client
and resolver VMs.

Workflow
--------
1. Pre-warm SSH config cache (when supported) and discover interfaces in parallel.
2. Start TShark captures on **client** and **resolver**.
   - If the resolver capture fails to start, the client capture is stopped
     immediately.
3. Run the real DNS resolution via ``resolve_domain_on_vm`` (measuring VM-side
   DNS query time separately from SSH overhead).
4. Stop both captures in parallel (even if the DNS test raised an exception).
5. Validate remotely with TShark, transfer PCAPs with SHA-256 verification, and
   validate locally — all parallelized across client and resolver.
6. Write ``metadata.json`` including per-stage timing breakdown (``timings``).
"""

import hashlib
import json
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from capture_service import CaptureService
from dns_resolver import resolve_domain, resolve_domain_on_vm
from vm_service import VMService, vm_service


class DNSTestService:
    """Orchestrate a DNS test with simultaneous network captures."""

    def __init__(
        self,
        capture_service: Optional[CaptureService] = None,
        vm_svc: Optional[VMService] = None,
        capture_dir: Path = Path("captures"),
    ):
        self._cs = capture_service or CaptureService(capture_dir=capture_dir)
        self._vm = vm_svc or vm_service
        self._capture_dir = capture_dir

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def run_test_with_capture(
        self,
        domain: str,
        rdtype: str = "A",
        capture_filter: str = "port 53",
        stop_timeout: int = 10,
        settle_delay: float = 0.25,
    ) -> Dict[str, Any]:
        """Run a full DNS-test-with-capture cycle and record per-stage timings."""
        test_id = uuid.uuid4().hex[:12]
        ts_start = datetime.now()
        t_total_0 = time.monotonic()

        # 1. Pre-warm SSH config cache (single vagrant call if needed) & discover interfaces in parallel
        t_prep_0 = time.monotonic()
        if hasattr(self._vm, "prefetch_ssh_configs"):
            self._vm.prefetch_ssh_configs(["client", "resolver"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_client_iface = pool.submit(self._cs.discover_interface, "client")
            f_resolver_iface = pool.submit(self._cs.discover_interface, "resolver")
            client_iface = f_client_iface.result()
            resolver_iface = f_resolver_iface.result()

        # 2. Start captures with deterministic rollback
        client_started = False
        resolver_started = False
        capture_errors: Dict[str, str] = {}

        try:
            self._cs.start_capture(
                "client", test_id, "client", client_iface, capture_filter
            )
            client_started = True
        except RuntimeError as exc:
            capture_errors["client"] = str(exc)
            raise RuntimeError(f"Failed to start client capture: {exc}")

        try:
            self._cs.start_capture(
                "resolver", test_id, "resolver", resolver_iface, capture_filter
            )
            resolver_started = True
        except RuntimeError as exc:
            capture_errors["resolver"] = str(exc)
            try:
                self._cs.stop_capture(test_id, "client", timeout=stop_timeout)
            except RuntimeError:
                pass
            raise RuntimeError(
                f"Failed to start resolver capture (client capture rolled back): {exc}"
            )
        prepare_and_start_s = round(time.monotonic() - t_prep_0, 3)

        # 3. Run DNS test — always stop captures afterwards
        dns_result: Dict[str, Any] = {}
        t_dns_0 = time.monotonic()
        try:
            if settle_delay > 0:
                time.sleep(settle_delay)
            dns_result = resolve_domain_on_vm(
                domain, vm="client", rdtype=rdtype, vm_service=self._vm
            )
            if settle_delay > 0:
                time.sleep(settle_delay)
        except Exception as exc:
            dns_result = {
                "domain": domain,
                "rdtype": rdtype,
                "addresses": [],
                "status": "error",
                "error": str(exc),
                "timestamp": datetime.now().isoformat(),
                "duration_ms": 0.0,
                "dns_query_ms": None,
            }
        dns_step_s = round(time.monotonic() - t_dns_0, 3)

        # 4. Stop captures in parallel
        t_stop_0 = time.monotonic()
        started_roles = [
            role
            for role, started in [("client", client_started), ("resolver", resolver_started)]
            if started
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            stop_futures = {
                role: pool.submit(self._cs.stop_capture, test_id, role, timeout=stop_timeout)
                for role in started_roles
            }
            for role, fut in stop_futures.items():
                try:
                    fut.result()
                except RuntimeError as exc:
                    capture_errors[role] = capture_errors.get(role, "") + f" stop_error: {exc}"
        stop_s = round(time.monotonic() - t_stop_0, 3)

        # 5. Validate remotely (TShark on VM), transfer (SHA-256), and validate locally — in parallel
        retrieval_results: Dict[str, Dict[str, Any]] = {}
        remote_validations: Dict[str, Optional[Dict[str, Any]]] = {}
        local_paths: Dict[str, Path] = {}

        # 5a. Remote TShark validation
        t_val_remote_0 = time.monotonic()
        if hasattr(self._cs, "validate_remote_capture"):
            with ThreadPoolExecutor(max_workers=2) as pool:
                val_futures = {
                    role: pool.submit(self._cs.validate_remote_capture, test_id, role)
                    for role in started_roles
                }
                for role, fut in val_futures.items():
                    try:
                        remote_validations[role] = fut.result()
                    except RuntimeError as exc:
                        remote_validations[role] = {"valid": False, "error": str(exc)}
        t_val_remote = time.monotonic() - t_val_remote_0

        # 5b. Binary transfer with SHA-256 verification
        t_xfer_0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=2) as pool:
            xfer_futures = {
                role: pool.submit(self._cs.retrieve_capture, test_id, role)
                for role in started_roles
            }
            for role, fut in xfer_futures.items():
                try:
                    local_paths[role] = fut.result()
                except RuntimeError as exc:
                    retrieval_results[role] = {"retrieved": False, "error": str(exc)}
        transfer_s = round(time.monotonic() - t_xfer_0, 3)

        # 5c. Local PCAP validation & SHA-256 digest read
        t_val_local_0 = time.monotonic()
        for role in ("client", "resolver"):
            if role not in started_roles:
                retrieval_results[role] = {
                    "retrieved": False,
                    "error": capture_errors.get(role, "not started"),
                }
                continue
            if role in retrieval_results:
                # Transfer failed; keep recorded error
                continue
            local_path = local_paths[role]
            validation = self._cs.validate_capture(local_path)
            sha256_hex = (
                hashlib.sha256(local_path.read_bytes()).hexdigest()
                if local_path.is_file()
                else None
            )
            role_result: Dict[str, Any] = {
                "retrieved": True,
                "local_path": str(local_path),
                "valid": validation.get("valid", False),
                "packet_count": validation.get("packet_count"),
                "sha256": sha256_hex,
            }
            rv = remote_validations.get(role)
            if rv is not None:
                role_result["remote_tshark_valid"] = rv.get("valid", False)
                role_result["remote_packet_count"] = rv.get("packet_count")
                if not rv.get("valid"):
                    role_result["remote_tshark_error"] = rv.get("error")
            if not validation.get("valid"):
                role_result["error"] = validation.get("error")
            retrieval_results[role] = role_result
        t_val_local = time.monotonic() - t_val_local_0
        validate_s = round(t_val_remote + t_val_local, 3)

        total_s = round(time.monotonic() - t_total_0, 3)
        ts_end = datetime.now()

        timings = {
            "prepare_and_start_s": prepare_and_start_s,
            "dns_step_s": dns_step_s,
            "dns_query_ms": dns_result.get("dns_query_ms"),
            "stop_s": stop_s,
            "transfer_s": transfer_s,
            "validate_s": validate_s,
            "total_s": total_s,
        }

        metadata: Dict[str, Any] = {
            "test_id": test_id,
            "domain": domain,
            "rdtype": rdtype,
            "start_timestamp": ts_start.isoformat(),
            "end_timestamp": ts_end.isoformat(),
            "dns_result": dns_result,
            "timings": timings,
            "captures": {},
        }

        for role in ("client", "resolver"):
            sess = self._cs._sessions.get(test_id, {}).get(role, {})
            cap_meta = {
                "vm": sess.get("vm", role),
                "interface": sess.get("iface", "unknown"),
                "remote_pcap": sess.get("remote_pcap", ""),
                "start_ts": sess.get("start_ts"),
                "end_ts": sess.get("end_ts"),
            }
            cap_meta.update(retrieval_results.get(role, {}))
            if role in capture_errors:
                cap_meta["error"] = capture_errors[role]
            metadata["captures"][role] = cap_meta

        meta_dir = self._capture_dir / test_id
        meta_dir.mkdir(parents=True, exist_ok=True)
        meta_path = meta_dir / "metadata.json"
        with meta_path.open("w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2)

        metadata["metadata_path"] = str(meta_path)
        return metadata
