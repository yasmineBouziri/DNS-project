"""dns_test_service.py

Orchestrator that ties DNS resolution with network captures on the client
and resolver VMs.

Workflow
--------
1. Generate a unique ``test_id`` (UUID4).
2. Discover the appropriate capture interface on each VM.
3. Start TShark captures on **client** and **resolver**.
   - If the resolver capture fails to start, the client capture is stopped
     immediately.
4. Run the real DNS resolution via ``resolve_domain``.
5. Stop both captures (even if the DNS test raised an exception).
6. Retrieve and validate both PCAP files on the host.
7. Write ``metadata.json`` with timestamps, DNS results, capture details and
   any per‑capture errors.

No TShark process is ever left running: all error paths clean up started
captures.
"""

import hashlib
import json
import uuid
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from dns_resolver import resolve_domain, resolve_domain_on_vm
from capture_service import CaptureService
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
        settle_delay: float = 0.5,
    ) -> Dict[str, Any]:
        """Run a full DNS‑test‑with‑capture cycle.

        Returns a dict containing the ``test_id``, DNS result, capture
        statuses and the path to ``metadata.json``.
        """
        test_id = uuid.uuid4().hex[:12]
        ts_start = datetime.now()

        # 1. Discover interfaces
        client_iface = self._cs.discover_interface("client")
        resolver_iface = self._cs.discover_interface("resolver")

        # 2. Start captures with safe rollback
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
            raise RuntimeError(
                f"Failed to start client capture: {exc}"
            )

        try:
            self._cs.start_capture(
                "resolver", test_id, "resolver", resolver_iface, capture_filter
            )
            resolver_started = True
        except RuntimeError as exc:
            capture_errors["resolver"] = str(exc)
            # Roll back the client capture that already started
            try:
                self._cs.stop_capture(test_id, "client", timeout=stop_timeout)
            except RuntimeError:
                pass  # best‑effort cleanup
            raise RuntimeError(
                f"Failed to start resolver capture (client capture rolled back): {exc}"
            )

        # 3. Run DNS test — always stop captures afterwards
        dns_result: Dict[str, Any] = {}
        dns_error: Optional[str] = None
        try:
            if settle_delay > 0:
                time.sleep(settle_delay)
            # Use VM‑based resolution: the client VM is configured to use the
            # lab resolver, so ``dig`` on the client tests the real DNS path.
            dns_result = resolve_domain_on_vm(domain, vm="client", rdtype=rdtype, vm_service=self._vm)
            if settle_delay > 0:
                time.sleep(settle_delay)
        except Exception as exc:
            dns_error = str(exc)
            dns_result = {
                "domain": domain,
                "addresses": [],
                "status": "error",
                "error": dns_error,
                "timestamp": datetime.now().isoformat(),
                "duration_ms": 0,
            }
        finally:
            # 4. Stop captures — each independently
            for role, started in [("client", client_started), ("resolver", resolver_started)]:
                if started:
                    try:
                        self._cs.stop_capture(test_id, role, timeout=stop_timeout)
                    except RuntimeError as exc:
                        capture_errors[role] = capture_errors.get(role, "") + f" stop_error: {exc}"

        # 5. Validate remotely (with TShark on VM), retrieve and validate locally
        retrieval_results: Dict[str, Dict[str, Any]] = {}
        for role, started in [("client", client_started), ("resolver", resolver_started)]:
            if not started:
                retrieval_results[role] = {"retrieved": False, "error": capture_errors.get(role, "not started")}
                continue
            try:
                remote_validation = None
                if hasattr(self._cs, "validate_remote_capture"):
                    remote_validation = self._cs.validate_remote_capture(test_id, role)
                local_path = self._cs.retrieve_capture(test_id, role)
                validation = self._cs.validate_capture(local_path)
                sha256_hex = hashlib.sha256(local_path.read_bytes()).hexdigest() if local_path.is_file() else None
                role_result: Dict[str, Any] = {
                    "retrieved": True,
                    "local_path": str(local_path),
                    "valid": validation.get("valid", False),
                    "packet_count": validation.get("packet_count"),
                    "sha256": sha256_hex,
                }
                if remote_validation is not None:
                    role_result["remote_tshark_valid"] = remote_validation.get("valid", False)
                    role_result["remote_packet_count"] = remote_validation.get("packet_count")
                    if not remote_validation.get("valid"):
                        role_result["remote_tshark_error"] = remote_validation.get("error")
                if not validation.get("valid"):
                    role_result["error"] = validation.get("error")
                retrieval_results[role] = role_result
            except RuntimeError as exc:
                retrieval_results[role] = {"retrieved": False, "error": str(exc)}

        # 6. Build metadata
        ts_end = datetime.now()
        metadata = {
            "test_id": test_id,
            "domain": domain,
            "rdtype": rdtype,
            "start_timestamp": ts_start.isoformat(),
            "end_timestamp": ts_end.isoformat(),
            "dns_result": dns_result,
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

        # Write metadata.json
        meta_dir = self._capture_dir / test_id
        meta_dir.mkdir(parents=True, exist_ok=True)
        meta_path = meta_dir / "metadata.json"
        with meta_path.open("w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2)

        metadata["metadata_path"] = str(meta_path)
        return metadata
