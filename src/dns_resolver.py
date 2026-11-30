"""dns_resolver.py

Standalone DNS resolution functions – independent of Flask or any web framework.

This module exposes two functions:

* ``resolve_domain``       – resolve a domain locally via ``socket.getaddrinfo``.
                             Works for publicly resolvable domains.
* ``resolve_domain_on_vm`` – resolve a domain by running ``dig`` on a Vagrant VM
                             via SSH.  Required for lab‑internal domains like
                             ``lab.test`` which are only resolvable inside the
                             VM network.

Both the Flask route ``/dns-test`` and the ``dns_test_service`` orchestrator
import and call these functions to avoid any duplication of DNS logic.
"""

import re
import shlex
import socket
import subprocess
import time
from datetime import datetime
from typing import Dict, Any, List, Optional


# ===================================================================
# Local resolution (host machine)
# ===================================================================

def resolve_domain(domain: str, rdtype: str = "A") -> Dict[str, Any]:
    """Perform a DNS resolution for *domain* on the **host** machine.

    Parameters
    ----------
    domain : str
        The domain name to resolve (e.g. ``"example.com"``).
    rdtype : str
        Record type hint.  ``"A"`` → ``AF_INET``; ``"AAAA"`` → ``AF_INET6``.

    Returns
    -------
    dict  with keys ``domain``, ``addresses``, ``status``, ``timestamp``,
    ``duration_ms`` and optionally ``error``.
    """
    family_map = {
        "A": socket.AF_INET,
        "AAAA": socket.AF_INET6,
    }
    family = family_map.get(rdtype.upper(), socket.AF_UNSPEC)

    ts_start = time.monotonic()
    timestamp = datetime.now().isoformat()
    try:
        infos = socket.getaddrinfo(domain, None, family, socket.SOCK_STREAM)
        seen: set = set()
        addresses: List[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.add(addr)
                addresses.append(addr)
        duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
        return {
            "domain": domain,
            "addresses": addresses,
            "status": "success",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
        }
    except socket.gaierror as exc:
        duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
        return {
            "domain": domain,
            "addresses": [],
            "status": "error",
            "error": str(exc),
            "timestamp": timestamp,
            "duration_ms": duration_ms,
        }


# ===================================================================
# VM‑based resolution (runs ``dig`` on a Vagrant VM via SSH)
# ===================================================================

SUPPORTED_RDTYPES = ("A", "AAAA", "MX", "NS", "CNAME", "TXT", "SOA", "PTR")


def resolve_domain_on_vm(
    domain: str,
    vm: str = "client",
    rdtype: str = "A",
    vm_service=None,
    nameserver: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve *domain* by running ``dig`` on the specified Vagrant VM.

    This is the correct method for lab‑internal domains (e.g. ``lab.test``)
    that are only resolvable inside the VM network.

    Parameters
    ----------
    domain : str
        Domain to resolve.
    vm : str
        Vagrant VM name (default ``"client"``).
    rdtype : str
        DNS record type (``"A"``, ``"AAAA"``, etc.).
    vm_service : VMService, optional
        If ``None``, the global singleton is imported lazily.
    nameserver : str, optional
        Optional DNS server IP to query directly (e.g. ``"10.10.10.20"``).
        When omitted, the local systemd-resolved stub cache is flushed first
        so the configured resolver is actually queried on the wire.

    Returns
    -------
    dict  with keys ``domain``, ``addresses``, ``status``, ``timestamp``,
    ``duration_ms``, ``vm`` and optionally ``error``.
    """
    if vm_service is None:
        from vm_service import vm_service as _vs
        vm_service = _vs

    ts_start = time.monotonic()
    timestamp = datetime.now().isoformat()

    rdtype_upper = (rdtype or "A").strip().upper()
    if rdtype_upper not in SUPPORTED_RDTYPES:
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"Unsupported DNS record type: {rdtype_upper}",
            "timestamp": timestamp,
            "duration_ms": 0.0,
            "vm": vm,
        }

    ns_arg = f"@{shlex.quote(nameserver)} " if nameserver else ""
    cmd = (
        "(resolvectl flush-caches >/dev/null 2>&1 || true) && "
        "T0=$(date +%s%N) && "
        f"DIG_OUT=$(dig +short {ns_arg}{shlex.quote(domain)} {shlex.quote(rdtype_upper)}); "
        "DIG_RC=$?; "
        "T1=$(date +%s%N); "
        "printf '%s\\n;;VM_DNS_MS=%d\\n' \"$DIG_OUT\" \"$(( (T1 - T0) / 1000000 ))\"; "
        "exit $DIG_RC"
    )
    try:
        raw_output = vm_service.run(vm, cmd, timeout=15)
    except RuntimeError as exc:
        duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"dig failed on VM '{vm}': {exc}",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": None,
            "vm": vm,
        }

    duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
    dns_query_ms: Optional[float] = None

    # Parse dig +short output + VM-side query time marker.
    # For A/AAAA, filter to IPv4/IPv6 addresses (skip intermediate CNAME lines).
    # For MX/NS/CNAME/TXT/SOA/PTR, keep all non-empty record lines.
    addresses: List[str] = []
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]+$")
    for line in raw_output.strip().splitlines():
        cleaned = line.strip()
        if cleaned.startswith(";;VM_DNS_MS="):
            try:
                dns_query_ms = float(cleaned.split("=", 1)[1])
            except ValueError:
                pass
            continue
        if not cleaned or cleaned.startswith(";;"):
            continue
        if rdtype_upper in ("A", "AAAA"):
            candidate = cleaned.rstrip(".")
            if ip_pattern.match(candidate):
                addresses.append(candidate)
        else:
            addresses.append(cleaned)

    if dns_query_ms is None:
        dns_query_ms = duration_ms

    if addresses:
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": addresses,
            "status": "success",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": dns_query_ms,
            "vm": vm,
        }
    else:
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"No records returned by dig ({rdtype_upper}) on VM '{vm}'. Output: {raw_output!r}",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": dns_query_ms,
            "vm": vm,
        }
