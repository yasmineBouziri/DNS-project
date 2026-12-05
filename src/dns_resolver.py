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

import ipaddress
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

SUPPORTED_RDTYPES = ("A", "AAAA", "MX", "NS", "CNAME", "TXT", "SOA", "PTR", "DNSKEY", "DS")
_SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,252}$")


def is_valid_domain(domain: str) -> bool:
    """Validate a DNS domain name (rejects leading dashes and shell characters)."""
    cleaned = (domain or "").strip()
    return bool(cleaned and _SAFE_DOMAIN_RE.match(cleaned) and ".." not in cleaned)


def validate_nameserver_ip(nameserver: Optional[str]) -> Optional[str]:
    """Validate an optional IPv4/IPv6 nameserver address."""
    if not nameserver:
        return None
    cleaned = nameserver.strip()
    if not cleaned:
        return None
    return str(ipaddress.ip_address(cleaned))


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

    domain_clean = (domain or "").strip()
    rdtype_upper = (rdtype or "A").strip().upper()
    if not is_valid_domain(domain_clean):
        return {
            "domain": domain_clean,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"Invalid domain name: {domain_clean!r}",
            "timestamp": timestamp,
            "duration_ms": 0.0,
            "vm": vm,
        }
    if rdtype_upper not in SUPPORTED_RDTYPES:
        return {
            "domain": domain_clean,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"Unsupported DNS record type: {rdtype_upper}",
            "timestamp": timestamp,
            "duration_ms": 0.0,
            "vm": vm,
        }

    try:
        validated_ns = validate_nameserver_ip(nameserver)
    except ValueError as exc:
        return {
            "domain": domain_clean,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "error": f"Invalid nameserver IP: {exc}",
            "timestamp": timestamp,
            "duration_ms": 0.0,
            "vm": vm,
        }

    ns_arg = f"@{shlex.quote(validated_ns)} " if validated_ns else ""
    cmd = (
        "(resolvectl flush-caches >/dev/null 2>&1 || true) && "
        "T0=$(date +%s%N) && "
        f"DIG_FULL=$(dig +tries=1 +time=4 {ns_arg}{shlex.quote(domain_clean)} {shlex.quote(rdtype_upper)} 2>&1); "
        "DIG_RC=$?; "
        "T1=$(date +%s%N); "
        "DIG_STATUS=$(printf '%s\\n' \"$DIG_FULL\" | sed -n 's/.*status: \\([A-Z]*\\).*/\\1/p' | head -n1); "
        "if printf '%s' \"$DIG_FULL\" | grep -qiE 'timed out|no servers could be reached'; then DIG_STATUS='TIMEOUT'; fi; "
        f"DIG_OUT=$(dig +short +tries=1 +time=4 {ns_arg}{shlex.quote(domain_clean)} {shlex.quote(rdtype_upper)} 2>/dev/null || true); "
        "printf '%s\\n;;VM_DNS_MS=%d\\n;;VM_DNS_STATUS=%s\\n' \"$DIG_OUT\" \"$(( (T1 - T0) / 1000000 ))\" \"${DIG_STATUS:-UNKNOWN}\"; "
        "exit $DIG_RC"
    )
    try:
        raw_output = vm_service.run(vm, cmd, timeout=18)
    except RuntimeError as exc:
        duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
        err_msg = str(exc)
        is_timeout = ("timed out" in err_msg.lower() or "timeout" in err_msg.lower())
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "dns_status": "TIMEOUT" if is_timeout else "ERROR",
            "error_kind": "timeout" if is_timeout else "error",
            "error": f"dig failed on VM '{vm}': {exc}",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": None,
            "vm": vm,
        }

    duration_ms = round((time.monotonic() - ts_start) * 1000, 2)
    dns_query_ms: Optional[float] = None
    dns_status: Optional[str] = None

    # Parse dig +short output + VM-side query time & status markers.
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
        if cleaned.startswith(";;VM_DNS_STATUS="):
            dns_status = cleaned.split("=", 1)[1].strip().upper() or None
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
            "dns_status": dns_status or "NOERROR",
            "error_kind": None,
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": dns_query_ms,
            "vm": vm,
        }
    else:
        resolved_status = dns_status or "NXDOMAIN"
        err_kind = (
            "timeout" if resolved_status == "TIMEOUT"
            else ("servfail" if resolved_status == "SERVFAIL" else ("nxdomain" if resolved_status == "NXDOMAIN" else "error"))
        )
        return {
            "domain": domain,
            "rdtype": rdtype_upper,
            "addresses": [],
            "status": "error",
            "dns_status": resolved_status,
            "error_kind": err_kind,
            "error": f"Réponse {resolved_status} ({rdtype_upper}) sur VM '{vm}'. Sortie : {raw_output!r}",
            "timestamp": timestamp,
            "duration_ms": duration_ms,
            "dns_query_ms": dns_query_ms,
            "vm": vm,
        }
