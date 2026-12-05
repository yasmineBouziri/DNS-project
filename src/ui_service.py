"""ui_service.py

Support layer for the Flask web interface.

Reuses ``DNSTestService``, ``CaptureService``, ``VMService`` and ``dns_resolver``
without modifying or duplicating their core logic.  Provides:
- Safe listing and retrieval of real capture artifacts under ``captures/<test_id>/``
  with strict path‑traversal protection.
- Background job management so DNS+capture tests run asynchronously without
  blocking Flask HTTP threads.
- Optional Windows Wireshark detection, path configuration and launch.
- Real read‑only inspection of repository configs and on‑demand VM/service checks.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from dns_test_service import DNSTestService
from vm_service import vm_service

# Safe identifier and allowed artifact filenames for capture serving
_SAFE_TEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ALLOWED_CAPTURE_FILES = frozenset({"client.pcap", "resolver.pcap", "metadata.json"})

# Navigation definition matching the project roadmap
NAV_MODULES: List[Dict[str, Any]] = [
    {
        "id": "dashboard",
        "label": "Dashboard",
        "endpoint": "dashboard",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Vue d'ensemble du laboratoire DNS et des dernières captures.",
    },
    {
        "id": "dns-classic",
        "label": "DNS classique",
        "endpoint": "dns_classic_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Serveurs autoritaires BIND9 (primary/secondary), réplication SOA et requêtes.",
    },
    {
        "id": "automation",
        "label": "Automatisation",
        "endpoint": "automation_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Topologie Vagrant (3 réseaux, 6 VMs + attacker) et contrôles réseau.",
    },
    {
        "id": "unbound",
        "label": "Resolver Unbound",
        "endpoint": "unbound_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Résolveur récursif/cache Unbound sur zone-clients (10.10.10.20).",
    },
    {
        "id": "dnssec",
        "label": "DNSSEC",
        "endpoint": "dnssec_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Validation cryptographique DNSSEC (DNSKEY, DS, RRSIG) et test d'intégrité.",
    },
    {
        "id": "dot-doh",
        "label": "DoT / DoH",
        "endpoint": "dot_doh_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Tests DNS classique vs DoT (:853) vs DoH (:443), TLS et comparaisons.",
    },
    {
        "id": "supervision",
        "label": "Supervision",
        "endpoint": "supervision_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Prometheus, exporters, Grafana, scénarios Tâche 6 et datasets.",
    },
    {
        "id": "ml-detection",
        "label": "Détection ML",
        "endpoint": "ml_detection_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Modèle LOF Tâche 7, exécution detect.py et exploration des alertes.",
    },
    {
        "id": "ai-agent",
        "label": "Agent IA",
        "endpoint": "ai_agent_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Relais Tâche 7 et Agent IA supervisé (dry-run strict, validation humaine).",
    },
    {
        "id": "pipeline",
        "label": "Pipeline E2E",
        "endpoint": "pipeline_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Flux complet vérifiable Tâches 1 → 8 : VMs, DNS, Prometheus, ML, Relais, Agent IA.",
    },
    {
        "id": "network-capture",
        "label": "Network Capture",
        "endpoint": "network_capture_page",
        "status": "operational",
        "status_label": "Opérationnel",
        "description": "Orchestration TShark client & resolver, PCAP et vérification SHA-256.",
    },
]


# ===================================================================
# Path safety & capture history helpers
# ===================================================================

def validate_test_id(test_id: str) -> str:
    """Validate that *test_id* is a safe folder name (no slashes or dots)."""
    if not test_id or not _SAFE_TEST_ID_RE.match(test_id):
        raise ValueError(f"Identifiant de test invalide : {test_id!r}")
    return test_id


def resolve_safe_capture_file(capture_dir: Path, test_id: str, filename: str) -> Path:
    """Resolve ``<capture_dir>/<test_id>/<filename>`` safely.

    Raises:
        ValueError: If *test_id* or *filename* violates path constraints.
        FileNotFoundError: If the target file does not exist on disk.
    """
    safe_id = validate_test_id(test_id)
    if filename not in ALLOWED_CAPTURE_FILES:
        raise ValueError(f"Fichier non autorisé : {filename!r}")

    base_resolved = capture_dir.resolve()
    target = (base_resolved / safe_id / filename).resolve()

    if not target.is_relative_to(base_resolved):
        raise ValueError("Tentative de traversée de chemin détectée.")
    if not target.is_file():
        raise FileNotFoundError(f"Fichier introuvable : {safe_id}/{filename}")
    return target


def _compute_duration_seconds(start_iso: Optional[str], end_iso: Optional[str]) -> Optional[float]:
    if not start_iso or not end_iso:
        return None
    try:
        t0 = datetime.fromisoformat(start_iso)
        t1 = datetime.fromisoformat(end_iso)
        return round((t1 - t0).total_seconds(), 2)
    except ValueError:
        return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _enrich_capture_entry(capture_dir: Path, test_id: str, role: str, cap: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of a capture metadata dict enriched with live disk stats."""
    enriched = dict(cap)
    pcap_name = f"{role}.pcap"
    pcap_path = capture_dir / test_id / pcap_name

    exists = pcap_path.is_file()
    enriched["file_exists"] = exists
    enriched["filename"] = pcap_name
    enriched["file_size"] = pcap_path.stat().st_size if exists else 0

    recorded_sha = enriched.get("sha256")
    if exists and recorded_sha:
        actual_sha = _sha256_file(pcap_path)
        enriched["local_sha256"] = actual_sha
        enriched["sha256_verified"] = (actual_sha == recorded_sha)
    else:
        enriched["sha256_verified"] = False

    if role == "resolver":
        enriched["capture_scope"] = (
            "Trafic client ↔ resolver observé sur l'interface côté client du resolver "
            "(zone-clients 10.10.10.20), et non le trafic resolver ↔ serveur DNS primaire."
        )
    else:
        enriched["capture_scope"] = (
            "Trafic DNS émis et reçu par la VM client sur son interface zone-clients (10.10.10.10)."
        )
    return enriched


def get_capture_detail(capture_dir: Path, test_id: str) -> Dict[str, Any]:
    """Load and enrich ``metadata.json`` for a specific *test_id*."""
    meta_path = resolve_safe_capture_file(capture_dir, test_id, "metadata.json")
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Impossible de lire metadata.json pour {test_id} : {exc}")

    captures = data.get("captures", {})
    enriched_captures: Dict[str, Any] = {}
    for role in ("client", "resolver"):
        if role in captures:
            enriched_captures[role] = _enrich_capture_entry(capture_dir, test_id, role, captures[role])

    data["captures"] = enriched_captures
    data["duration_s"] = _compute_duration_seconds(
        data.get("start_timestamp"), data.get("end_timestamp")
    )
    return data


def list_capture_history(capture_dir: Path) -> List[Dict[str, Any]]:
    """Scan *capture_dir* for real ``<test_id>/metadata.json`` records."""
    if not capture_dir.is_dir():
        return []

    items: List[Dict[str, Any]] = []
    for entry in capture_dir.iterdir():
        if not entry.is_dir():
            continue
        if not _SAFE_TEST_ID_RE.match(entry.name):
            continue
        meta_file = entry / "metadata.json"
        if not meta_file.is_file():
            continue
        try:
            detail = get_capture_detail(capture_dir, entry.name)
            items.append(detail)
        except Exception as exc:
            items.append({
                "test_id": entry.name,
                "domain": "?",
                "rdtype": "?",
                "start_timestamp": "",
                "end_timestamp": "",
                "duration_s": None,
                "dns_result": {"status": "error", "error": str(exc), "addresses": []},
                "captures": {},
                "corrupt_metadata": True,
            })

    items.sort(key=lambda d: d.get("start_timestamp") or "", reverse=True)
    return items


# ===================================================================
# Non-blocking background job manager for DNS + Capture runs
# ===================================================================

class CaptureJobManager:
    """Runs ``DNSTestService.run_test_with_capture`` in background threads."""

    def __init__(self, capture_dir: Path = Path("captures"), service_factory=None):
        self._capture_dir = capture_dir
        if service_factory is not None:
            self._service_factory = service_factory
        else:
            from capture_service import CaptureService
            shared_cs = CaptureService(capture_dir=self._capture_dir)
            self._service_factory = lambda: DNSTestService(
                capture_service=shared_cs,
                capture_dir=self._capture_dir,
            )
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start_job(self, domain: str, rdtype: str = "A", capture_filter: str = "port 53") -> Dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        job = {
            "job_id": job_id,
            "domain": domain,
            "rdtype": rdtype,
            "status": "running",
            "started_at": datetime.now().isoformat(),
            "started_monotonic": time.monotonic(),
            "finished_at": None,
            "elapsed_s": 0.0,
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = job

        thread = threading.Thread(
            target=self._run_worker,
            args=(job_id, domain, rdtype, capture_filter),
            daemon=True,
        )
        thread.start()
        return self._public_view(job)

    def _run_worker(self, job_id: str, domain: str, rdtype: str, capture_filter: str) -> None:
        try:
            svc = self._service_factory()
            metadata = svc.run_test_with_capture(
                domain=domain,
                rdtype=rdtype,
                capture_filter=capture_filter,
            )
            detail = get_capture_detail(self._capture_dir, metadata["test_id"])
            with self._lock:
                job = self._jobs[job_id]
                job["status"] = "completed"
                job["finished_at"] = datetime.now().isoformat()
                job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
                job["result"] = detail
        except Exception as exc:
            with self._lock:
                job = self._jobs[job_id]
                job["status"] = "error"
                job["finished_at"] = datetime.now().isoformat()
                job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
                job["error"] = str(exc)

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            return self._public_view(job)

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = [self._public_view(j) for j in self._jobs.values()]
        jobs.sort(key=lambda j: j["started_at"], reverse=True)
        return jobs

    @staticmethod
    def _public_view(job: Dict[str, Any]) -> Dict[str, Any]:
        elapsed = job["elapsed_s"]
        if job["status"] == "running":
            elapsed = round(time.monotonic() - job["started_monotonic"], 1)
        return {
            "job_id": job["job_id"],
            "domain": job["domain"],
            "rdtype": job["rdtype"],
            "status": job["status"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "elapsed_s": elapsed,
            "result": job["result"],
            "error": job["error"],
        }


# ===================================================================
# Optional Windows Wireshark integration
# ===================================================================

_DEFAULT_WINDOWS_WIRESHARK_PATHS = (
    Path(r"C:\Program Files\Wireshark\Wireshark.exe"),
    Path(r"C:\Program Files (x86)\Wireshark\Wireshark.exe"),
)


_ALLOWED_WIRESHARK_NAMES = frozenset({"wireshark.exe", "wireshark"})


class WiresharkService:
    """Detect, optionally configure, and launch Wireshark when present."""

    def __init__(self, config_path: Path = Path("data") / "wireshark_config.json"):
        self.config_path = config_path

    @staticmethod
    def is_allowed_executable(candidate: Path) -> bool:
        """Allow only genuine Wireshark binary names (never scripts or arbitrary tools)."""
        try:
            resolved = candidate.resolve()
        except OSError:
            return False
        if not resolved.is_file():
            return False
        return resolved.name.lower() in _ALLOWED_WIRESHARK_NAMES

    def get_configured_path(self) -> Optional[str]:
        env_path = os.environ.get("WIRESHARK_PATH", "").strip()
        if env_path:
            return env_path
        if self.config_path.is_file():
            try:
                cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
                val = (cfg.get("wireshark_path") or "").strip()
                return val or None
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def configure_path(self, exe_path: str) -> Dict[str, Any]:
        cleaned = (exe_path or "").strip().strip('"')
        if not cleaned:
            if self.config_path.is_file():
                self.config_path.unlink()
            return self.get_status()

        candidate = Path(cleaned)
        if not candidate.is_file():
            raise ValueError(f"Exécutable Wireshark introuvable : {cleaned}")
        if candidate.name.lower() not in _ALLOWED_WIRESHARK_NAMES:
            raise ValueError(
                "Exécutable refusé : seul le binaire Wireshark (Wireshark.exe ou wireshark) est autorisé."
            )

        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"wireshark_path": str(candidate.resolve())}, indent=2),
            encoding="utf-8",
        )
        return self.get_status()

    def resolve_executable(self) -> Optional[Path]:
        configured = self.get_configured_path()
        if configured:
            p = Path(configured)
            if self.is_allowed_executable(p):
                return p.resolve()
            return None

        for candidate in _DEFAULT_WINDOWS_WIRESHARK_PATHS:
            if self.is_allowed_executable(candidate):
                return candidate

        which_path = shutil.which("wireshark")
        if which_path:
            p = Path(which_path)
            if self.is_allowed_executable(p):
                return p
        return None

    def get_status(self) -> Dict[str, Any]:
        configured = self.get_configured_path()
        exe = self.resolve_executable()
        if exe:
            return {
                "available": True,
                "executable": str(exe),
                "configured_path": configured,
                "message": f"Wireshark détecté ({exe}).",
            }
        if configured:
            if Path(configured).is_file() and Path(configured).name.lower() not in _ALLOWED_WIRESHARK_NAMES:
                msg = (
                    f"Le chemin configuré ({configured}) a été bloqué par sécurité : "
                    "seul Wireshark.exe ou wireshark est autorisé."
                )
            else:
                msg = (
                    f"Le chemin configuré ({configured}) est introuvable. "
                    "Téléchargez les fichiers PCAP pour les analyser sur votre poste "
                    "ou corrigez le chemin vers Wireshark.exe."
                )
        else:
            msg = (
                "Wireshark n'est pas détecté sur cette machine Windows. "
                "Vous pouvez télécharger les fichiers PCAP directement ou renseigner "
                "manuellement le chemin complet vers Wireshark.exe."
            )
        return {
            "available": False,
            "executable": None,
            "configured_path": configured,
            "message": msg,
        }

    def open_pcap(self, pcap_path: Path) -> str:
        exe = self.resolve_executable()
        if not exe or not self.is_allowed_executable(exe):
            raise RuntimeError(self.get_status()["message"])
        if pcap_path.suffix.lower() != ".pcap":
            raise ValueError("Seuls les fichiers .pcap peuvent être ouverts dans Wireshark.")
        if not pcap_path.is_file():
            raise FileNotFoundError(f"Fichier PCAP introuvable : {pcap_path}")
        subprocess.Popen([str(exe), str(pcap_path.resolve())])
        return str(exe)


# ===================================================================
# Real repository & VM/service inspection helpers
# ===================================================================

LAB_TOPOLOGY = [
    {"vm": "router", "zone": "toutes", "ip": "10.10.10.1 / 10.10.20.1 / 10.10.30.1", "role": "Routage inter-zones (IP forwarding)", "core": True},
    {"vm": "client", "zone": "zone-clients", "ip": "10.10.10.10", "role": "Émission DNS, DoT/DoH (kdig) & capture TShark", "core": True},
    {"vm": "resolver", "zone": "zone-clients", "ip": "10.10.10.20", "role": "Unbound (DNS/DNSSEC/DoT/DoH) & capture TShark", "core": True},
    {"vm": "primary", "zone": "zone-dns", "ip": "10.10.20.30", "role": "Serveur BIND9 primaire & signature DNSSEC", "core": True},
    {"vm": "secondary", "zone": "zone-dns", "ip": "10.10.20.31", "role": "Serveur BIND9 secondaire (réplication zone)", "core": True},
    {"vm": "supervision", "zone": "zone-supervision", "ip": "10.10.30.50", "role": "Prometheus (:9090), Grafana (:3000) & Collecte", "core": True},
    {"vm": "attacker", "zone": "zone-clients", "ip": "10.10.10.40", "role": "Tests de sécurité isolés (optionnelle, autostart: false)", "core": False},
]


def read_repo_file_safe(rel_path: str) -> Optional[str]:
    p = Path(rel_path)
    if p.is_file():
        return p.read_text(encoding="utf-8", errors="replace")
    return None


def _check_vbox_fallback(base_dir: Optional[Path] = None) -> Optional[Dict[str, str]]:
    """Fast fallback reading `.vagrant/machines/<vm>/virtualbox/id` + `VBoxManage list runningvms`."""
    root = base_dir or Path(__file__).resolve().parent.parent
    machines_dir = root / ".vagrant" / "machines"
    if not machines_dir.is_dir():
        return None
    vbox_bin = shutil.which("VBoxManage")
    if not vbox_bin:
        for candidate in (
            Path(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"),
            Path(r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe"),
        ):
            if candidate.is_file():
                vbox_bin = str(candidate)
                break
    if not vbox_bin:
        return None

    try:
        running_proc = subprocess.run([vbox_bin, "list", "runningvms"], capture_output=True, text=True, timeout=10, check=False)
        all_proc = subprocess.run([vbox_bin, "list", "vms"], capture_output=True, text=True, timeout=10, check=False)
    except (subprocess.SubprocessError, OSError):
        return None
    if running_proc.returncode != 0 or all_proc.returncode != 0:
        return None

    running_ids = set(re.findall(r"\{([0-9a-fA-F-]+)\}", running_proc.stdout))
    all_ids = set(re.findall(r"\{([0-9a-fA-F-]+)\}", all_proc.stdout))
    vms: Dict[str, str] = {}
    for entry in LAB_TOPOLOGY:
        vm = entry["vm"]
        id_file = machines_dir / vm / "virtualbox" / "id"
        if not id_file.is_file():
            vms[vm] = "not_created"
            continue
        vm_uuid = id_file.read_text(encoding="utf-8", errors="ignore").strip()
        if vm_uuid in running_ids:
            vms[vm] = "running"
        elif vm_uuid in all_ids:
            # Distinguish paused/saved/aborted from poweroff accurately
            state = "poweroff"
            try:
                info = subprocess.run(
                    [vbox_bin, "showvminfo", vm_uuid, "--machinereadable"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if info.returncode == 0:
                    m = re.search(r'^VMState="([^"]+)"', info.stdout, re.MULTILINE)
                    if m:
                        state = m.group(1)
            except (subprocess.SubprocessError, OSError):
                pass
            vms[vm] = state
        else:
            vms[vm] = "not_created"
    return vms


def check_vagrant_statuses(timeout: int = 45) -> Dict[str, Any]:
    """Return VM states fast via VBoxManage when available, else ``vagrant status``."""
    fb = _check_vbox_fallback()
    if fb is not None:
        return {
            "ok": True,
            "vms": fb,
            "checked_at": datetime.now().isoformat(),
            "source": "vboxmanage_fast",
        }

    try:
        proc = subprocess.run(
            ["vagrant", "status", "--machine-readable"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return {"ok": False, "error": f"Impossible d'exécuter vagrant status : {exc}", "vms": {}}

    if proc.returncode != 0:
        return {
            "ok": False,
            "error": proc.stderr.strip() or f"vagrant status a échoué (code {proc.returncode})",
            "vms": {},
        }

    vms: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.split(",")
        if len(parts) >= 4 and parts[2] == "state":
            vms[parts[1]] = parts[3]
    return {"ok": True, "vms": vms, "checked_at": datetime.now().isoformat()}


def check_dns_services_status(vms_state: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Check BIND9 (primary, secondary) and Unbound (resolver) via SSH.

    Runs sequentially to avoid Windows Vagrant CLI lock contention.  If
    *vms_state* is provided and a VM is not ``running``, skips SSH immediately.
    """
    checks = {
        "primary": ("primary", "systemctl is-active named"),
        "secondary": ("secondary", "systemctl is-active named"),
        "resolver": ("resolver", "systemctl is-active unbound"),
    }

    statuses: Dict[str, Dict[str, Any]] = {}
    for key, (vm, cmd) in checks.items():
        if vms_state is not None and vms_state.get(vm) != "running":
            state = vms_state.get(vm, "unavailable")
            statuses[key] = {"vm": vm, "active": False, "state": state}
            continue
        try:
            out = vm_service.run(vm, cmd, timeout=25).strip()
            statuses[key] = {"vm": vm, "active": out == "active", "state": out}
        except RuntimeError as exc:
            statuses[key] = {"vm": vm, "active": False, "state": "unavailable", "error": str(exc)}

    return {"checked_at": datetime.now().isoformat(), "services": statuses}


class LabStatusCache:
    """Thread-safe cache for real Vagrant VM and DNS service states.

    Avoids forcing the user to manually re-query on every page load while
    never fabricating data: unchecked fields remain ``None`` until a real
    check finishes.
    """

    def __init__(self, ttl_seconds: int = 120):
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._refreshing = False
        self._last_monotonic: Optional[float] = None
        self._vms_res: Optional[Dict[str, Any]] = None
        self._services_res: Optional[Dict[str, Any]] = None
        self._checked_at: Optional[str] = None

    def is_stale(self) -> bool:
        if self._last_monotonic is None:
            return True
        return (time.monotonic() - self._last_monotonic) > self.ttl_seconds

    def get_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            vms_res = self._vms_res
            services_res = self._services_res
            checked_at = self._checked_at
            refreshing = self._refreshing
            stale = self.is_stale()

        vms = (vms_res or {}).get("vms", {})
        vms_ok = vms_res.get("ok") if vms_res is not None else None
        vms_running = sum(1 for st in vms.values() if st == "running") if vms_ok else None
        vms_saved = sum(1 for st in vms.values() if st == "saved") if vms_ok else None
        vms_stopped = sum(
            1 for st in vms.values() if st in ("poweroff", "stopped", "aborted")
        ) if vms_ok else None

        vms_display: Dict[str, Dict[str, str]] = {}
        for vm_name, st in vms.items():
            if st == "running":
                vms_display[vm_name] = {"label": "Opérationnelle", "dot": "dot-ok"}
            elif st == "saved":
                vms_display[vm_name] = {"label": "Suspendue (saved)", "dot": "dot-warn"}
            elif st in ("poweroff", "stopped", "aborted"):
                vms_display[vm_name] = {"label": f"Arrêtée ({st})", "dot": "dot-err"}
            elif st in ("not_created", "not created"):
                vms_display[vm_name] = {"label": "Non créée", "dot": "dot-muted"}
            else:
                vms_display[vm_name] = {"label": st, "dot": "dot-warn"}

        services = (services_res or {}).get("services", {})
        services_active = (
            sum(1 for svc in services.values() if svc.get("active"))
            if services_res is not None
            else None
        )

        return {
            "checked": checked_at is not None,
            "checked_at": checked_at,
            "refreshing": refreshing,
            "stale": stale,
            "vms_ok": vms_ok,
            "vms_error": (vms_res or {}).get("error"),
            "vms": vms,
            "vms_display": vms_display,
            "vms_running": vms_running,
            "vms_saved": vms_saved,
            "vms_stopped": vms_stopped,
            "vms_total": len(LAB_TOPOLOGY),
            "services": services,
            "services_active": services_active,
            "services_total": 3,
        }

    def trigger_refresh(self, force: bool = False) -> bool:
        """Start a non-blocking background refresh if needed. Returns True if started."""
        with self._lock:
            if self._refreshing:
                return False
            if not force and not self.is_stale():
                return False
            self._refreshing = True

        t = threading.Thread(target=self._refresh_worker, daemon=True)
        t.start()
        return True

    def _refresh_worker(self) -> None:
        try:
            self.refresh_sync()
        finally:
            with self._lock:
                self._refreshing = False

    def refresh_sync(self) -> Dict[str, Any]:
        """Run Vagrant VM check first, then DNS service checks, updating progressively."""
        vms_res = check_vagrant_statuses(timeout=30)
        with self._lock:
            self._vms_res = vms_res
            self._checked_at = datetime.now().isoformat()

        vms_map = vms_res.get("vms") if vms_res.get("ok") else None
        if vms_map:
            running_vms = [name for name, st in vms_map.items() if st == "running"]
            if running_vms:
                vm_service.prefetch_ssh_configs(running_vms)
        svc_res = check_dns_services_status(vms_state=vms_map)
        now_iso = datetime.now().isoformat()
        with self._lock:
            self._services_res = svc_res
            self._checked_at = now_iso
            self._last_monotonic = time.monotonic()
            self._refreshing = False
        return self.get_snapshot()

    def update_vms(self, vms_res: Dict[str, Any]) -> None:
        with self._lock:
            self._vms_res = vms_res
            self._checked_at = datetime.now().isoformat()
            self._last_monotonic = time.monotonic()

    def update_services(self, svc_res: Dict[str, Any]) -> None:
        with self._lock:
            self._services_res = svc_res
            self._checked_at = datetime.now().isoformat()
            self._last_monotonic = time.monotonic()
