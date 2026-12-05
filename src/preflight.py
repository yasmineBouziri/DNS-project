"""preflight.py

System and Python prerequisite verification for the DNS Console.

Strictly read-only:
- Checks Python version, Git, VirtualBox (VBoxManage), Vagrant, OpenSSH, and optional Wireshark.
- Checks required Python packages and scikit-learn compatibility with the lab ML model.
- NEVER installs system software, NEVER modifies Windows configuration or environment
  variables, and NEVER runs elevated/admin commands.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
LAB_MODEL_META = BASE_DIR / "final" / "models" / "lab" / "dns_detector_lab_without_memory_usage.json"

SYSTEM_PREREQUISITES: List[Dict[str, Any]] = [
    {
        "id": "python",
        "name": "Python (>= 3.10)",
        "required": True,
        "utility": "Exécute le serveur web Flask, le modèle ML (Tâche 7) et l'Agent IA (Tâche 8).",
        "readme_section": "README.md — Section 6 & 7 (Prérequis & Installation de Python)",
        "url": "https://www.python.org/downloads/",
    },
    {
        "id": "git",
        "name": "Git (avec Git Bash sous Windows)",
        "required": True,
        "utility": "Gestion du dépôt et exécution des scripts shell de test du laboratoire.",
        "readme_section": "README.md — Section 6 & 7 (Prérequis & Installation de Git)",
        "url": "https://git-scm.com/downloads",
    },
    {
        "id": "virtualbox",
        "name": "Oracle VirtualBox (7.x)",
        "required": True,
        "utility": "Hyperviseur exécutant les 6 VMs du laboratoire (+ attacker optionnelle) et les 3 réseaux isolés.",
        "readme_section": "README.md — Section 6 & 7 (Prérequis & Installation de VirtualBox)",
        "url": "https://www.virtualbox.org/wiki/Downloads",
    },
    {
        "id": "vagrant",
        "name": "HashiCorp Vagrant (>= 2.4.9)",
        "required": True,
        "utility": "Provisionne automatiquement les VMs, IPs, routes, BIND9, Unbound, DNSSEC, DoT/DoH et Prometheus.",
        "readme_section": "README.md — Section 6 & 7 (Prérequis & Installation de Vagrant)",
        "url": "https://developer.hashicorp.com/vagrant/install",
    },
    {
        "id": "ssh",
        "name": "Client OpenSSH (ssh)",
        "required": True,
        "utility": "Communication non interactive entre l'interface graphique et les VMs du laboratoire.",
        "readme_section": "README.md — Section 6 & 7 (Client OpenSSH)",
        "url": "https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse",
    },
    {
        "id": "wireshark",
        "name": "Wireshark (optionnel)",
        "required": False,
        "utility": "Ouverture locale directe des captures .pcap sur le poste hôte (sinon téléchargement possible).",
        "readme_section": "README.md — Section 6 & 7 (Wireshark optionnel)",
        "url": "https://www.wireshark.org/download.html",
    },
]

PYTHON_PACKAGES = [
    ("flask", "Flask", "Serveur web de l'interface graphique"),
    ("yaml", "PyYAML", "Lecture optionnelle de configuration YAML"),
    ("numpy", "numpy", "Calcul numérique (Tâche 7 ML)"),
    ("pandas", "pandas", "Manipulation des datasets CSV (Tâches 6 & 7)"),
    ("pyarrow", "pyarrow", "Chargement des artefacts pandas/joblib LOF (Tâche 7)"),
    ("sklearn", "scikit-learn", "Exécution du modèle LOF Tâche 7"),
    ("joblib", "joblib", "Chargement de l'artefact ML .joblib"),
    ("jsonschema", "jsonschema", "Validation stricte du contrat d'alertes Tâche 8"),
]


def _find_binary(names: List[str], fallback_paths: List[Path]) -> Optional[str]:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for p in fallback_paths:
        if p.is_file():
            return str(p)
    return None


def _check_single_system_prereq(spec: Dict[str, Any]) -> Dict[str, Any]:
    pid = spec["id"]
    available = False
    location: Optional[str] = None
    detail = ""

    if pid == "python":
        v = sys.version_info
        available = (v.major, v.minor) >= (3, 10)
        location = sys.executable
        detail = f"Python {v.major}.{v.minor}.{v.micro}"
    elif pid == "git":
        location = _find_binary(["git", "git.exe"], [Path(r"C:\Program Files\Git\cmd\git.exe")])
        available = location is not None
        detail = location or "Commande git introuvable dans le PATH"
    elif pid == "virtualbox":
        location = _find_binary(
            ["VBoxManage", "VBoxManage.exe"],
            [
                Path(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"),
                Path(r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe"),
            ],
        )
        available = location is not None
        detail = location or "VBoxManage introuvable (VirtualBox requis)"
    elif pid == "vagrant":
        location = _find_binary(
            ["vagrant", "vagrant.exe"],
            [
                Path(r"C:\HashiCorp\Vagrant\bin\vagrant.exe"),
                Path(r"C:\Program Files\Vagrant\bin\vagrant.exe"),
            ],
        )
        available = location is not None
        detail = location or "Commande vagrant introuvable dans le PATH"
    elif pid == "ssh":
        location = _find_binary(
            ["ssh", "ssh.exe"],
            [Path(r"C:\Windows\System32\OpenSSH\ssh.exe")],
        )
        available = location is not None
        detail = location or "Client ssh introuvable"
    elif pid == "wireshark":
        location = _find_binary(
            ["wireshark", "Wireshark.exe"],
            [
                Path(r"C:\Program Files\Wireshark\Wireshark.exe"),
                Path(r"C:\Program Files (x86)\Wireshark\Wireshark.exe"),
            ],
        )
        env_ws = os.environ.get("WIRESHARK_PATH", "").strip()
        if not location and env_ws and Path(env_ws).is_file():
            location = env_ws
        available = location is not None
        detail = location or "Non détecté (facultatif : le téléchargement des PCAP reste disponible)"

    return {
        **spec,
        "available": available,
        "location": location,
        "detail": detail,
    }


def check_system_prerequisites() -> Dict[str, Any]:
    """Check all system tools without modifying system state."""
    items = [_check_single_system_prereq(spec) for spec in SYSTEM_PREREQUISITES]
    missing_required = [i for i in items if i["required"] and not i["available"]]
    missing_optional = [i for i in items if not i["required"] and not i["available"]]
    return {
        "ok": len(missing_required) == 0,
        "items": items,
        "missing_required": missing_required,
        "missing_optional": missing_optional,
    }


def check_python_dependencies() -> Dict[str, Any]:
    """Check required Python libraries and scikit-learn version parity with the lab model."""
    modules_status: List[Dict[str, Any]] = []
    missing: List[str] = []

    for mod_name, pkg_name, role in PYTHON_PACKAGES:
        try:
            mod = importlib.import_module(mod_name)
            try:
                ver = importlib.metadata.version(pkg_name)
            except importlib.metadata.PackageNotFoundError:
                ver = getattr(mod, "__version__", "installed")
            modules_status.append({
                "module": mod_name,
                "package": pkg_name,
                "role": role,
                "available": True,
                "version": str(ver),
            })
        except ImportError:
            missing.append(pkg_name)
            modules_status.append({
                "module": mod_name,
                "package": pkg_name,
                "role": role,
                "available": False,
                "version": None,
            })

    expected_sklearn: Optional[str] = None
    installed_sklearn: Optional[str] = None
    if LAB_MODEL_META.is_file():
        try:
            meta = json.loads(LAB_MODEL_META.read_text(encoding="utf-8"))
            expected_sklearn = meta.get("sklearn_version")
        except (OSError, json.JSONDecodeError):
            expected_sklearn = None

    for entry in modules_status:
        if entry["module"] == "sklearn" and entry["available"]:
            installed_sklearn = entry["version"]

    sklearn_exact_match = (
        expected_sklearn is None
        or installed_sklearn is None
        or expected_sklearn == installed_sklearn
    )

    return {
        "ok": len(missing) == 0,
        "in_venv": (sys.prefix != sys.base_prefix),
        "python_executable": sys.executable,
        "missing": missing,
        "modules": modules_status,
        "expected_sklearn_version": expected_sklearn,
        "installed_sklearn_version": installed_sklearn,
        "sklearn_exact_match": sklearn_exact_match,
    }


def run_preflight() -> Dict[str, Any]:
    """Run complete non-invasive system + Python preflight checks."""
    sys_res = check_system_prerequisites()
    py_res = check_python_dependencies()
    return {
        "ok": sys_res["ok"] and py_res["ok"],
        "system": sys_res,
        "python": py_res,
    }


def format_missing_system_alert(sys_res: Dict[str, Any]) -> str:
    """Build a clear French alert listing missing required system prerequisites."""
    lines = [
        "======================================================================",
        "PRÉREQUIS SYSTÈME MANQUANT(S) — DÉMARRAGE INTERROMPU",
        "======================================================================",
        "L'application n'installe et ne modifie aucun logiciel système automatiquement.",
        "",
    ]
    for item in sys_res.get("missing_required", []):
        lines.extend([
            f"- Composant manquant : {item['name']}",
            f"  Utilité            : {item['utility']}",
            f"  Documentation      : {item['readme_section']}",
            f"  Lien officiel      : {item['url']}",
            "",
        ])
    lines.append("Installez les éléments requis puis relancez l'application.")
    lines.append("======================================================================")
    return "\n".join(lines)
