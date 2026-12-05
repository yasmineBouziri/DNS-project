"""run_app.py

Safe entry point for the DNS Sécurisé et Résilient graphical console.

Responsibilities:
1. Verify indispensable system prerequisites (Python >= 3.10, Git, VirtualBox,
   Vagrant, OpenSSH) WITHOUT attempting any automatic installation or system
   modification. Exit cleanly with a clear alert if anything required is missing.
2. Ensure an isolated project virtual environment (``.venv``) exists and has
   ``requirements.txt`` installed without touching global Python or other venvs.
3. Verify Python dependencies & scikit-learn compatibility, then start ``src/app.py``.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "src"
VENV_DIR = BASE_DIR / ".venv"
REQ_FILE = BASE_DIR / "requirements.txt"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from preflight import (  # noqa: E402
    check_python_dependencies,
    check_system_prerequisites,
    format_missing_system_alert,
)


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _ensure_venv(venv_dir: Path, req_file: Path) -> Path:
    vpy = _venv_python(venv_dir)
    if not vpy.is_file():
        print(f"[.venv] Création de l'environnement virtuel isolé dans {venv_dir}...")
        venv.create(venv_dir, with_pip=True)

    probe_cmd = [
        str(vpy),
        "-c",
        "import flask, numpy, pandas, pyarrow, sklearn, joblib, jsonschema, yaml",
    ]
    probe = subprocess.run(probe_cmd, capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        print(f"[.venv] Installation des dépendances depuis {req_file.name} dans .venv...")
        inst = subprocess.run(
            [str(vpy), "-m", "pip", "install", "-r", str(req_file)],
            check=False,
        )
        if inst.returncode != 0:
            raise RuntimeError(
                "Échec de l'installation des dépendances Python dans .venv. "
                "Vérifiez votre connexion ou exécutez manuellement : "
                f"{vpy} -m pip install -r {req_file}"
            )
    return vpy


def main() -> int:
    parser = argparse.ArgumentParser(description="Lanceur sécurisé de la console DNS Lab.")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Vérifie uniquement les prérequis système et Python sans démarrer le serveur.",
    )
    parser.add_argument(
        "--no-venv",
        action="store_true",
        help="Utilise l'interpréteur Python courant sans créer/activer .venv.",
    )
    args = parser.parse_args()

    sys_res = check_system_prerequisites()
    for opt in sys_res.get("missing_optional", []):
        print(f"[INFO] Outil optionnel absent : {opt['name']} — {opt['detail']}")

    if not sys_res["ok"]:
        print(format_missing_system_alert(sys_res), file=sys.stderr)
        return 1

    if args.no_venv:
        py_res = check_python_dependencies()
        if not py_res["ok"]:
            print(
                "[ERREUR] Dépendances Python manquantes : "
                + ", ".join(py_res["missing"])
                + "\nConsultez README.md — Section 8 & 9 (Environnement Python .venv).",
                file=sys.stderr,
            )
            return 1
        target_python = Path(sys.executable)
    else:
        try:
            target_python = _ensure_venv(VENV_DIR, REQ_FILE)
        except RuntimeError as exc:
            print(f"[ERREUR] {exc}", file=sys.stderr)
            return 1

    # Verify scikit-learn compatibility inside the target Python
    compat = subprocess.run(
        [
            str(target_python),
            "-c",
            (
                "import json, sys; sys.path.insert(0, r'" + str(SRC_DIR) + "'); "
                "from preflight import check_python_dependencies; "
                "r = check_python_dependencies(); "
                "print(json.dumps(r)); "
                "sys.exit(0 if r['ok'] else 1)"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if compat.returncode != 0:
        print("[ERREUR] Vérification des dépendances Python dans .venv échouée :", file=sys.stderr)
        print(compat.stderr or compat.stdout, file=sys.stderr)
        return 1

    import json as _json
    py_info = _json.loads(compat.stdout.strip().splitlines()[-1])
    if not py_info.get("sklearn_exact_match"):
        print(
            f"[AVERTISSEMENT] Version scikit-learn installée ({py_info.get('installed_sklearn_version')}) "
            f"différente du modèle livré ({py_info.get('expected_sklearn_version')}). "
            "Voir README.md / final/README.md.",
            file=sys.stderr,
        )

    if args.check_only:
        print("[OK] Tous les prérequis système et Python sont disponibles.")
        print(f"     Python : {py_info.get('python_executable')}")
        print(f"     sklearn: {py_info.get('installed_sklearn_version')} (modèle: {py_info.get('expected_sklearn_version')})")
        return 0

    host = os.environ.get("DNS_CONSOLE_HOST", "127.0.0.1")
    port = os.environ.get("DNS_CONSOLE_PORT", "5000")
    print(f"[DNS Console] Démarrage sur http://{host}:{port} ...")
    proc = subprocess.run([str(target_python), str(SRC_DIR / "app.py")], check=False)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
