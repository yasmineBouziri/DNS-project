#!/usr/bin/env python3
"""Adaptateur indépendant Tâche 6 -> Tâche 7 (préparation ML sans altérer la Tâche 7).

Fusionne par timestamp exact les métriques Prometheus préparées (dns_dataset_prepared.csv)
et les mesures instrumentées côté client (client_scenarios.csv) pour produire un dataset
conforme au schéma et aux règles de validation de la tâche 7 :
  timestamp, transport, dnssec, query_rate, avg_latency, error_rate,
  servfail_rate, nxdomain_rate, avg_response_size, unique_domain_ratio,
  cpu_usage, memory_usage

Règles strictes :
- Aucune valeur artificielle n'est fabriquée pour les variables manquantes.
- Aucune association entre mesures anciennes et scénarios récents (jointure stricte sur timestamp).
- Les lignes incomplètes ou invalides sont explicitement rejetées et tracées dans le rapport.
"""

import argparse
import json
from pathlib import Path
import sys

import pandas as pd

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from collect_data import prepare_dataset  # noqa: E402

TASK7_COLUMNS = [
    "timestamp",
    "transport",
    "dnssec",
    "query_rate",
    "avg_latency",
    "error_rate",
    "servfail_rate",
    "nxdomain_rate",
    "avg_response_size",
    "unique_domain_ratio",
    "cpu_usage",
    "memory_usage",
]

VALID_TRANSPORTS = {"classic", "dot", "doh"}


def validate_row_reasons(
    row: pd.Series,
    allow_missing_response_size: bool = False,
) -> list[str]:
    """Retourne la liste des raisons de rejet d'une ligne vis-à-vis du schéma Tâche 7."""
    reasons = []
    for col in TASK7_COLUMNS:
        if col == "avg_response_size" and allow_missing_response_size:
            continue
        if pd.isna(row[col]):
            reasons.append(f"missing:{col}")

    if not pd.isna(row["transport"]) and row["transport"] not in VALID_TRANSPORTS:
        reasons.append(f"invalid_transport:{row['transport']}")

    if not pd.isna(row["dnssec"]) and row["dnssec"] not in (0, 1):
        reasons.append(f"invalid_dnssec:{row['dnssec']}")

    for pct_col in ("error_rate", "servfail_rate", "nxdomain_rate", "cpu_usage", "memory_usage"):
        val = row[pct_col]
        if not pd.isna(val) and not (0.0 <= float(val) <= 100.0):
            reasons.append(f"out_of_range_0_100:{pct_col}={val}")

    udr = row["unique_domain_ratio"]
    if not pd.isna(udr) and not (0.0 <= float(udr) <= 1.0):
        reasons.append(f"out_of_range_0_1:{udr}")

    for nn_col in ("query_rate", "avg_latency", "avg_response_size"):
        val = row[nn_col]
        if not pd.isna(val) and float(val) < 0.0:
            reasons.append(f"negative:{nn_col}={val}")

    return reasons


def _parse_client_windows(scen: pd.DataFrame, step: int) -> pd.DataFrame:
    """Extrait les bornes [c_start, c_end] réelles de chaque fenêtre client."""
    df = scen.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601", errors="coerce")
    if "window_start" in df.columns and "window_end" in df.columns:
        df["c_start"] = pd.to_datetime(df["window_start"], utc=True, format="ISO8601", errors="coerce")
        df["c_end"] = pd.to_datetime(df["window_end"], utc=True, format="ISO8601", errors="coerce")
        df["legacy_bounds"] = False
    else:
        # Compatibilité diagnostic pour les anciens CSV client sans window_start/window_end
        df["c_end"] = df["timestamp"]
        df["c_start"] = df["timestamp"] - pd.to_timedelta(step, unit="s")
        df["legacy_bounds"] = True
    return df


def _prepare_supervision_windows(work: pd.DataFrame) -> pd.DataFrame:
    """Extrait les bornes [p_start, p_end] réelles des scrapes Prometheus."""
    sup = work.copy()
    if "prom_window_start" in sup.columns and "prom_window_end" in sup.columns:
        sup["p_start"] = pd.to_datetime(sup["prom_window_start"], utc=True, format="ISO8601", errors="coerce")
        sup["p_end"] = pd.to_datetime(sup["prom_window_end"], utc=True, format="ISO8601", errors="coerce")
    else:
        sup["p_start"] = pd.NaT
        sup["p_end"] = pd.NaT
    return sup


def build_ml_dataset(
    sup_df: pd.DataFrame,
    scenario_df: pd.DataFrame | None = None,
    transport: str | None = None,
    dnssec: int | None = None,
    step: int = 15,
    max_offset_seconds: float = 1.5,
    allow_missing_response_size: bool = False,
    trace_out: list[dict] | None = None,
) -> tuple[pd.DataFrame, list[dict]]:
    """Construit le DataFrame Tâche 7 en vérifiant les bornes réelles des fenêtres."""
    work = sup_df.copy()
    if "unbound_query_rate_per_sec" not in work.columns or "prom_window_start" not in work.columns:
        work = prepare_dataset(work, step=step)
    work["timestamp"] = pd.to_datetime(work["timestamp"], utc=True, format="ISO8601", errors="coerce")

    rejected = []

    if scenario_df is not None and not scenario_df.empty:
        scen = _parse_client_windows(scenario_df, step=step)
        sup = _prepare_supervision_windows(work)

        valid_sup_mask = sup["p_start"].notna() & sup["p_end"].notna() & (sup["p_end"] > sup["p_start"])
        if "has_gap" in sup.columns:
            valid_sup_mask = valid_sup_mask & (~sup["has_gap"].astype(bool))
        if "unbound_counter_reset" in sup.columns:
            valid_sup_mask = valid_sup_mask & (~sup["unbound_counter_reset"].astype(bool))
        valid_sup = sup[valid_sup_mask].copy()

        matched_rows = []
        for _, c_row in scen.iterrows():
            c_start = c_row["c_start"]
            c_end = c_row["c_end"]
            ts_label = str(c_row["timestamp"])

            if pd.isna(c_start) or pd.isna(c_end) or c_end <= c_start:
                rejected.append({"timestamp": ts_label, "reasons": ["invalid_client_window_bounds"]})
                continue

            if valid_sup.empty:
                reason = (
                    "missing_prom_window_bounds"
                    if not (sup["p_start"].notna().any() and sup["p_end"].notna().any())
                    else "no_valid_supervision_window"
                )
                rejected.append(
                    {
                        "timestamp": ts_label,
                        "client_window": [str(c_start), str(c_end)],
                        "reasons": [reason],
                    }
                )
                continue

            off_start = (valid_sup["p_start"] - c_start).abs().dt.total_seconds()
            off_end = (valid_sup["p_end"] - c_end).abs().dt.total_seconds()
            exact_mask = (off_start <= max_offset_seconds) & (off_end <= max_offset_seconds)

            if not exact_mask.any():
                best_idx = (off_start + off_end).idxmin()
                best_row = valid_sup.loc[best_idx]
                d_start = float(off_start.loc[best_idx])
                d_end = float(off_end.loc[best_idx])
                rejected.append(
                    {
                        "timestamp": ts_label,
                        "client_window": [str(c_start), str(c_end)],
                        "nearest_prom_window": [str(best_row["p_start"]), str(best_row["p_end"])],
                        "reasons": [
                            f"window_mismatch:offset_start={d_start:.2f}s,offset_end={d_end:.2f}s,max={max_offset_seconds:.2f}s"
                        ],
                    }
                )
                continue

            candidates = valid_sup[exact_mask]
            best_idx = (off_start[exact_mask] + off_end[exact_mask]).idxmin()
            p_row = candidates.loc[best_idx]
            d_start = float(off_start.loc[best_idx])
            d_end = float(off_end.loc[best_idx])

            if trace_out is not None:
                trace_out.append(
                    {
                        "timestamp": str(c_end),
                        "client_window": [str(c_start), str(c_end)],
                        "prom_window": [str(p_row["p_start"]), str(p_row["p_end"])],
                        "offset_start_s": round(d_start, 3),
                        "offset_end_s": round(d_end, 3),
                        "client_query_rate": c_row.get("client_query_rate"),
                        "prom_query_rate": p_row.get("unbound_query_rate_per_sec"),
                    }
                )

            q_rate = p_row.get("unbound_query_rate_per_sec", float("nan"))
            err_rate = p_row.get("unbound_error_percent", float("nan"))
            sf_rate = p_row.get("unbound_servfail_percent", float("nan"))
            nx_rate = p_row.get("unbound_nxdomain_percent", float("nan"))

            # Si aucune requête n'a atteint Unbound (coupure réseau/résolveur, query_rate == 0)
            # mais que le client a enregistré des échecs, préserver la fenêtre de panne réelle.
            c_total = c_row.get("total_queries")
            c_err = c_row.get("client_error_count")
            c_sf = c_row.get("client_servfail_count")
            if (
                allow_missing_response_size
                and not pd.isna(q_rate)
                and float(q_rate) == 0.0
                and not pd.isna(c_total)
                and float(c_total) > 0
            ):
                err_cnt = 0.0 if pd.isna(c_err) else float(c_err)
                sf_cnt = 0.0 if pd.isna(c_sf) else float(c_sf)
                if pd.isna(err_rate):
                    err_rate = min(100.0, ((err_cnt + sf_cnt) / float(c_total)) * 100.0)
                if pd.isna(sf_rate):
                    sf_rate = min(100.0, (sf_cnt / float(c_total)) * 100.0)
                if pd.isna(nx_rate):
                    c_nx = c_row.get("client_nxdomain_count")
                    nx_cnt = 0.0 if pd.isna(c_nx) else float(c_nx)
                    nx_rate = min(100.0, (nx_cnt / float(c_total)) * 100.0)

            matched_rows.append(
                {
                    "timestamp": c_end,
                    "transport": c_row.get("transport"),
                    "dnssec": c_row.get("dnssec"),
                    "query_rate": q_rate,
                    # Utiliser exclusivement la latence moyenne par fenêtre mesurée côté client (ms)
                    "avg_latency": c_row.get("client_avg_latency_ms", float("nan")),
                    "error_rate": err_rate,
                    "servfail_rate": sf_rate,
                    "nxdomain_rate": nx_rate,
                    "avg_response_size": c_row.get("avg_response_size", float("nan")),
                    "unique_domain_ratio": c_row.get("unique_domain_ratio", float("nan")),
                    "cpu_usage": p_row.get("resolver_cpu_usage_percent", float("nan")),
                    "memory_usage": p_row.get("resolver_memory_usage_percent", float("nan")),
                }
            )

        out = pd.DataFrame(matched_rows, columns=TASK7_COLUMNS)
    else:
        out = pd.DataFrame()
        out["timestamp"] = work["timestamp"]
        out["transport"] = transport if transport is not None else float("nan")
        out["dnssec"] = dnssec if dnssec is not None else float("nan")
        out["query_rate"] = work.get("unbound_query_rate_per_sec", float("nan"))
        # Sans scénario client, la latence par fenêtre des réponses client est indisponible
        out["avg_latency"] = float("nan")
        out["error_rate"] = work.get("unbound_error_percent", float("nan"))
        out["servfail_rate"] = work.get("unbound_servfail_percent", float("nan"))
        out["nxdomain_rate"] = work.get("unbound_nxdomain_percent", float("nan"))
        out["avg_response_size"] = float("nan")
        out["unique_domain_ratio"] = float("nan")
        out["cpu_usage"] = work.get("resolver_cpu_usage_percent", float("nan"))
        out["memory_usage"] = work.get("resolver_memory_usage_percent", float("nan"))

    if not out.empty:
        out = out[TASK7_COLUMNS].sort_values("timestamp").reset_index(drop=True)
    else:
        out = pd.DataFrame(columns=TASK7_COLUMNS)

    valid_indices = []
    for idx, row in out.iterrows():
        reasons = validate_row_reasons(
            row,
            allow_missing_response_size=allow_missing_response_size,
        )
        if reasons:
            rejected.append(
                {
                    "timestamp": str(row["timestamp"]),
                    "reasons": reasons,
                }
            )
        else:
            valid_indices.append(idx)

    valid_df = out.loc[valid_indices].copy().reset_index(drop=True)
    if not valid_df.empty:
        valid_df["dnssec"] = valid_df["dnssec"].astype(int)
    return valid_df, rejected


def main():
    parser = argparse.ArgumentParser(description="Adaptateur Tâche 6 -> schéma Tâche 7")
    parser.add_argument(
        "--supervision-csv",
        "--input",
        dest="supervision_csv",
        default="/home/vagrant/dns-supervision/data/dns_dataset_prepared.csv",
        help="CSV préparé issu de collect_data.py",
    )
    parser.add_argument(
        "--scenario-csv",
        default=None,
        help="CSV issu de run_dns_scenario.py (mesures client instrumentées)",
    )
    parser.add_argument(
        "--output",
        default="data/dns_dataset_ml_ready.csv",
        help="CSV de sortie au format Tâche 7 (uniquement lignes valides)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Fichier JSON optionnel listant les lignes rejetées et leurs raisons",
    )
    parser.add_argument(
        "--max-offset",
        type=float,
        default=1.5,
        help="Tolérance maximale en secondes sur les bornes [window_start, window_end] (défaut: 1.5s)",
    )
    parser.add_argument("--transport", choices=["classic", "dot", "doh"], default=None)
    parser.add_argument("--dnssec", type=int, choices=[0, 1], default=None)
    parser.add_argument(
        "--allow-missing-response-size",
        action="store_true",
        help="Conserve les fenêtres de panne totale où aucune réponse n'a été reçue (avg_response_size vide)",
    )
    args = parser.parse_args()

    sup_df = pd.read_csv(args.supervision_csv)
    scen_df = pd.read_csv(args.scenario_csv) if args.scenario_csv else None

    trace_out: list[dict] = []
    valid_df, rejected = build_ml_dataset(
        sup_df,
        scenario_df=scen_df,
        transport=args.transport,
        dnssec=args.dnssec,
        max_offset_seconds=args.max_offset,
        allow_missing_response_size=args.allow_missing_response_size,
        trace_out=trace_out,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    valid_df.to_csv(output_path, index=False)

    print(f"Dataset ML généré : {output_path}")
    print(f"  Lignes acceptées : {len(valid_df)}")
    print(f"  Lignes rejetées  : {len(rejected)}")
    if rejected:
        print(f"  Exemple de rejet : {rejected[0]}")

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(
                {
                    "supervision_csv": args.supervision_csv,
                    "scenario_csv": args.scenario_csv,
                    "max_offset_seconds": args.max_offset,
                    "accepted_rows": len(valid_df),
                    "rejected_rows": len(rejected),
                    "matched_windows": trace_out,
                    "rejected_details": rejected,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"  Rapport de rejet : {report_path}")


if __name__ == "__main__":
    main()
