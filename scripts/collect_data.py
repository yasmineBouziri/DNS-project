#!/usr/bin/env python3
"""Collecteur Prometheus et préparateur de données DNS (Tâche 6).

Sépare clairement :
1. Données brutes : dns_dataset_raw.csv (aucune suppression de lignes incomplètes)
2. Données préparées : dns_dataset_prepared.csv (taux calculés prudemment sans
   traverser les coupures ni les resets de compteurs, avec traçabilité)
"""

import argparse
import json
import math
import os
from pathlib import Path
import time
import urllib.parse
import urllib.request

import pandas as pd

DEFAULT_PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://localhost:9090")
DEFAULT_DATA_DIR = os.environ.get(
    "DNS_SUPERVISION_DATA_DIR", "/home/vagrant/dns-supervision/data"
)

# Requêtes PromQL alignées avec les métriques réellement exposées par les exporters
QUERIES = {
    # BIND9 (primary + secondary)
    "bind_queries_per_second": 'sum(rate(bind_incoming_queries_total[1m]))',
    "bind_success_per_second": 'sum(rate(bind_responses_total{result="Success"}[1m]))',
    "bind_errors_per_second": 'sum(rate(bind_query_errors_total[1m]))',
    "bind_up_primary": 'max(bind_up{role="primary"})',
    "bind_up_secondary": 'max(bind_up{role="secondary"})',
    # Unbound (resolver 10.10.10.20)
    "unbound_queries_total": 'max(unbound_queries_total)',
    "unbound_cache_hits_total": 'max(unbound_cache_hits_total)',
    "unbound_cache_misses_total": 'max(unbound_cache_misses_total)',
    "unbound_queries_timed_out_total": 'max(unbound_queries_timed_out_total)',
    "unbound_answers_noerror_total": 'max(unbound_answers_noerror_total)',
    "unbound_answers_nxdomain_total": 'max(unbound_answers_nxdomain_total)',
    "unbound_answers_servfail_total": 'max(unbound_answers_servfail_total)',
    "unbound_answers_formerr_total": 'max(unbound_answers_formerr_total)',
    "unbound_answers_refused_total": 'max(unbound_answers_refused_total)',
    "unbound_recursion_time_avg_seconds": 'max(unbound_recursion_time_avg_seconds)',
    "unbound_cache_rrset_bytes": 'max(unbound_cache_rrset_bytes)',
    "unbound_cache_message_bytes": 'max(unbound_cache_message_bytes)',
    "unbound_available": 'max(unbound_up)',
    "unbound_scrape_timestamp": 'max(timestamp(unbound_queries_total))',
    # Ressources système par rôle (évite de mélanger supervision et serveurs DNS)
    # Fenêtre [1m] cohérente avec scrape_interval=15s (4 échantillons) sans écraser les pics courts
    "resolver_cpu_usage_percent": (
        '100 * (1 - avg(rate(node_cpu_seconds_total{role="resolver",mode="idle"}[1m])))'
    ),
    "resolver_memory_usage_percent": (
        '100 * (1 - node_memory_MemAvailable_bytes{role="resolver"}'
        ' / node_memory_MemTotal_bytes{role="resolver"})'
    ),
    "primary_cpu_usage_percent": (
        '100 * (1 - avg(rate(node_cpu_seconds_total{role="primary",mode="idle"}[1m])))'
    ),
    "primary_memory_usage_percent": (
        '100 * (1 - node_memory_MemAvailable_bytes{role="primary"}'
        ' / node_memory_MemTotal_bytes{role="primary"})'
    ),
    "secondary_cpu_usage_percent": (
        '100 * (1 - avg(rate(node_cpu_seconds_total{role="secondary",mode="idle"}[1m])))'
    ),
    "secondary_memory_usage_percent": (
        '100 * (1 - node_memory_MemAvailable_bytes{role="secondary"}'
        ' / node_memory_MemTotal_bytes{role="secondary"})'
    ),
    "supervision_cpu_usage_percent": (
        '100 * (1 - avg(rate(node_cpu_seconds_total{role="supervision",mode="idle"}[1m])))'
    ),
    "supervision_memory_usage_percent": (
        '100 * (1 - node_memory_MemAvailable_bytes{role="supervision"}'
        ' / node_memory_MemTotal_bytes{role="supervision"})'
    ),
}

UNBOUND_CUMULATIVE_COUNTERS = {
    "unbound_queries_total": "unbound_query_rate_per_sec",
    "unbound_cache_hits_total": "unbound_cache_hit_rate_per_sec",
    "unbound_cache_misses_total": "unbound_cache_miss_rate_per_sec",
    "unbound_queries_timed_out_total": "unbound_timeout_rate_per_sec",
    "unbound_answers_noerror_total": "unbound_noerror_rate_per_sec",
    "unbound_answers_nxdomain_total": "unbound_nxdomain_rate_per_sec",
    "unbound_answers_servfail_total": "unbound_servfail_rate_per_sec",
    "unbound_answers_formerr_total": "unbound_formerr_rate_per_sec",
    "unbound_answers_refused_total": "unbound_refused_rate_per_sec",
}


def parse_prom_value(raw_value: str) -> float:
    """Convertit une valeur Prometheus en float en préservant NaN pour les absences."""
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return float("nan")
    if math.isnan(val) or math.isinf(val):
        return float("nan")
    return val


def get_metric(prom_url: str, name: str, query: str, start: int, end: int, step: int) -> pd.DataFrame:
    """Interroge /api/v1/query_range et retourne un DataFrame [timestamp, name]."""
    params = urllib.parse.urlencode(
        {
            "query": query,
            "start": start,
            "end": end,
            "step": step,
        }
    )
    url = f"{prom_url.rstrip('/')}/api/v1/query_range?{params}"

    with urllib.request.urlopen(url, timeout=20) as response:
        result = json.loads(response.read().decode("utf-8"))

    if result.get("status") != "success":
        raise RuntimeError(f"Erreur Prometheus pour {name}: {result}")

    series_list = result.get("data", {}).get("result", [])
    if not series_list:
        return pd.DataFrame(columns=["timestamp", name])

    # Prend la première série (les requêtes utilisent déjà max/sum/avg côté PromQL)
    rows = []
    for timestamp, value in series_list[0].get("values", []):
        rows.append(
            {
                "timestamp": float(timestamp),
                name: parse_prom_value(value),
            }
        )

    return pd.DataFrame(rows)


def prepare_dataset(raw_df: pd.DataFrame, step: int) -> pd.DataFrame:
    """Prépare le dataset sans supprimer les lignes partielles ni traverser les coupures."""
    df = raw_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601")
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Traçabilité des intervalles de grille et des bornes réelles de scrape Prometheus
    df["dt_seconds"] = df["timestamp"].diff().dt.total_seconds()
    max_continuous_gap = max(step * 2, 60)
    df["has_gap"] = df["dt_seconds"].isna() | (df["dt_seconds"] <= 0) | (df["dt_seconds"] > max_continuous_gap)

    if "unbound_scrape_timestamp" in df.columns:
        scrape_ts = pd.to_numeric(df["unbound_scrape_timestamp"], errors="coerce")
        df["prom_window_end"] = pd.to_datetime(scrape_ts, unit="s", utc=True)
        df["prom_window_start"] = df["prom_window_end"].shift(1)
        df["prom_dt_seconds"] = (df["prom_window_end"] - df["prom_window_start"]).dt.total_seconds()
    else:
        df["prom_window_end"] = pd.NaT
        df["prom_window_start"] = pd.NaT
        df["prom_dt_seconds"] = float("nan")

    # Utiliser l'intervalle réel de scrape Prometheus lorsqu'il est disponible pour Unbound
    has_prom_dt = df["prom_dt_seconds"].notna()
    effective_dt = df["prom_dt_seconds"].where(has_prom_dt, df["dt_seconds"])
    valid_interval = (
        (~df["has_gap"])
        & effective_dt.notna()
        & (effective_dt > 0)
        & (effective_dt <= max_continuous_gap)
    )

    # Détection de reset sur l'ensemble des compteurs cumulatifs Unbound
    reset_mask = pd.Series(False, index=df.index)
    for counter_col in UNBOUND_CUMULATIVE_COUNTERS:
        if counter_col in df.columns:
            reset_mask = reset_mask | (df[counter_col].diff() < 0)
    df["unbound_counter_reset"] = reset_mask

    # Calcul prudent des taux à partir des compteurs cumulatifs Unbound
    for counter_col, rate_col in UNBOUND_CUMULATIVE_COUNTERS.items():
        if counter_col not in df.columns:
            df[rate_col] = float("nan")
            continue
        delta = df[counter_col].diff()
        valid_rate = valid_interval & delta.notna() & (delta >= 0) & (~df["unbound_counter_reset"])
        df[rate_col] = float("nan")
        df.loc[valid_rate, rate_col] = delta.loc[valid_rate] / effective_dt.loc[valid_rate]

    # Ratios d'erreurs Unbound en pourcentage (0-100) uniquement quand le dénominateur > 0
    if "unbound_query_rate_per_sec" in df.columns:
        q_rate = df["unbound_query_rate_per_sec"]
        valid_q = q_rate.notna() & (q_rate > 0)

        for rate_col, pct_col in [
            ("unbound_nxdomain_rate_per_sec", "unbound_nxdomain_percent"),
            ("unbound_servfail_rate_per_sec", "unbound_servfail_percent"),
        ]:
            df[pct_col] = float("nan")
            mask = valid_q & df[rate_col].notna()
            df.loc[mask, pct_col] = (df.loc[mask, rate_col] / q_rate.loc[mask]) * 100.0

        df["unbound_error_percent"] = float("nan")
        if "unbound_servfail_rate_per_sec" in df.columns and "unbound_timeout_rate_per_sec" in df.columns:
            mask_err = (
                valid_q
                & df["unbound_servfail_rate_per_sec"].notna()
                & df["unbound_timeout_rate_per_sec"].notna()
            )
            err_sum = (
                df.loc[mask_err, "unbound_servfail_rate_per_sec"]
                + df.loc[mask_err, "unbound_timeout_rate_per_sec"]
            )
            for extra_col in ("unbound_formerr_rate_per_sec", "unbound_refused_rate_per_sec"):
                if extra_col in df.columns:
                    extra_vals = df.loc[mask_err, extra_col].where(df.loc[mask_err, extra_col].notna(), 0.0)
                    err_sum = err_sum + extra_vals
            df.loc[mask_err, "unbound_error_percent"] = (err_sum / q_rate.loc[mask_err]) * 100.0

    # Latence moyenne Unbound convertie en ms (NaN conservé si absent)
    if "unbound_recursion_time_avg_seconds" in df.columns:
        df["unbound_avg_latency_ms"] = df["unbound_recursion_time_avg_seconds"] * 1000.0

    return df


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Collecteur Prometheus DNS (Tâche 6)")
    parser.add_argument("--prom-url", default=DEFAULT_PROMETHEUS_URL, help="URL de Prometheus")
    parser.add_argument("--data-dir", default=DEFAULT_DATA_DIR, help="Répertoire de sortie des CSV")
    parser.add_argument("--window", type=int, default=1800, help="Fenêtre de collecte en secondes")
    parser.add_argument("--step", type=int, default=15, help="Pas d'échantillonnage en secondes")
    parser.add_argument("--end", type=int, default=None, help="Timestamp UNIX de fin (optionnel, défaut: maintenant)")
    return parser.parse_args()


def main():
    args = parse_args()
    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    # Aligner la fenêtre sur un multiple de step pour éviter la dérive temporelle
    ref_time = args.end if args.end is not None else int(time.time())
    end_ts = (ref_time // args.step) * args.step
    start_ts = end_ts - args.window

    print(f"Collecte Prometheus ({args.prom_url}) | fenêtre={args.window}s | step={args.step}s")

    dataframes = []
    unavailable = []

    for name, query in QUERIES.items():
        try:
            df = get_metric(args.prom_url, name, query, start_ts, end_ts, args.step)
            if not df.empty and df[name].notna().any():
                dataframes.append(df)
                print(f"  OK  {name}: {df[name].notna().sum()} mesures valides")
            else:
                unavailable.append(name)
                print(f"  INDISPONIBLE  {name}: aucune série/valeur retournée")
        except Exception as error:
            unavailable.append(name)
            print(f"  ERREUR  {name}: {error}")

    if not dataframes:
        print("Aucune métrique récupérée depuis Prometheus.")
        return

    # Fusion externe sur timestamp pour ne perdre aucune observation partielle
    new_df = dataframes[0]
    for df in dataframes[1:]:
        new_df = pd.merge(new_df, df, on="timestamp", how="outer")

    # Garantir toutes les colonnes attendues (même celles indisponibles -> NaN)
    for col in QUERIES:
        if col not in new_df.columns:
            new_df[col] = float("nan")

    new_df["timestamp"] = pd.to_datetime(new_df["timestamp"], unit="s", utc=True)
    new_df = new_df.drop_duplicates(subset=["timestamp"], keep="last").set_index("timestamp")

    raw_file = data_dir / "dns_dataset_raw.csv"
    prepared_file = data_dir / "dns_dataset_prepared.csv"

    # Règle de fusion incrémentale :
    # - Les nouvelles mesures valides mettent à jour/complètent l'historique.
    # - Un NaN temporaire sur un timestamp déjà mesuré n'écrase pas une valeur valide existante.
    # - Les nouveaux timestamps conservent leurs NaN si la métrique est absente (aucune propagation).
    if raw_file.exists():
        old_df = pd.read_csv(raw_file)
        old_df["timestamp"] = pd.to_datetime(old_df["timestamp"], utc=True, format="ISO8601")
        old_df = old_df.drop_duplicates(subset=["timestamp"], keep="last").set_index("timestamp")
        combined_raw = new_df.combine_first(old_df)
    else:
        combined_raw = new_df

    combined_raw = combined_raw.sort_index().reset_index()
    combined_raw.to_csv(raw_file, index=False)

    prepared_df = prepare_dataset(combined_raw, step=args.step)
    prepared_df.to_csv(prepared_file, index=False)

    print("\nCollecte terminée.")
    print(f"  Dataset brut     : {raw_file} ({len(combined_raw)} lignes)")
    print(f"  Dataset préparé  : {prepared_file} ({len(prepared_df)} lignes)")
    print(f"  Métriques indisponibles : {len(unavailable)} ({', '.join(unavailable) if unavailable else 'aucune'})")


if __name__ == "__main__":
    main()
