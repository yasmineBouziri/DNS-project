import time
import urllib.parse
import urllib.request
import json
import pandas as pd

PROMETHEUS_URL = "http://localhost:9090"
DATA_DIR = "/home/vagrant/dns-supervision/data"

END = int(time.time())
START = END - 1800
STEP = 15

QUERIES = {
    # BIND9
    "dns_queries_per_second":
        'sum(rate(bind_incoming_queries_total[1m]))',
    "dns_success_per_second":
        'sum(rate(bind_responses_total{result="Success"}[1m]))',
    "dns_errors_per_second":
        'sum(rate(bind_query_errors_total[1m]))',
    "bind_available":
        'bind_up',

    # Unbound
    "unbound_queries_total":
        'sum(unbound_queries_total)',
    "unbound_cache_hits_total":
        'sum(unbound_cache_hits_total)',
    "unbound_cache_misses_total":
        'sum(unbound_cache_misses_total)',
    "unbound_queries_timed_out_total":
        'sum(unbound_queries_timed_out_total)',
    "unbound_answers_noerror_total":
        'sum(unbound_answers_noerror_total)',
    "unbound_answers_nxdomain_total":
        'sum(unbound_answers_nxdomain_total)',
    "unbound_answers_servfail_total":
        'sum(unbound_answers_servfail_total)',
    "unbound_recursion_time_avg_seconds":
        'unbound_recursion_time_avg_seconds',
    "unbound_cache_rrset_bytes":
        'unbound_cache_rrset_bytes',
    "unbound_cache_message_bytes":
        'unbound_cache_message_bytes',
    "unbound_available":
        'unbound_up',

    # Ressources système
    "cpu_usage_percent":
        '100 * (1 - sum(rate(node_cpu_seconds_total{mode="idle"}[5m])) / sum(rate(node_cpu_seconds_total[5m])))',
    "memory_available_bytes":
        'node_memory_MemAvailable_bytes',
    "memory_usage_percent":
        '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)'
}


def get_metric(name, query):
    params = urllib.parse.urlencode({
        "query": query,
        "start": START,
        "end": END,
        "step": STEP
    })

    url = f"{PROMETHEUS_URL}/api/v1/query_range?{params}"

    with urllib.request.urlopen(url, timeout=20) as response:
        result = json.loads(response.read().decode())

    if result["status"] != "success":
        raise RuntimeError(f"Erreur Prometheus : {name}")

    rows = []

    for series in result["data"]["result"]:
        for timestamp, value in series["values"]:
            rows.append({
                "timestamp": float(timestamp),
                name: float(value)
            })

    df = pd.DataFrame(rows)

    if not df.empty:
        df = df.groupby("timestamp", as_index=False)[name].sum()

    return df


def main():
    print("Collecte des métriques Prometheus...")

    dataframes = []

    for name, query in QUERIES.items():
        try:
            df = get_metric(name, query)

            if not df.empty:
                dataframes.append(df)
                print(f"{name}: {len(df)} mesures récupérées")
            else:
                print(f"ATTENTION : aucune donnée pour {name}")
        except Exception as error:
            print(f"ERREUR {name}: {error}")

    if not dataframes:
        print("Aucune donnée récupérée.")
        return

    dataset = dataframes[0]

    for df in dataframes[1:]:
        dataset = pd.merge(dataset, df, on="timestamp", how="outer")

    dataset = dataset.sort_values("timestamp")
    dataset["timestamp"] = pd.to_datetime(
        dataset["timestamp"], unit="s", utc=True
    )
    dataset = dataset.drop_duplicates(subset=["timestamp"])

    from pathlib import Path

    raw_file = f"{DATA_DIR}/dns_dataset_raw.csv"
    output_file = f"{DATA_DIR}/dns_dataset.csv"

    # Conserver les anciennes données et fusionner les nouvelles
    if Path(raw_file).exists():
        old_data = pd.read_csv(raw_file)
        dataset = pd.concat([old_data, dataset], ignore_index=True)

    dataset["timestamp"] = pd.to_datetime(dataset["timestamp"], utc=True)
    dataset = dataset.drop_duplicates(subset=["timestamp"], keep="last")
    dataset = dataset.sort_values("timestamp")
    dataset.to_csv(raw_file, index=False)

    # Reconstituer le dataset propre depuis tout l'historique brut
    required_columns = list(QUERIES.keys())
    clean_dataset = dataset.dropna(subset=required_columns).copy()

    if clean_dataset.empty:
        print("Aucune ligne complète. Le CSV brut est conservé :", raw_file)
        return

    clean_dataset.to_csv(output_file, index=False)

    print("\nCollecte terminée.")
    print("Dataset brut :", raw_file)
    print("Dataset propre :", output_file)
    print("Lignes brutes :", len(dataset))
    print("Lignes complètes :", len(clean_dataset))
    print("Lignes incomplètes écartées :", len(dataset) - len(clean_dataset))
    print("\nColonnes :", list(clean_dataset.columns))
    print("\nAperçu :")
    print(clean_dataset.head())


if __name__ == "__main__":
    main()
