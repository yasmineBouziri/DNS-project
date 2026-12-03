
"""
DNS Anomaly Detection

Run from project root:
    python src/detect.py

For another dataset:
    python src/detect.py --input data/real_dns_data.csv

Lab model (real lab data), written to its own folder:
    python src/detect.py --model models/lab/dns_detector_lab_without_memory_usage.joblib
        --input data/lab/lab_test.csv --out-dir results/lab_alerts

The model alone decides whether an alert is raised. The rules below only NAME
and rank it. The synthetic model uses the fixed THRESHOLDS (synthetic scale).
A lab model carries "naming_baseline": the 99th percentile of each metric per
transport x DNSSEC mode, computed on its TRAINING data only, because the lab
scale is very different (e.g. normal lab latency ~2-13 ms vs 250 ms here).
"""

import argparse
import json
import math
from pathlib import Path

import joblib
import pandas as pd
import sklearn

from common import FEATURES
from dns_features import score
from validate_data import validate_data


ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = ROOT / "models" / "dns_detector.joblib"
DEFAULT_INPUT = ROOT / "results" / "test_data.csv"

RESULTS_DIR = ROOT / "results"
DETECTIONS_PATH = RESULTS_DIR / "detections.csv"
ALERTS_PATH = RESULTS_DIR / "alerts.json"

# Used only to name and rank alerts, never to decide whether one is raised.
THRESHOLDS = {
    "query_rate": 180,
    "nxdomain_rate": 25,
    "unique_domain_ratio": 0.75,
    "response_size": 1200,
    "latency": 250,
    "error_rate": 20,
    "servfail_rate": 15,
    "cpu": 90,
    "memory": 90,
}


def load_data(input_path, allow_missing=()):
    if not input_path.exists():
        raise FileNotFoundError(f"Dataset not found: {input_path}")

    data = pd.read_csv(input_path)

    # Rejects missing columns, empty values and out-of-range metrics.
    # Columns in allow_missing may be empty (the model imputes them); they are
    # filled with 0 only for this check, the data itself is left empty.
    valid, errors = validate_data(data.fillna({col: 0 for col in allow_missing}))

    if not valid:
        raise ValueError(f"Invalid input: {errors}")

    return data


def classify_anomaly(row):
    t = THRESHOLDS

    if (
        row["unique_domain_ratio"] >= t["unique_domain_ratio"]
        and row["avg_response_size"] >= t["response_size"]
    ):
        return "tunneling_suspected", "High unique-domain ratio and large DNS responses."

    elif (
        row["dnssec"] == 1
        and row["servfail_rate"] >= t["servfail_rate"]
        and row["avg_latency"] < t["latency"]
        and row["query_rate"] < t["query_rate"]
    ):
        return "dnssec_failure_suspected", "Elevated SERVFAIL while DNSSEC is enabled."

    elif (
        row["servfail_rate"] >= t["servfail_rate"]
        and row["avg_latency"] >= t["latency"]
    ):
        return "authoritative_or_upstream_failure_suspected", "SERVFAIL and latency are elevated."

    elif (
        row["query_rate"] >= t["query_rate"]
        and (
            row["nxdomain_rate"] >= t["nxdomain_rate"]
            or row["error_rate"] >= t["error_rate"]
        )
    ):
        return "dns_flood_suspected", "High query rate with elevated errors or NXDOMAIN."

    elif (
        row["cpu_usage"] >= t["cpu"]
        or row["memory_usage"] >= t["memory"]
    ):
        return "resource_overload", "CPU or memory usage is elevated."

    elif row["avg_latency"] >= t["latency"]:
        return "high_latency", "Average DNS response latency is elevated."

    elif row["query_rate"] >= t["query_rate"]:
        return "traffic_spike", "DNS query rate is elevated."

    elif (
        row["error_rate"] >= t["error_rate"]
        or row["servfail_rate"] >= t["servfail_rate"]
    ):
        return "high_failure", "DNS failure rates are elevated."

    return "unclassified_anomaly", "Unusual DNS behavior; no specific pattern matched."


def get_severity(row):
    if (
        row["query_rate"] >= THRESHOLDS["query_rate"] * 1.8
        or row["servfail_rate"] >= THRESHOLDS["servfail_rate"] * 2
        or row["error_rate"] >= THRESHOLDS["error_rate"] * 2
        or row["cpu_usage"] >= 97
        or row["memory_usage"] >= 97
    ):
        return "high"

    if (
        row["query_rate"] >= THRESHOLDS["query_rate"]
        or row["avg_latency"] >= THRESHOLDS["latency"]
        or row["error_rate"] >= THRESHOLDS["error_rate"]
        or row["servfail_rate"] >= THRESHOLDS["servfail_rate"]
        or row["cpu_usage"] >= THRESHOLDS["cpu"]
        or row["memory_usage"] >= THRESHOLDS["memory"]
    ):
        return "medium"

    return "low"


def normalize_score(raw_score, threshold):
    # Relative score for display, NOT a probability. 0.5 is the alert threshold.
    margin = max(-50, min(50, raw_score - threshold))
    return 1 / (1 + math.exp(-margin))


def map_anomaly_type(anomaly_type, row):
    if anomaly_type == "dns_flood_suspected":
        return "flood"

    if anomaly_type == "tunneling_suspected":
        return "tunneling"

    if row["nxdomain_rate"] >= THRESHOLDS["nxdomain_rate"]:
        return "nxdomain_burst"

    return "unknown"


def lab_high(row, baseline):
    """Which metrics are above the normal training range (p99) of this row's mode."""
    p99 = baseline[f"{row['transport']}_d{int(row['dnssec'])}"]["p99"]
    return {f: row[f] > limit for f, limit in p99.items()}, p99


def classify_lab(row, baseline):
    """Same rule order as classify_anomaly, with 'high' = above the lab training p99."""
    high, _ = lab_high(row, baseline)

    if high["unique_domain_ratio"] and high["avg_response_size"]:
        return "tunneling_suspected", "Unique-domain ratio and response size above normal range."
    if high["query_rate"] and (high["nxdomain_rate"] or high["error_rate"]):
        return "dns_flood_suspected", "Query rate above normal range with NXDOMAIN or errors."
    if row["dnssec"] == 1 and high["servfail_rate"] and not high["avg_latency"]:
        return "dnssec_failure_suspected", "SERVFAIL above normal range while DNSSEC is enabled."
    if high["servfail_rate"] and high["avg_latency"]:
        return "authoritative_or_upstream_failure_suspected", "SERVFAIL and latency above normal range."
    if high["cpu_usage"]:
        return "resource_overload", "CPU usage above normal range."
    if high["avg_latency"]:
        return "high_latency", "Latency above normal range."
    if high["query_rate"]:
        return "traffic_spike", "Query rate above normal range."
    if high["error_rate"] or high["servfail_rate"]:
        return "high_failure", "Failure rates above normal range."
    if high["nxdomain_rate"]:
        return "nxdomain_burst", "NXDOMAIN rate above normal range."
    return "unclassified_anomaly", "Unusual combination; no single metric above its normal range."


def lab_severity(row, baseline):
    """Fixed bands, chosen before looking at results: how many times the normal p99
    the worst metric reaches, or the error/SERVFAIL percentage (normal p99 is 0).
    Empty metrics (no response size when nothing was answered) are skipped."""
    _, p99 = lab_high(row, baseline)
    ratio = max((row[f] / p99[f] for f in
                 ["query_rate", "avg_latency", "nxdomain_rate", "avg_response_size", "cpu_usage"]
                 if p99[f] > 0 and pd.notna(row[f])), default=0)
    failures = max(row["error_rate"], row["servfail_rate"])
    if ratio >= 10 or failures >= 50:
        return "critical"
    if ratio >= 3 or failures >= 20:
        return "high"
    if ratio >= 1.5 or failures >= 5:
        return "medium"
    return "low"


def lab_task8_type(anomaly_type, row, baseline):
    if anomaly_type == "dns_flood_suspected":
        return "flood"
    if anomaly_type == "tunneling_suspected":
        return "tunneling"
    if lab_high(row, baseline)[0]["nxdomain_rate"]:
        return "nxdomain_burst"
    return "unknown"


def create_alert(row, alert_number, baseline=None):
    if baseline is not None:
        anomaly_type, explanation = classify_lab(row, baseline)
        task8_type = lab_task8_type(anomaly_type, row, baseline)
        severity = lab_severity(row, baseline)
    else:
        anomaly_type, explanation = classify_anomaly(row)
        task8_type = map_anomaly_type(anomaly_type, row)
        severity = get_severity(row)

        if (
            row["query_rate"] >= THRESHOLDS["query_rate"] * 3
            or row["cpu_usage"] >= 99
            or row["memory_usage"] >= 99
        ):
            severity = "critical"

    timestamp = pd.to_datetime(row["timestamp"], utc=True).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    features = {
        "qps": float(row["query_rate"]),
        "nxdomain_rate": float(row["nxdomain_rate"]),
    }

    if "avg_query_len" in row.index and pd.notna(row["avg_query_len"]):
        features["avg_query_len"] = float(row["avg_query_len"])

    if "txt_ratio" in row.index and pd.notna(row["txt_ratio"]):
        features["txt_ratio"] = float(row["txt_ratio"])

    if "unique_domains" in row.index and pd.notna(row["unique_domains"]):
        features["unique_domains"] = int(row["unique_domains"])

    source_ip = row.get("source_ip", "unknown")
    if pd.isna(source_ip):
        source_ip = "unknown"

    return anomaly_type, {
        "alert_id": f"ALR-{timestamp[:10].replace('-', '')}-{alert_number:04d}",
        "timestamp": timestamp,
        "anomaly_type": task8_type,
        "severity": severity,
        "score": round(float(normalize_score(row["anomaly_score"], row["anomaly_threshold"])), 4),
        "source_ip": str(source_ip),
        "target": "resolver (10.10.10.20)",
        "transport": str(row["transport"]),
        "features": features,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--out-dir", type=Path, default=RESULTS_DIR)
    args = parser.parse_args()
    detections_path = args.out_dir / DETECTIONS_PATH.name
    alerts_path = args.out_dir / ALERTS_PATH.name

    if not args.model.exists():
        raise FileNotFoundError(f"Model not found: {args.model}")

    print("Loading calibrated model...")
    artifact = joblib.load(args.model)

    model = artifact["pipeline"]
    threshold = artifact["threshold"]
    baseline = artifact.get("naming_baseline")  # lab models only

    # A window where no query got an answer has no response size. Lab models
    # impute it (median of training data); the synthetic model has no imputer.
    allow_missing = ("avg_response_size",) if baseline is not None else ()

    print("Loading dataset...")
    data = load_data(args.input, allow_missing)

    if artifact["sklearn_version"] != sklearn.__version__:
        print("Warning: scikit-learn version differs from training. Retrain the model.")

    print("Detecting anomalies...")

    # Higher score means more anomalous.
    scores = score(model, data)

    # Use the threshold calibrated on held-out normal traffic.
    predictions = (scores >= threshold).astype(int)

    results = data.copy()
    results["anomaly_score"] = scores
    results["anomaly_threshold"] = threshold
    results["anomaly_detected"] = predictions.astype(bool)

    # Keep the familiar prediction convention: -1 = anomaly, 1 = normal.
    results["prediction"] = results["anomaly_detected"].map(
        {True: -1, False: 1}
    )

    alerts = []

    for alert_number, (index, row) in enumerate(
        results[results["anomaly_detected"]].iterrows(),
        start=1,
    ):
        detail, alert = create_alert(row, alert_number, baseline)
        alerts.append(alert)

        results.loc[index, "anomaly_type"] = alert["anomaly_type"]
        results.loc[index, "anomaly_detail"] = detail
        results.loc[index, "severity"] = alert["severity"]

    args.out_dir.mkdir(parents=True, exist_ok=True)

    results.to_csv(detections_path, index=False)

    with open(alerts_path, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4, ensure_ascii=False)

    total = len(results)
    detected = int(results["anomaly_detected"].sum())

    print("\n========== DETECTION RESULTS ==========")
    print(f"Input: {args.input}")
    print(f"Total observations: {total}")
    print(f"Anomalies detected: {detected}")
    print(f"Normal observations: {total - detected}")
    print(f"Calibrated threshold: {threshold:.6f}")
    print(f"\nDetection results: {detections_path}")
    print(f"JSON alerts: {alerts_path}")

    if alerts:
        print("\nExample alert:")
        print(json.dumps(alerts[0], indent=4))


if __name__ == "__main__":
    main()
