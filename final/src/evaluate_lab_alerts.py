"""
Check the lab alerts produced by detect.py: format, detection and naming.

Run from final/ after:
    python src/detect.py --model models/lab/dns_detector_lab_without_memory_usage.joblib
        --input data/lab/lab_test.csv --out-dir results/lab_alerts
then:
    python src/evaluate_lab_alerts.py

1. Format: every alert is checked against schemas/dns_alert.schema.json
   (hand-written checks for this schema; no extra library needed).
2. Detection: per window, per failure run (detected at all? delay?), false
   alarms on normal traffic.
3. Naming: anomaly_type and the detailed rule name vs the real scenario.
   Only flood and tunneling have a matching Task 8 type; the other scenarios
   are expected to come out as "unknown".

Truth columns (label, scenario, severity, phase) come from data/lab/lab_test.csv
and are used here for evaluation only.
"""

import json
from datetime import datetime

import pandas as pd

from common import ROOT

ALERT_DIR = ROOT / "results" / "lab_alerts"
SCHEMA = json.loads((ROOT / "schemas" / "dns_alert.schema.json").read_text(encoding="utf-8"))

EXPECTED_TYPE = {"dns_flood": "flood", "dns_tunneling": "tunneling"}  # all others: "unknown"
EXPECTED_DETAIL = {
    "dns_flood": "dns_flood_suspected", "dns_tunneling": "tunneling_suspected",
    "traffic_spike": "traffic_spike", "high_latency": "high_latency",
    "resource_overload": "resource_overload", "dnssec_failure": "dnssec_failure_suspected",
    "authoritative_down": "authoritative_or_upstream_failure_suspected",
}
TYPES = {"string": str, "number": (int, float), "integer": int, "object": dict}


def check_value(value, spec, path):
    errors = []
    if not isinstance(value, TYPES[spec["type"]]) or isinstance(value, bool):
        return [f"{path}: expected {spec['type']}"]
    if "enum" in spec and value not in spec["enum"]:
        errors.append(f"{path}: {value!r} not in {spec['enum']}")
    if "minLength" in spec and len(value) < spec["minLength"]:
        errors.append(f"{path}: too short")
    if "minimum" in spec and value < spec["minimum"]:
        errors.append(f"{path}: below {spec['minimum']}")
    if "maximum" in spec and value > spec["maximum"]:
        errors.append(f"{path}: above {spec['maximum']}")
    for key, sub in spec.get("properties", {}).items():
        if key in value:
            errors += check_value(value[key], sub, f"{path}.{key}")
    return errors


def check_alert(alert):
    errors = [f"missing {k}" for k in SCHEMA["required"] if k not in alert]
    errors += check_value(alert, SCHEMA, "alert")
    try:
        datetime.strptime(alert.get("timestamp", ""), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        errors.append("timestamp: not ISO 8601 UTC")
    return errors


def main():
    alerts = json.loads((ALERT_DIR / "alerts.json").read_text(encoding="utf-8"))
    det = pd.read_csv(ALERT_DIR / "detections.csv")
    truth = pd.read_csv(ROOT / "data" / "lab" / "lab_test.csv")
    if len(det) != len(truth) or not (det["timestamp"] == truth["timestamp"]).all():
        raise SystemExit("detections.csv does not match lab_test.csv row by row; rerun detect.py")

    # 1. Format
    bad = {a["alert_id"]: e for a in alerts if (e := check_alert(a))}
    ids_unique = len({a["alert_id"] for a in alerts}) == len(alerts)
    print(f"1. FORMAT: {len(alerts)} alerts, {len(alerts) - len(bad)} valid against the schema, "
          f"alert_id unique: {ids_unique}")
    for alert_id, errors in list(bad.items())[:5]:
        print("  ", alert_id, errors)

    # 2. Detection
    df = truth[["timestamp", "run_id", "session", "transport", "dnssec", "label", "scenario", "severity", "phase"]].copy()
    df["alert"] = det["anomaly_detected"].astype(bool).to_numpy()
    df["type"] = det["anomaly_type"].to_numpy()
    df["detail"] = det["anomaly_detail"].to_numpy()
    df["alert_severity"] = det["severity"].where(df["alert"]).to_numpy()
    y, p = df["label"] == 1, df["alert"]
    tp, fn, fp, tn = (y & p).sum(), (y & ~p).sum(), (~y & p).sum(), (~y & ~p).sum()
    print(f"\n2. DETECTION per 15 s window: TP {tp}  FN {fn}  FP {fp}  TN {tn}")
    print(f"   accuracy {(tp + tn) / len(df):.3f}   recall {tp / (tp + fn):.3f}   "
          f"precision {tp / (tp + fp):.3f}   false-alarm rate {fp / (fp + tn):.3f}")

    df["ts"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601")
    runs = []
    for run_id, g in df[df["run_id"].str.startswith("fail_")].sort_values("ts").groupby("run_id"):
        fail = g[g["label"] == 1]
        hits = fail[fail["alert"]]
        runs.append({
            "session": g["session"].iloc[0], "scenario": fail["scenario"].iloc[0],
            "severity": fail["severity"].iloc[0], "detected": len(hits) > 0,
            "windows_caught": f"{len(hits)}/{len(fail)}",
            "delay_s": (hits["ts"].min() - fail["ts"].min()).total_seconds() if len(hits) else None,
        })
    runs = pd.DataFrame(runs)
    print(f"   failure runs detected: {int(runs['detected'].sum())} of {len(runs)}")
    print(runs.to_string(index=False))

    # 3. Naming (alerted failure windows only)
    named = df[y & p]
    named = named.assign(type_ok=named["type"] == named["scenario"].map(EXPECTED_TYPE).fillna("unknown"),
                         detail_ok=named["detail"] == named["scenario"].map(EXPECTED_DETAIL))
    print(f"\n3. NAMING on {len(named)} correctly alerted failure windows")
    print(f"   Task 8 anomaly_type correct: {named['type_ok'].mean():.3f}   "
          f"detailed rule name correct: {named['detail_ok'].mean():.3f}")
    print("\n   Task 8 anomaly_type by real scenario:")
    print(pd.crosstab(named["scenario"], named["type"]).to_string())
    print("\n   Detailed rule name by real scenario:")
    print(pd.crosstab(named["scenario"], named["detail"]).to_string())
    print("\n   Alert severity by real severity (failure windows):")
    print(pd.crosstab(named["severity"], named["alert_severity"]).to_string())
    false_alarms = df[~y & p]
    print(f"\n   False alarms ({len(false_alarms)}): Task 8 type and severity")
    print(pd.crosstab(false_alarms["type"], false_alarms["alert_severity"]).to_string())


if __name__ == "__main__":
    main()
