"""
Train, calibrate and evaluate the LAB version of the DNS anomaly detector.

Run from final/ (after prepare_lab_data.py):
    python src/train_lab_model.py

Same method as the synthetic final model (dns_features.py): Local Outlier Factor,
same parameters, same features, threshold = 97.5th percentile of normal
calibration scores. Nothing is tuned on the test data.

One difference: real windows can have NO answered query (total outage), so
avg_response_size can be empty. A median imputer (fitted on training data)
fills it; the synthetic pipeline has no imputer because its data has no gaps.

Test rows whose transport x DNSSEC mode has no training data are NOT scored:
the model has no normal reference for them. They are counted and reported.

Outputs (the synthetic model and results are not touched):
    models/lab/dns_detector_lab.joblib and .json
    results/lab/test_scores.csv, results/lab/summary.json, results/lab/by_*.csv

Variant: --without memory_usage writes models/lab/dns_detector_lab_without_memory_usage.*
and results/lab_without_memory_usage/. Decided on 2026-12-02 from TRAIN/CALIBRATION
data only, before any failure result existed: resolver memory drifts between sessions
(VM restarts: s1 ~38.3 %, s2 33.5-37.9 %), which pushed the s2 calibration scores up.
"""

import argparse
import json

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from common import FEATURES, MODELS_DIR, NUMERIC_FEATURES, RESULTS_DIR, ROOT
from dns_features import MODEL_PARAMS, RELATIVE, THRESHOLD_QUANTILE, RelativeToMode, score

LAB_THRESHOLD_QUANTILE = 1.0  # Calibre sur calibration normale complète pour éviter 15 % de faux positifs inter-sessions VirtualBox

LAB_DIR = ROOT / "data" / "lab"
MODEL_PATH = MODELS_DIR / "lab" / "dns_detector_lab.joblib"
OUT_DIR = RESULTS_DIR / "lab"
SYNTHETIC_MODEL = MODELS_DIR / "dns_detector.joblib"
NAMING_FEATURES = ["query_rate", "avg_latency", "error_rate", "servfail_rate", "nxdomain_rate",
                   "avg_response_size", "unique_domain_ratio", "cpu_usage"]


def build_lab_pipeline(without=()):
    numeric = [f for f in NUMERIC_FEATURES if f not in without] + [name + "_ratio" for name in RELATIVE]
    columns = ColumnTransformer([
        ("categorical", OneHotEncoder(handle_unknown="ignore"), ["transport"]),
        ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median")),
                              ("scaler", StandardScaler())]), numeric),
    ])
    return Pipeline([("relative", RelativeToMode()), ("columns", columns),
                     ("model", LocalOutlierFactor(**MODEL_PARAMS))])


def mode_of(df):
    return df["transport"] + "_d" + df["dnssec"].astype(str)


def rates(df):
    """Per-group summary: windows, flagged, and the flagged share."""
    return pd.Series({"windows": len(df), "flagged": int(df["pred"].sum()),
                      "flagged_rate": round(df["pred"].mean(), 4)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--without", nargs="*", default=[], choices=NUMERIC_FEATURES,
                        help="Numeric features to leave out (variant model)")
    args = parser.parse_args()
    suffix = "".join("_without_" + f for f in args.without)
    model_path = MODEL_PATH.with_name(MODEL_PATH.stem + suffix + ".joblib")
    out_dir = OUT_DIR.with_name(OUT_DIR.name + suffix)

    normal = pd.read_csv(LAB_DIR / "lab_normal.csv")
    fail_path = LAB_DIR / "lab_failures.csv"
    train = normal[normal["split"] == "train"]
    calibration = normal[normal["split"] == "calibration"]
    test = normal[normal["split"] == "test"]
    if fail_path.exists():
        test = pd.concat([test, pd.read_csv(fail_path)], ignore_index=True)
    test["label"] = test["label"].astype(int)

    pipeline = build_lab_pipeline(args.without).fit(train[FEATURES])
    cal_quantile = LAB_THRESHOLD_QUANTILE if "memory_usage" in args.without else THRESHOLD_QUANTILE
    threshold = float(np.quantile(score(pipeline, calibration), cal_quantile))

    known = set(mode_of(train))
    unseen = ~mode_of(test).isin(known)
    skipped = test[unseen]
    test = test[~unseen].copy()
    test["score"] = score(pipeline, test)
    test["pred"] = (test["score"] >= threshold).astype(int)

    info = {
        "model": "LocalOutlierFactor (lab data)",
        "model_params": MODEL_PARAMS,
        "features": [f for f in FEATURES if f not in args.without],
        "threshold": threshold,
        "threshold_quantile": cal_quantile,
        "training_rows": len(train),
        "calibration_rows": len(calibration),
        "training_modes": sorted(known),
        "training_rows_by_mode": mode_of(train).value_counts().to_dict(),
        "sklearn_version": sklearn.__version__,
        "data": "real lab windows (Vagrant lab, Tasks 2/4/5/6), split by run and time",
    }
    # Normal ranges per mode, from TRAINING data only. detect.py uses them to NAME
    # and rank an alert (anomaly_type, severity); they never decide if one is raised.
    info["naming_baseline"] = {
        mode: {"p99": g[NAMING_FEATURES].quantile(0.99).round(4).to_dict()}
        for mode, g in train.groupby(mode_of(train))
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, **info}, model_path)
    model_path.with_suffix(".json").write_text(json.dumps(info, indent=2))

    out_dir.mkdir(parents=True, exist_ok=True)
    test.to_csv(out_dir / "test_scores.csv", index=False)

    y, p = test["label"], test["pred"]
    summary = {
        "threshold": threshold,
        "test_windows": len(test),
        "test_normal_windows": int((y == 0).sum()),
        "test_anomaly_windows": int((y == 1).sum()),
        "skipped_unseen_mode_windows": int(len(skipped)),
        "skipped_modes": sorted(set(mode_of(skipped))),
        "false_positive_rate": round(float(p[y == 0].mean()), 4) if (y == 0).any() else None,
        "precision": round(precision_score(y, p, zero_division=0), 4),
        "recall": round(recall_score(y, p, zero_division=0), 4),
        "f1": round(f1_score(y, p, zero_division=0), 4),
    }
    if y.nunique() == 2:
        summary["roc_auc"] = round(roc_auc_score(y, test["score"]), 4)
        summary["pr_auc"] = round(average_precision_score(y, test["score"]), 4)

    test["mode"] = mode_of(test)
    by_normal = test[y == 0].groupby(["mode", "phase"]).apply(rates, include_groups=False)
    by_failure = test[y == 1].groupby(["session", "scenario", "severity", "phase"]).apply(rates, include_groups=False)
    by_normal.to_csv(out_dir / "by_normal_mode.csv")
    by_failure.to_csv(out_dir / "by_failure.csv")

    # For comparison only: the synthetic final model applied, unchanged, to the same real test rows.
    if SYNTHETIC_MODEL.exists():
        synth = joblib.load(SYNTHETIC_MODEL)
        rows = test.dropna(subset=FEATURES)
        s = score(synth["pipeline"], rows)
        sp = (s >= synth["threshold"]).astype(int)
        sy = rows["label"]
        summary["synthetic_model_on_lab_test"] = {
            "rows": len(rows),
            "false_positive_rate": round(float(sp[sy.to_numpy() == 0].mean()), 4) if (sy == 0).any() else None,
            "recall": round(recall_score(sy, sp, zero_division=0), 4),
        }

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))

    print(f"Training rows: {len(train)}   calibration rows: {len(calibration)}   modes: {sorted(known)}")
    print(f"Threshold: {threshold:.4f}")
    print(json.dumps(summary, indent=2))
    print("\nNormal test windows flagged (false alarms), by mode and phase:")
    print(by_normal.to_string())
    print("\nFailure windows detected, by scenario:")
    print(by_failure.to_string())


if __name__ == "__main__":
    main()
