"""
Assemble the REAL lab data (collected in the lab-data worktree) into two files:

    data/lab/lab_normal.csv     normal traffic, each row tagged train / calibration / test
    data/lab/lab_failures.csv   labelled failure runs, test only
    data/lab/lab_test.csv       all test windows together (input for detect.py)

Run from final/:
    python src/prepare_lab_data.py

Splits are made by RUN and by TIME, never by random rows, because windows of the
same 15-minute run are almost copies of each other. A random split would put
near-identical rows in train and test and make the results look better than they are.

  classic, dnssec=0 : session s1 -> train, s2 runs 1-5 -> calibration, s2 runs 7-12 -> test
                      (s2 run 6 is excluded: the PC went to standby during it)
  other modes       : one session of 5 runs each -> runs 1-3 train, run 4 calibration, run 5 test
  failure runs      : test only (their before/after windows are normal test rows)

The synthetic data in data/*.csv is not touched.
"""

import re
from pathlib import Path

import pandas as pd

from common import FEATURES, ROOT

LAB_DATA = ROOT.parent.parent / "lab-data" / "data"
OUT_DIR = ROOT / "data" / "lab"
FAILURE_SESSIONS = ["f_classic_d0", "f_doh_d1"]
NAME = re.compile(r"^normal_(?P<session>.+)_(?P<run>\d\d)_(?P<transport>classic|dot|doh)_d(?P<dnssec>[01])_")


def split_for(session, run):
    if session == "s1":
        return "train"
    if session == "s2":
        return "calibration" if run <= 5 else "test"
    if session.startswith("n_"):
        return "train" if run <= 3 else ("calibration" if run == 4 else "test")
    return None  # test sessions (test, test2) are never used


def load_normal():
    excluded = set(pd.read_csv(LAB_DATA / "lab_normal" / "excluded_runs.csv")["scenario_id"])
    parts = []
    for path in sorted((LAB_DATA / "lab_normal").glob("*/ml_ready/*.csv")):
        m = NAME.match(path.stem)
        if not m or path.stem in excluded:
            continue
        split = split_for(m["session"], int(m["run"]))
        if split is None:
            continue
        df = pd.read_csv(path)
        df["session"], df["run_id"], df["split"] = m["session"], path.stem, split
        df["label"], df["scenario"], df["severity"], df["phase"] = 0, "normal", "none", "normal_run"
        parts.append(df)
    return pd.concat(parts, ignore_index=True)


def load_failures():
    parts = []
    for session in FAILURE_SESSIONS:
        path = LAB_DATA / "lab_failures" / session / "labelled.csv"
        if path.exists():
            df = pd.read_csv(path)
            df["session"], df["split"] = session, "test"
            parts.append(df)
        else:
            print(f"Not collected yet: {session}")
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    normal = load_normal()
    failures = load_failures()

    if normal[FEATURES].isna().any().any():
        raise ValueError("Normal lab data has missing values; check the adapter reports.")

    normal.to_csv(OUT_DIR / "lab_normal.csv", index=False)
    print("Normal windows by mode and split:")
    mode = normal["transport"] + "_d" + normal["dnssec"].astype(str)
    print(pd.crosstab(mode, normal["split"]).to_string())

    if not failures.empty:
        failures.to_csv(OUT_DIR / "lab_failures.csv", index=False)
        print("\nFailure-run windows:")
        print(failures.groupby(["session", "scenario", "severity"]).size().to_string())
        missing = int(failures["avg_response_size"].isna().sum())
        print(f"Windows where no query got an answer (avg_response_size empty): {missing}")

    # One file with every test window, as input for detect.py --model <lab model>.
    test = pd.concat([normal[normal["split"] == "test"], failures], ignore_index=True)
    test.sort_values("timestamp").to_csv(OUT_DIR / "lab_test.csv", index=False)
    print(f"\nWrote {OUT_DIR}")


if __name__ == "__main__":
    main()
