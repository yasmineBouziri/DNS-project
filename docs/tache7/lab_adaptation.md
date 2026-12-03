# Task 7 on Real Lab Data

This document explains how the Task 7 DNS anomaly detector was moved from
synthetic data to real data collected in the project's Vagrant lab, what was
collected, how the model was trained and tested, how alerts are produced for
Task 8, and what the results do and do not show.

All work described here was done on 1-2 December 2026.

---

## 1. Why this was needed

The final synthetic model (LOF, see section 8.8 of [synthetic_development.md](synthetic_development.md)) scored
98.9% recall and 2.0% false positives on synthetic test data. Applied unchanged
to real lab traffic, it flagged **100% of normal windows** as anomalies. Real
lab metrics live on a completely different scale. For example:

| Metric | Synthetic normal | Real lab normal (median) |
|---|---|---|
| Query rate | about 75 per second (range 45-110) | about 2 to 20 per second |
| Average latency | about 40 ms (range 17-68) | about 2 ms |

A model trained on synthetic data therefore cannot be used in the lab. The
method (features, LOF settings, threshold rule) was kept, and the model was
retrained on real lab data.

The synthetic model, data and results were not changed.

---

## 2. The lab

Six VirtualBox VMs managed by Vagrant (Tasks 2, 4, 5 and 6):

| VM | Address | Role |
|---|---|---|
| client | 10.10.10.10 | Sends DNS queries and measures latency, response size, unique domains |
| resolver | 10.10.10.20 | Unbound; classic DNS, DoT (port 853), DoH (port 443), optional DNSSEC validation |
| primary | 10.10.20.30 | BIND authoritative server for `lab.test` |
| secondary | – | BIND secondary |
| router | – | Routes between lab networks |
| supervision | 10.10.30.50 | Prometheus and a cron job that collects metrics every minute |

Each 15-second window becomes one row with the same 12 columns as the synthetic
data:

- from the client: `avg_latency`, `avg_response_size`, `unique_domain_ratio`
- from Prometheus: `query_rate`, `error_rate`, `servfail_rate`, `nxdomain_rate`,
  `cpu_usage`, `memory_usage`
- the test settings: `timestamp`, `transport`, `dnssec`

The Task 6 adapter `prepare_ml_dataset.py` matches client windows to Prometheus
data by time. It refuses a run if the client and supervision clocks differ by
more than 0.25 s.

The collection scripts live in a separate local worktree (`lab-data`, branch
`lab-data`), which combines Task 6 with the Task 4 (DNSSEC) and Task 5 (DoT/DoH)
work. They are not part of this repository.

### Fixes made to other tasks' code to make collection work

These are local, uncommitted changes in the `lab-data` worktree. They should be
shared with the owners of Tasks 5 and 6.

- **Timestamp parsing (`prepare_ml_dataset.py`).** Timestamps with and without
  fractional seconds broke the parser. Fixed with `format="ISO8601"`.
- **DoT (`run_dns_scenario.py`).** Every query built a new TLS context and a new
  connection, which added about 200 ms per query. That cost is in the test tool,
  not in the resolver. DoT now keeps one connection per run.
- **DoH (`run_dns_scenario.py`).** It never worked, because Unbound only serves
  DoH over HTTP/2. It now uses `httpx` with HTTP/2 (`python3-httpx` and
  `python3-h2` installed on the client VM), with one connection per run.
- **Windows where every query failed.** These used to be dropped silently. They
  are now kept, with an empty `avg_response_size`, so that an outage still shows
  up in the data. Failure runs opt in with `--allow-missing-response-size`.
- **New scenario options.**
  - `--qtype TXT` and `--random-subdomain`, used for tunneling.
  - `add_tunnel_records.sh` adds wildcard TXT records (`*.t1`, `*.t2`) to
    `lab.test` on the primary and re-signs the zone.

---

## 3. What was collected

### 3.1 Normal traffic

Each run sends normal traffic with one combination of these settings:

| Setting | Values |
|---|---|
| Queries per second | 2, 4, 8, 12, 20 |
| Domain pool size | 6, 20, 50, 100 |
| NXDOMAIN share | 5%, 10%, 20% |

| Session | Mode | Runs | Windows | When (UTC) |
|---|---|---|---|---|
| s1 | classic, DNSSEC off | 12 × 15 min | 720 | 1 Dec, 01:17-04:44 |
| s2 | classic, DNSSEC off | 11 × 15 min (run 6 excluded*) | 660 | 1 Dec, about 09:15-23:52 |
| n_classic_d1 | classic, DNSSEC on | 5 × 8 min | 160 | 2 Dec, 03:45-04:37 |
| n_dot_d0 | DoT, DNSSEC off | 5 × 8 min | 160 | 2 Dec, 04:37-05:29 |
| n_dot_d1 | DoT, DNSSEC on | 5 × 8 min | 160 | 2 Dec, 05:29-06:21 |
| n_doh_d0 | DoH, DNSSEC off | 5 × 8 min | 160 | 2 Dec, 06:21-07:13 |
| n_doh_d1 | DoH, DNSSEC on | 5 × 8 min | 160 | 2 Dec, 07:13-08:05 |

\* The PC went into standby during s2 run 6. That run is listed in
`excluded_runs.csv` and is not used.

The other five modes got less data than classic with DNSSEC off, so that the
whole collection fit into one night (about 9 hours).

### 3.2 Failure runs

Every failure run follows the same timeline:

- 180 s of normal traffic before
- 180 s of failure
- 90 s of recovery after

That gives about 30 windows per run. Base traffic is 8 queries per second, a
pool of 20 domains and 10% NXDOMAIN.

| Scenario | Mild | Moderate | How it is produced |
|---|---|---|---|
| traffic_spike | 40 q/s | 80 q/s | more normal queries |
| dns_flood | 60 q/s, 400 domains, 50% NXDOMAIN | 150 q/s, 1000 domains, 60% NXDOMAIN | many random, mostly non-existent names |
| dns_tunneling | 8 q/s TXT to random `*.t1` names | 16 q/s TXT to random `*.t2` names | long random subdomains, large TXT answers |
| high_latency | +20 ms ± 5 | +80 ms ± 20 | `tc netem` delay on the resolver |
| resource_overload | 50% CPU, 200 MB | 95% CPU, 400 MB | `lab_overload.py` on the resolver |
| authoritative_down | 40% packet loss on the primary | BIND stopped on the primary | resolver cache flushed afterwards |
| dnssec_failure | zone signature broken for `www` | broken for `www`, `mail`, `ns1`, `ns2` | `03-tamper-zone.sh break`, cache flushed |

The resolver cache is flushed for the upstream failures because the zone TTL is
one week: without a flush, the resolver would keep answering from its cache and
the failure would never show.

After every run, all changes are undone and a health check confirms the lab is
back to normal before the next run starts.

| Session | Mode | Severities | Runs | When (UTC) |
|---|---|---|---|---|
| f_classic_d0 | classic, DNSSEC off | mild and moderate | 14 | 2 Dec, 01:08-03:45 |
| f_doh_d1 | DoH, DNSSEC on | moderate only | 7 | 2 Dec, 08:05-09:23 |

All 21 runs completed. No window was rejected by the adapter.

### 3.3 Labelling

`label_failures.py` gives each failure-run window a phase:

| Phase | Meaning | Label |
|---|---|---|
| before | ended before the failure started | 0 (normal) |
| failure | entirely inside the failure | 1 |
| transition | overlaps the start or end of the failure | 1 |
| after | started after the failure ended | 0 (normal) |

The phase comes from:

- **Traffic scenarios:** which part of the run produced the window.
- **Infrastructure scenarios:** the injection times, stamped with the resolver's
  clock.

`label`, `scenario`, `severity`, `phase` and `run_id` are used for evaluation
only. They are never model inputs.

---

## 4. Data splits

Windows from the same run are almost identical. A random row split would put
near-copies in both train and test, so splits are made by **run and time**
(`final/src/prepare_lab_data.py`):

| Data | Train | Calibration (threshold) | Test |
|---|---|---|---|
| classic, DNSSEC off | s1 (720) | s2 runs 1-5 (300) | s2 runs 7-12 (360) |
| each other mode | runs 1-3 (96) | run 4 (32) | run 5 (32) |
| failure runs | – | – | all 21 runs (630, including their before and after windows) |

Totals: 1200 training windows and 460 calibration windows. The test set has
1150 windows: 861 normal and 289 failure.

---

## 5. The lab model

`final/src/train_lab_model.py` uses the same method as the final synthetic model:

1. **Relative features.** Query rate and latency are divided by their training
   median for the same transport and DNSSEC setting.
2. **Imputer.** Median imputation fills `avg_response_size` when no query was
   answered. This step is new: the synthetic data never had empty values.
3. **Scaling** with `StandardScaler`.
4. **Local Outlier Factor**: 35 neighbours, Manhattan distance, novelty mode.
   These settings were chosen on synthetic data and **not re-tuned on lab
   data**.
5. **Threshold**: the 97.5th percentile of the anomaly scores on the normal
   calibration windows.

The model is trained on normal windows only.

### 5.1 Why `memory_usage` is left out

Resolver memory moved between sessions as the VMs were restarted. It was about
38.3% in s1, 33.5-37.9% in s2, and about 38.4% in later sessions. Two early s2
calibration runs had low memory, scored high, and pushed the threshold up.

Two variants were trained:

| Variant | Model file |
|---|---|
| all features | `models/lab/dns_detector_lab.joblib` |
| without `memory_usage` | `models/lab/dns_detector_lab_without_memory_usage.joblib` |

How the choice was made, in order:

1. The no-memory variant was proposed from training and calibration data only,
   before any failure data existed.
2. A first test, on classic DNS with DNSSEC off only, then favoured the
   all-features variant.
3. The final test, with all modes, showed the trade-off below.

| Variant | Threshold | False alarms | Recall | Misses |
|---|---|---|---|---|
| all features | 4.94 | 0.0% | 71% | tunneling (DoH 0/12), DoH traffic spike (0/12), mild authoritative-down (0/13) |
| without `memory_usage` | 0.57 | 15.4% | 92% | – |

**The without-memory variant is the official lab model.** Memory depends on
VM state rather than on DNS behaviour, and missing whole attack types is
worse than false alarms.

This choice was confirmed after both variants' test results had been seen. The
test numbers below are therefore fair but not fully independent.

---

## 6. Results (official model)

### 6.1 Detection

| Measure | Value |
|---|---|
| Test windows | 1150 (289 failure, 861 normal) |
| Confusion matrix | TP 267, FN 22, FP 133, TN 728 |
| Accuracy | 86.5% |
| Recall | 92.4% |
| Precision | 66.7% |
| False-alarm rate | 15.4% |
| ROC-AUC | 0.967 |
| Failure runs detected | 21 of 21 |
| Delay to first alert | first window (< 15 s) in 19 runs, 15 s in 2 runs |
| Synthetic model on the same data | 100% false alarms |

Failure windows caught, per run:

| Scenario | Classic d0 mild | Classic d0 moderate | DoH d1 moderate |
|---|---|---|---|
| traffic_spike | 12/12 | 12/12 | 12/12 |
| dns_flood | 12/12 | 12/12 | 12/12 |
| dns_tunneling | 12/12 | 12/12 | 12/12 |
| high_latency | 14/15 | 15/15 | 14/15 |
| resource_overload | 10/15 | 14/15 | 14/15 |
| dnssec_failure | 14/15 | 15/15 | 15/16 |
| authoritative_down | **4/15** | 15/15 | 15/15 |

The weakest scenario is mild authoritative-down. With 40% packet loss, Unbound
retries quietly and most queries still succeed, so the metrics barely change.

### 6.2 False alarms

| Group | Windows | False alarms | Rate |
|---|---|---|---|
| s2 normal test runs (classic, DNSSEC off) | 360 | 67 | 19% |
| failure session classic d0, before the failure | 172 | 33 | 19% |
| failure session classic d0, after the failure | 56 | 24 | 43% |
| DoH d1 failure session (before and after) | 113 | 4 | 4% |
| other modes' normal test runs | 160 | 5 | 0-12% |

What the data shows:

- **124 of the 133 false alarms are on classic DNS with DNSSEC off.** That mode
  was recorded in several sessions across two days.
- **The calibration runs were quieter than later traffic.** Median resolver CPU
  was 3.8% in calibration, against 5.2-5.8% in training and test. Calibration
  scores are therefore low, the threshold is low, and later normal traffic
  crosses it. The design target is about 2.5% false alarms (the 97.5th
  percentile); the observed rate is 15.4%.
- **Training does not cover every normal combination of settings.** For example,
  run s2_07 (20 q/s with 5% NXDOMAIN) has 80% of its windows flagged: training
  only had 20 q/s with 20% NXDOMAIN. Its query rate is *not* above the training
  maximum; only 2% of false alarms are.
- **What drives the distance** to the nearest training windows (exact split,
  since the distance is Manhattan):
  - s2: NXDOMAIN rate, 46% of the distance
  - classic failure session: CPU 35%, unique-domain ratio 22%
- **After-failure windows** (43%) may partly reflect real recovery, such as the
  resolver cache filling again. The data cannot separate the two.

Effect of a higher threshold, **for information only; the threshold was not
changed**:

| Threshold | Recall | False alarms |
|---|---|---|
| ×1 (current) | 92.4% | 15.4% |
| ×2 | 88.2% | 5.6% |
| ×3 | 86.2% | 1.0% |

Choosing the threshold from this table would be tuning on test data. The
correct fix is a new normal calibration session on a freshly started lab, with
the missing combinations of settings.

### 6.3 Which results are validated

| Mode | Normal training data | Failures tested | Status |
|---|---|---|---|
| classic, DNSSEC off | 720 windows, 12 runs | 14 runs, mild and moderate | **Validated** (one lab, two days) |
| DoH, DNSSEC on | 96 windows, 3 runs | 7 runs, moderate only | **Preliminary** (little normal data, no mild failures) |
| classic DNSSEC on; DoT on/off; DoH off | 96 windows each | none | **Exploratory** (false alarms measured on one 8-min run) |

There is one threshold for all modes. 300 of the 460 calibration windows are
classic with DNSSEC off, so that mode dominates the threshold.

---

## 7. Alerts for Task 8

`final/src/detect.py` turns detections into JSON alerts that follow the Task 8
schema, saved in `final/schemas/dns_alert.schema.json`.

- **The model alone decides** whether an alert is raised.
- **Fixed rules give the alert a name** (`anomaly_type`) and a `severity`.
  - The synthetic model keeps its original rules.
  - A lab model carries `naming_baseline`: the 99th percentile of each metric
    per mode, taken from the **training** data. "High" means above that limit.
  - The synthetic numbers cannot be used in the lab. For example, the synthetic
    flood rule needs 180 q/s, while real lab floods peak at 150 q/s.
- **Severity** depends on how far the worst metric is above its normal limit,
  or on the error/SERVFAIL percentage:

  | Severity | Worst metric vs normal limit | Errors or SERVFAIL |
  |---|---|---|
  | low | below ×1.5 | below 5% |
  | medium | ×1.5 or more | 5% or more |
  | high | ×3 or more | 20% or more |
  | critical | ×10 or more | 50% or more |

  These bands were fixed before looking at results.
- **`score`** is `1 / (1 + e^-(raw score - threshold))`. 0.5 means "at the
  threshold". It is a display value, not a probability.
- **`source_ip`** is always `"unknown"`: the data is per 15-second window, not
  per client.
- **`features`** contains `qps` and `nxdomain_rate`. `avg_query_len`,
  `txt_ratio` and `unique_domains` are not measured, so they are left out (they
  are optional in the schema).

The schema only knows `flood`, `tunneling`, `nxdomain_burst`, `amplification`
and `unknown`. The other five scenarios therefore come out as `unknown`, which
is correct under the contract. A more detailed internal name is written to
`detections.csv` (column `anomaly_detail`).

### 7.1 Alert check (`final/src/evaluate_lab_alerts.py`)

**Format:** 400 alerts, all valid against the schema, with unique `alert_id`s.
The check is hand-written for this schema, so no extra library is needed.

**Naming**, on the 267 caught failure windows:

- Task 8 `anomaly_type` is correct in 93.6% of them. This flatters the model,
  because `unknown` is the right answer for 5 of the 7 scenarios. The
  informative numbers are:

  | Scenario | Named correctly | Problem |
  |---|---|---|
  | tunneling | 36/36 | – |
  | flood | 24/36 | DoH floods with DNSSEC on are named `tunneling` |

  DNSSEC adds signature records to "name does not exist" answers. That makes
  them large (about 450 bytes), so the tunneling rule matches first.
- The detailed internal name is correct in 79% of them. Broken DNSSEC with
  DNSSEC validation off is named `high_failure`.
- Severity: moderate failures are mostly `high` or `critical`; mild ones are
  mostly `medium` or `high`.
- False alarms: 126 of 133 are `unknown`, and almost all are `low`.

The naming rules were **not** adjusted after seeing these results.

---

## 8. Final audit and the one fix

A last review traced the pipeline end to end and confirmed:

- splits by run and time
- training data is normal only
- the imputer, scaler and relative-feature medians are fitted on training data
  only
- the same feature list is used at training and detection time
- the score direction (higher = more unusual) matches the `>=` threshold test
- every allowed transport/DNSSEC combination has training data
- window labels are joined one-to-one
- the synthetic output is byte-identical to before the changes

**One bug was found and fixed.**

- **Bug:** `detect.py` refused the whole input file if any window had an empty
  `avg_response_size`. That happens when no query gets an answer, so the
  detector would have crashed during a total outage, exactly when an alert
  matters most. The severity calculation could also produce NaN in that case.
- **Fix:**
  - Lab models now accept an empty `avg_response_size`, which the model
    imputes. Any other empty field is still rejected, and the synthetic model
    still rejects empty values.
  - The severity calculation skips empty metrics.
- **Test:** the response size was blanked on an authoritative-down window, a
  flood window, a normal window, and a constructed total-outage window (100%
  errors).
  - The three failure windows still raised schema-valid alerts.
  - The normal window still raised none.
  - Normal input gives byte-identical output to before the fix.

Our collected data never contained a real total-outage window: even with BIND
stopped, the resolver still answered SERVFAIL.

Known minor points, left as they are:

- **`alert_id` restarts at 0001 on every run of `detect.py`.** IDs are unique
  within one file but repeat across batches. This needs to be agreed with
  Task 8 if alerts are stored over time.
- **The `severity` column in `detections.csv`** holds the alert severity for
  alerted rows and the input's own `severity` value for the others. The
  evaluation reads the true labels from `lab_test.csv` instead.

---

## 9. Limitations

- **One lab, two days, one machine.** Resource and memory metrics depend on VM
  state.
- **15% false alarms on normal traffic.** Caused by a calibration session that
  does not represent later traffic, and by gaps in normal training coverage.
- **DoH with DNSSEC on is preliminary.** The other four non-default modes are
  exploratory.
- **No real total outage** and no amplification scenario were collected.
- **The test set was seen before the final variant choice.**
- **No new data was collected to confirm the results.**

## 10. Next steps (improvements, not required for delivery)

1. A new normal session on a freshly started lab, used for calibration. It
   should cover the missing combinations of settings, such as high query rate
   with low NXDOMAIN.
2. More normal runs and mild failure runs for DoH with DNSSEC on and for the
   other modes.
3. Confirm any threshold or naming-rule change on that new data, never on the
   current test set.

---

## 11. Reproduce

In the `lab-data` worktree, with the lab running:

```bash
python scripts/run_normal_session.py --session s1 --runs 12 --duration 900
python scripts/run_failure_session.py --session f_classic_d0 --transport classic --dnssec 0 --phases 180,180,90
python scripts/label_failures.py --session f_classic_d0
# or everything after s1/s2 in one go (about 9 h):
powershell -File scripts/run_full_collection.ps1
```

In `DNS-project/final`:

```bash
python src/prepare_lab_data.py
python src/train_lab_model.py --without memory_usage   # official model
python src/train_lab_model.py                          # all-features variant, for comparison
python src/detect.py --model models/lab/dns_detector_lab_without_memory_usage.joblib --input data/lab/lab_test.csv --out-dir results/lab_alerts
python src/evaluate_lab_alerts.py
```

## 12. Files

In `DNS-project/final`:

| Path | Content |
|---|---|
| `src/prepare_lab_data.py` | Builds `data/lab/lab_normal.csv`, `lab_failures.csv`, `lab_test.csv` with the splits |
| `src/train_lab_model.py` | Trains, calibrates and evaluates a lab model; saves the naming baselines |
| `src/detect.py` | Detection and Task 8 alerts (`--model`, `--out-dir`; lab naming rules; outage fix) |
| `src/evaluate_lab_alerts.py` | Schema check, detection per run, naming accuracy |
| `schemas/dns_alert.schema.json` | Task 8 alert schema |
| `models/lab/` | Both lab models (`.joblib` and `.json` description) |
| `results/lab_without_memory_usage/` | Official model results: `summary.json`, `by_failure.csv`, `by_normal_mode.csv`, `test_scores.csv` |
| `results/lab/` | Same for the all-features variant |
| `results/lab_alerts/` | `alerts.json` and `detections.csv` for the lab test set |

In the `lab-data` worktree (outside this repository):

| Path | Content |
|---|---|
| `scripts/run_normal_session.py` | Collects normal sessions |
| `scripts/run_failure_session.py` | Collects failure sessions |
| `scripts/lab_overload.py` | CPU and memory load used for resource_overload |
| `scripts/label_failures.py` | Labels failure-run windows |
| `scripts/add_tunnel_records.sh` | Adds the TXT records used for tunneling |
| `scripts/run_full_collection.ps1` | Runs the overnight collection |
| `data/lab_normal/`, `data/lab_failures/` | Raw collected data |
