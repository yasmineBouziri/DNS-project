# DNS Anomaly Detection — Task 7

**Project:** Secure and Resilient DNS: From Classical DNS to DNSSEC and DoT/DoH in a Laboratory Environment

**Module:** Task 7 — Machine Learning-Based DNS Anomaly Detection

---

## 1. What Task 7 does

Task 7 reads DNS monitoring metrics from Task 6, one row per 15-second window.
It flags windows that look unlike normal traffic and sends a JSON alert for
each one to Task 8 (the AI agent).

```mermaid
flowchart TD
    A["Monitoring metrics (Task 6)"] --> B["Validation"]
    B --> C["Relative features per transport x DNSSEC mode"]
    C --> D["Local Outlier Factor score"]
    D --> E{"Score >= calibrated threshold?"}
    E -- yes --> F["Name and severity (rules)"]
    F --> G["JSON alert (Task 8 schema)"]
    E -- no --> H["Normal"]
```

The model decides **whether** to alert. Simple rules only give the alert a
**name** and a **severity**.

---

## 2. Repository layout

| Path | Content |
|---|---|
| `final/` | **The final version.** Model, scripts, data and results. Start here. |
| `final/src/` | Training, detection, evaluation and lab scripts |
| `final/models/` | `dns_detector.joblib` (synthetic) and `lab/` (real lab models) |
| `final/schemas/dns_alert.schema.json` | Task 8 alert schema |
| `docs/tache7/` | Full Task 7 documentation (see section 9) |

*(Earlier synthetic prototypes from phases 1–6 remain on the development branch and are not part of the `main` integration.)*

---

## 3. The detector

| Step | Detail |
|---|---|
| Features | 11 inputs: transport, dnssec, query rate, latency, error, SERVFAIL and NXDOMAIN rates, response size, unique-domain ratio, CPU, memory |
| Relative features | Query rate and latency divided by their normal median for the same transport × DNSSEC mode |
| Model | Local Outlier Factor: 35 neighbours, Manhattan distance, trained on normal traffic only |
| Threshold | 97.5th percentile of scores on held-out normal calibration data |

Isolation Forest, One-Class SVM and LOF were compared on synthetic data, and
LOF was chosen (see [synthetic_development.md](synthetic_development.md)).

There are two trained versions:

- **Synthetic model** (`final/models/dns_detector.joblib`). Developed and
  tested on generated data.
- **Lab model** (`final/models/lab/dns_detector_lab_without_memory_usage.joblib`).
  The same method retrained on real data from the project's Vagrant lab,
  without `memory_usage`, which follows VM state rather than DNS behaviour.
  It also fills an empty response size, which happens when no query was
  answered. **This is the model to use with the lab.**

---

## 4. Results

### Synthetic final test

624 attacks and 600 normal rows from the generator:

| Recall | Precision | F1 | False-positive rate |
|---:|---:|---:|---:|
| 98.9% | 98.1% | 0.985 | 2.0% |

A simple range rule did almost as well (98.2% recall, 2.2% false positives).
On real lab traffic this model flags **every** normal window, so it cannot be
used in the lab.

### Real lab test

1150 windows of 15 s: 289 failure windows from 21 failure runs, and 861 normal
windows.

| Recall | Precision | False-alarm rate | Accuracy | ROC-AUC | Failure runs detected |
|---:|---:|---:|---:|---:|---:|
| 92.4% | 66.7% | 15.4% | 86.5% | 0.967 | 21 of 21 |

- 19 of 21 runs alert in the first window (under 15 s); the other 2 alert
  15 s later.
- Weakest scenarios:
  - mild authoritative-down (40% packet loss): 4 of 15 windows
  - mild resource overload: 10 of 15 windows
- False alarms are concentrated on classic DNS with DNSSEC off. The
  calibration session was quieter than later traffic, so the threshold is too
  low for it.
- How far each mode is tested:

  | Mode | Status |
  |---|---|
  | classic DNS, DNSSEC off | validated |
  | DoH, DNSSEC on | preliminary |
  | the other four modes | exploratory: false alarms only, no failures tested |

Details: [lab_adaptation.md](lab_adaptation.md).

---

## 5. Run

All commands work either **from the repository root** or **from inside `final/`**:

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux: source .venv/bin/activate
pip install -r final/requirements.txt
```

### Synthetic model (from repository root)

```bash
python final/src/train_model.py
python final/src/detect.py --input final/data/final_test_data.csv
python final/src/evaluate_model.py
```

### Lab model (4 separate stages, from repository root)

1. **Raw data preparation (optional — external dependency):**
   `final/src/prepare_lab_data.py` reads the external `../lab-data/data` worktree (outside this repository) to rebuild `final/data/lab/*.csv`. Skip this step when training directly from the CSVs already provided in `final/data/lab/`.
   ```bash
   python final/src/prepare_lab_data.py
   ```
2. **Training on the provided lab CSVs (`final/data/lab/lab_normal.csv` + `lab_failures.csv`):**
   ```bash
   python final/src/train_lab_model.py --without memory_usage
   ```
3. **Detection (on `final/data/lab/lab_test.csv` or any Task 6 CSV passed via `--input`):**
   ```bash
   python final/src/detect.py --model final/models/lab/dns_detector_lab_without_memory_usage.joblib --input final/data/lab/lab_test.csv --out-dir final/results/lab_alerts
   ```
4. **Evaluation (`final/results/lab_alerts/`):**
   ```bash
   python final/src/evaluate_lab_alerts.py
   ```

*(From inside `final/`, replace `final/src/`, `final/models/`, `final/data/`, `final/results/` with `src/`, `models/`, `data/`, `results/`.)*

To score new Task 6 data (e.g. `data/dns_dataset_ml_ready_v4.csv`), pass its CSV with `--input` (and a dedicated `--out-dir` if you want to keep `final/results/lab_alerts/` intact).

---

## 6. Input from Task 6

One row per window, with these columns:

`timestamp, transport, dnssec, query_rate, avg_latency, error_rate,
servfail_rate, nxdomain_rate, avg_response_size, unique_domain_ratio,
cpu_usage, memory_usage`

- **Confirmed on the real lab.** Task 6's `prepare_ml_dataset.py` produces this
  format from Prometheus and client measurements.
- **Empty values.** Every column must be filled, except `avg_response_size`
  with the lab model.

---

## 7. Alerts for Task 8

Alerts follow `final/schemas/dns_alert.schema.json`. Example from the lab test
(a flood; feature values rounded here):

```json
{
  "alert_id": "ALR-20261202-0102",
  "timestamp": "2026-12-02T01:36:23Z",
  "anomaly_type": "flood",
  "severity": "medium",
  "score": 1.0,
  "source_ip": "unknown",
  "target": "resolver (10.10.10.20)",
  "transport": "classic",
  "features": { "qps": 50.21, "nxdomain_rate": 69.72 }
}
```

- **`anomaly_type`** is one of the five values the schema allows. Scenarios the
  schema has no name for (latency, overload, DNSSEC failure, authoritative
  down, traffic spike) are sent as `unknown`.
- **`detections.csv`** keeps a more detailed name in `anomaly_detail`.
- **`score`** is 0.5 at the threshold and closer to 1 the more unusual the
  window is. It is not a probability.
- **`source_ip`** is always `unknown`: the data is per window, not per client.
- **`features`** contains only `qps` and `nxdomain_rate`; the other optional
  fields are not measured.
- **Lab test:** 400 of 400 alerts are valid. The flood/tunneling name is right
  for 60 of 72 caught windows. DoH floods with DNSSEC on are named
  `tunneling`, because DNSSEC makes NXDOMAIN answers large.

---

## 8. Limitations

- **The lab data is small.** It comes from one lab over two days, and
  resource metrics depend on VM state.
- **15% false alarms on real normal traffic.** The fix is more normal
  calibration data, not a threshold picked from the test results.
- **Only some modes are tested.** DoH with DNSSEC on is preliminary, and the
  other non-default modes are exploratory.
- **Some scenarios were not covered:** no real total outage, no amplification,
  no per-client source IP.
- **The variant was chosen after seeing test results.** The lab test results
  had already been seen when the final lab variant was confirmed.
- **ML barely beats a simple rule on synthetic data.** It has not been
  compared with rules on lab data.

---

## 9. Documentation

| Document | Content |
|---|---|
| [lab_adaptation.md](lab_adaptation.md) | The lab work: setup, what was collected and how, splits, model, results, false-alarm analysis, alerts, audit, reproduction |
| [synthetic_development.md](synthetic_development.md) | Phases 1-6 on synthetic data: dataset, Isolation Forest baseline, model comparison, features, tuning, final synthetic test |
| [final/README.md](../../final/README.md) | Short guide to the final folder |
