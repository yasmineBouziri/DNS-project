# Final Version: DNS Anomaly Detection

This folder is the final, self-contained version of the work. Earlier scripts,
experiments and results stay in the main project folder.

Model: Local Outlier Factor (35 neighbours, Manhattan distance), per-mode
relative query rate and latency, threshold at the 97.5th percentile of normal
calibration scores. Phase 7 (hybrid detector) was not carried out.

## Run

All commands work either **from the repository root** (`python final/src/...`) or **from inside `final/`** (`cd final && python src/...`).

Install dependencies inside a dedicated virtual environment (recommended) from the repository root:

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux / Git Bash: source .venv/bin/activate
pip install -r final/requirements.txt
```

### Validated environment & compatibility note

- **Validated environment:** `Python 3.12.10` with `numpy 2.5.5`, `pandas 3.1.1`, `scikit-learn 1.9.1`, `joblib 1.6.0` and `matplotlib 3.11.2`.
- **Saved models (`final/models/*.joblib` and `final/models/lab/*.joblib`):** serialized with `scikit-learn 1.9.1`.
- **Incompatible `scikit-learn` versions:** `final/requirements.txt` sets minimum compatible versions (`scikit-learn>=1.6`), so loading the pre-trained `.joblib` files with a different `scikit-learn` version may emit a compatibility warning or require retraining locally (`python final/src/train_lab_model.py --without memory_usage` and/or `python final/src/train_model.py`).

### Synthetic baseline

```bash
python final/src/train_model.py
python final/src/detect.py --input final/data/final_test_data.csv
python final/src/evaluate_model.py
python final/src/visualize.py
```

*(Equivalent from inside `final/`: `pip install -r requirements.txt`, then `python src/train_model.py`, `python src/detect.py --input data/final_test_data.csv`, `python src/evaluate_model.py`, `python src/visualize.py`.)*

## Result on the final synthetic test set

| Recall | Precision | F1 | False-positive rate |
|---:|---:|---:|---:|
| 98.9% (617 of 624) | 98.1% | 0.985 | 2.0% (12 of 600) |

All data is synthetic. A simple range rule performs almost as well (98.2% recall,
2.2% false positives). On real lab traffic, the synthetic model flags 100% of
normal windows, so a separate lab model was trained (below).

## Lab model (real lab data)

The same method was retrained on real data from the Vagrant lab, without
`memory_usage`. The assembled lab splits are already included in `final/data/lab/`.

1. **Raw data preparation (optional, external dependency):**
   `final/src/prepare_lab_data.py` reads raw captures from the external `../lab-data/data` worktree (outside this repository) to rebuild `final/data/lab/*.csv`. It is only needed if re-assembling raw sessions from `lab-data`.
2. **Training on the provided lab CSVs (from repo root):**
   ```bash
   python final/src/train_lab_model.py --without memory_usage
   ```
3. **Detection (lab test set or Task 6 dataset, e.g. `data/dns_dataset_ml_ready_v4.csv`):**
   ```bash
   python final/src/detect.py --model final/models/lab/dns_detector_lab_without_memory_usage.joblib --input final/data/lab/lab_test.csv --out-dir final/results/lab_alerts
   ```
4. **Evaluation:**
   ```bash
   python final/src/evaluate_lab_alerts.py
   ```

*(Equivalent from inside `final/`: `python src/prepare_lab_data.py`, `python src/train_lab_model.py --without memory_usage`, `python src/detect.py --model models/lab/dns_detector_lab_without_memory_usage.joblib --input data/lab/lab_test.csv --out-dir results/lab_alerts`, `python src/evaluate_lab_alerts.py`.)*

| Recall | Precision | False-alarm rate | Failure runs detected | Archived alerts (`results/lab_alerts/`) |
|---:|---:|---:|---:|---:|
| 86.5% | 93.6% | 1.97% | 20 of 21 | 400 (archived Dec 2 baseline) |

Only classic DNS with DNSSEC off is fully validated; DoH with DNSSEC on is
preliminary and the other modes are exploratory. Details, results and
limitations: [../docs/tache7/lab_adaptation.md](../docs/tache7/lab_adaptation.md).

## Web Console Integration (`/ml-detection` & `/pipeline`)

- The graphical console loads `final/models/lab/dns_detector_lab_without_memory_usage.joblib` **without retraining**, checks `scikit-learn` version parity (`1.9.1`), validates input CSV columns and missing values via `final/src/validate_data.py`, and executes `final/src/detect.py` into isolated output folders (never overwriting `final/results/lab_alerts/`).
- Live Prometheus + client scenario campaigns prepared via `scripts/prepare_ml_dataset.py` appear under `live:<campaign_id>` alongside the archived historical datasets.
