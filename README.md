# 🛡️ Cyber Sentinel — Threat Analyst Console

Hybrid ML threat detection with explainability, MITRE ATT&CK mapping, mitigation playbooks and a feedback-driven retraining loop. **100% free & open source — no paid APIs.**

## Run it (2 minutes)
```bash
./run.sh            # Windows: run.bat
```
backend
:: Windows
cd path\to\cyber-sentinel
.venv\Scripts\activate
cd backend
uvicorn app.main:app --port 8000

Open **http://localhost:8000** and sign in with **`admin` / `Admin@123`**. Change the password with the 🔑 button, or set `ADMIN_PASSWORD` before the first start. Analysts can self-register (disable with `ALLOW_REGISTRATION=false`).

A trained model (`models/v1`) is already included. Try **New scan → "Try built-in sample flows"**, or upload `data/test_1.csv`.

*Frontend development:* `cd frontend && npm install && npm run dev` (http://localhost:5173, proxies to the API). Rebuild the served UI with `npm run build`.

## Train once, then predict with the saved model
```bash
python ml/train.py [--epochs 100 --version 2]  # trains, saves the model to models/v1 and the output of EVERY step to models/v1/steps/
python ml/predict.py               # loads the saved model and scores data/test_1.csv -> output/test_1_predictions.csv
python ml/predict.py my_flows.csv  # same for any CSV of flows (add --keep-all to score every row, no de-duplication)
```
`models/v1/steps/README.txt` lists what each step file contains (cleaned data, split, preprocessed matrices, resampled data,
XGBoost probabilities, threshold curve, Isolation-Forest calibration, test metrics). `predict.py` does no training: it only loads
`preprocessor.joblib`, `xgb_model.json`, `iforest.joblib` and `meta.json`.

## Architecture → code
| Diagram layer | Implementation |
|---|---|
| 1. Ingestion & preprocessing | `ml/pipeline.py` (`Preprocessor`, `hybrid_resample`), with steps taken from your reference notebook; CSV upload in `backend/app/main.py` |
| 2. Multi-model engine | XGBoost (21-class) · Isolation Forest (trained on benign flows) · rule engine → hybrid vote → risk 0-100: `ml/detection.py` |
| 3. Threat context | SHAP (XGBoost TreeSHAP) · MITRE ATT&CK mapping · mitigation playbooks (`KB` in `detection.py`) |
| 4. Service & storage | FastAPI + JWT + REST (`backend/app`), SQLite by default or **MySQL** (`DATABASE_URL`), React dashboard (`frontend/`) |
| 5. Feedback retraining | Analyst labels → `ml/retrain_feedback.py` → candidate model → deployed only if macro-F1 does not regress → hot-reload, no restart |

## Free APIs used (no keys, no cost)
- **ip-api.com** — IP geolocation, ISP, proxy/hosting flags
- **Shodan InternetDB** — open ports, tags and known CVEs for an IP
- **NVD CVE API 2.0** — CVE details and CVSS scores
- **MITRE ATT&CK** — technique IDs and links (mapping is embedded, so it works offline)

Results are cached and rate-limit errors are shown clearly. All ML runs locally with open-source libraries.

## The Colab notebook
`ml/Cyber_Sentinel_Training_Colab.ipynb`: open in Google Colab → Runtime → Run all → upload the two CSVs. **Each model has its own cells**: shared data prep + preprocessing → **Model 1 XGBoost** (100 epochs, learning curves, threshold) → **Model 2 Isolation Forest** → **Model 3 Rule engine** → save → **test every model separately**, then the hybrid → results, SHAP → **test your own CSV** → save everything to Google Drive (`MyDrive/cyber-sentinel/`) and download `sentinel_models.zip` + `test_predictions.csv`. Unzip into `models/` (you get `models/v2/…` and `models/current.txt`).
Pickles are version-sensitive, so match the `scikit-learn` / `xgboost` versions printed in `versions.txt` (`pip install scikit-learn==X xgboost==Y`). To skip Colab, `python ml/train.py --epochs 100 --version 2` does the same locally (about 25 s).

## How to test data
| Way | How |
|---|---|
| **Web console** | `./run.sh` → open http://localhost:8000 → **New scan** → drop a CSV (or "Try built-in sample"); results appear in **Triage**. One flow by hand: **Live analyzer**. |
| **Command line** | `python ml/predict.py my_flows.csv` → `output/my_flows_predictions.csv` (add `--keep-all` to score every row). Prints accuracy if the file has `Attack_Category`. |
| **Colab** | Notebook section 12 "Test your OWN data" → upload a CSV → predictions are downloaded. |
| **Python** | `from detection import Detector; Detector('models/v2').analyze(df)` |
The CSV needs the 30 flow columns listed in `models/v2/meta.json -> raw_columns` (download the template from the New-scan page). `Attack_Category` is optional and only used to report accuracy.

## Analyst features
- **Overview**: KPIs, 14-day timeline, severity, top categories, ATT&CK tactic radar, engine agreement, "needs attention" list
- **New scan**: drag-and-drop CSV, template download, built-in sample, validation with clear errors, per-scan results, delete scans
- **Triage queue**: filters (verdict / severity / status / category / risk / scan / search), bulk status changes, CSV export, keyboard shortcuts (`j` `k` `i` `r` `Esc`). The incident drawer shows the **Verdict Trace** (3 engines → 1 vote), risk dial, kill-chain ribbon, SHAP bars, rule hits, a tick-off mitigation playbook, notes, status, and **feedback buttons** (confirm / false positive / reclassify)
- **Live analyzer**: score one flow by hand or from samples; results are saved to the queue
- **Threat intel**: IP lookup and CVE search
- **MITRE map**: 14-tactic matrix heat-mapped by your detections, with coverage gaps visible and a playbook per technique
- **Model lab**: engine comparison, per-class F1, confusion matrix, feature importance, rules, feedback progress, one-click retrain (admin) with live log, version history

## Robustness & security
JWT (8 h) on every route · PBKDF2-SHA256 (200k) hashing · password policy · login lock after 5 failures in 5 min · admin-only retrain · 25 MB / 20,000-row upload limits · schema validation with actionable errors · inf / NaN / duplicate handling · numeric validation on manual input · security headers · CORS allow-list · retrain candidates auto-rejected on quality regression · auto-logout on expired session · loading, empty and error states everywhere.
For real deployments set `SECRET_KEY` and `ADMIN_PASSWORD`, and put the app behind HTTPS.

## Honest performance notes (held-out test set)
Category accuracy ≈ 79 %, macro-F1 ≈ 0.71. Hybrid attack recall ≈ 94 % at ≈ 25 % false-positive rate. Benign traffic overlaps heavily with attacks in this merged dataset, so analyst feedback is genuinely valuable. Weak classes (Backdoors, OS Fingerprinting, Analysis) are visible in the Model lab. The Isolation Forest and rules are high-precision but low-recall by design.

## Layout
```
ml/        pipeline.py · detection.py · train.py · retrain_feedback.py · Colab notebook
backend/   app/{main,db,auth,engine}.py · requirements.txt
frontend/  React + Vite source (dist/ is pre-built and served by the API)
models/    v1/ (trained artifacts) · current.txt
data/      train_1.csv · test_1.csv (used for retraining)
```
