"""Use the SAVED, already-trained model to produce output for a CSV of flows (no training happens here).

    python ml/predict.py                                  # scores data/test_1.csv with the current model
    python ml/predict.py data/test_1.csv --out out.csv    # any CSV with the flow columns
    python ml/predict.py new_flows.csv --keep-all         # score every row exactly as given (no de-duplication)

Writes <out> (default: output/<csvname>_predictions.csv) and prints accuracy / macro-F1 / hybrid recall + FPR when the CSV has an `Attack_Category` column.
By default the same cleaning as training is applied (inf -> NaN, duplicates and unlabeled rows dropped), so
the numbers are directly comparable with meta.json; --keep-all disables that."""
import argparse, json, sys
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from pipeline import TARGET, clean, compute_metrics, predictions_frame
from detection import Detector

ROOT = Path(__file__).resolve().parent.parent


def predict_file(csv_path, model_dir=None, out_csv=None, keep_all=False, log=print):
    models = ROOT / "models"
    model_dir = Path(model_dir) if model_dir else models / (models / "current.txt").read_text().strip()
    det = Detector(model_dir)                                    # loads preprocessor + XGBoost + IsolationForest from disk
    df = pd.read_csv(csv_path)
    if not keep_all:
        df = clean(df)
        if TARGET in df: df = df[df[TARGET].notna()].reset_index(drop=True)
    res = det.analyze(df)
    preds = predictions_frame(res, df)
    out_csv = Path(out_csv) if out_csv else Path("predictions.csv")
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    preds.to_csv(out_csv, index=False)
    log(f"model {model_dir.name} scored {len(df)} flows -> {out_csv}")
    log("verdicts: " + json.dumps(preds["verdict"].value_counts().to_dict()))
    metrics = None
    if TARGET in df and df[TARGET].notna().all():
        metrics = compute_metrics(df, res, det.classes)
        log(f"accuracy {metrics['accuracy']:.4f} | macro-F1 {metrics['macro_f1']:.4f} | "
            f"hybrid recall {metrics['hybrid']['recall']:.4f} FPR {metrics['hybrid']['fpr']:.4f}")
    return preds, metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=str(ROOT / "data/test_1.csv"))
    ap.add_argument("--model", help="model folder (default: the one in models/current.txt)")
    ap.add_argument("--out", help="output CSV path")
    ap.add_argument("--keep-all", action="store_true", help="score every row, skip cleaning/de-duplication")
    a = ap.parse_args()
    predict_file(a.csv, a.model, a.out or ROOT / "output" / f"{Path(a.csv).stem}_predictions.csv", a.keep_all)
