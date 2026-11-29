"""Feedback-driven retraining. Trains a candidate model on train_1.csv + analyst-labelled feedback rows,
and deploys it only if macro-F1 on the hold-out test set is not worse than the current model (-0.02 tolerance).
CLI: python ml/retrain_feedback.py data/feedback.csv        (CSV = raw feature columns + Attack_Category)"""
import json, sys
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).parent))
from pipeline import train_all

ROOT = Path(__file__).resolve().parent.parent
TOLERANCE = 0.02


def retrain(feedback_csv, models_root=ROOT / "models", data_dir=ROOT / "data", log=print):
    models_root = Path(models_root)
    cur_file = models_root / "current.txt"
    cur = cur_file.read_text().strip() if cur_file.exists() else None
    cur_f1 = json.loads((models_root / cur / "meta.json").read_text())["metrics"]["macro_f1"] if cur else 0.0
    n = 1 + max([int(p.name[1:]) for p in models_root.glob("v*") if p.name[1:].isdigit()] or [0])
    fb = pd.read_csv(feedback_csv)
    meta = train_all(pd.read_csv(Path(data_dir) / "train_1.csv"), pd.read_csv(Path(data_dir) / "test_1.csv"),
                     models_root / f"v{n}", version=n, extra_train=fb, log=log)
    new_f1 = meta["metrics"]["macro_f1"]
    deployed = new_f1 >= cur_f1 - TOLERANCE
    if deployed:
        cur_file.write_text(f"v{n}")
    log(f"candidate v{n}: macro-F1 {new_f1:.4f} vs current {cur_f1:.4f} -> {'DEPLOYED' if deployed else 'REJECTED'}")
    return {"version": n, "deployed": deployed, "macro_f1": new_f1, "previous_macro_f1": cur_f1,
            "accuracy": meta["metrics"]["accuracy"], "feedback_rows": len(fb)}


if __name__ == "__main__":
    print(retrain(sys.argv[1]))
