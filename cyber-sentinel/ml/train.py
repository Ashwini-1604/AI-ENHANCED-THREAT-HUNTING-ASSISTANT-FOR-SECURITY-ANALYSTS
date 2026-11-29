"""CLI: python ml/train.py [--quick] [--epochs N] [--version K]
Trains and writes models/vK (+ models/current.txt). --epochs 100 trains exactly 100 boosting rounds (no early stopping)."""
import sys, argparse
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).parent))
from pipeline import train_all

ROOT = Path(__file__).resolve().parent.parent
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--epochs", type=int, default=None, help="exact number of XGBoost training rounds (default: up to 200 with early stopping)")
    ap.add_argument("--version", type=int, default=1, help="model folder number -> models/v<version>")
    a = ap.parse_args()
    meta = train_all(pd.read_csv(ROOT / "data/train_1.csv"), pd.read_csv(ROOT / "data/test_1.csv"),
                     ROOT / f"models/v{a.version}", version=a.version, quick=a.quick, epochs=a.epochs)
    (ROOT / "models/current.txt").write_text(f"v{a.version}")
