"""Model manager: loads the current Detector, supports hot-reload after retraining."""
import sys, threading
from .db import ROOT

sys.path.insert(0, str(ROOT / "ml"))
from detection import Detector, kb_for, RULE_INFO, KB  # noqa: E402

MODELS = ROOT / "models"
_lock = threading.Lock()
_det = None
_ver = None


def current_version() -> str:
    f = MODELS / "current.txt"
    return f.read_text().strip() if f.exists() else "v1"


def get_detector() -> Detector:
    global _det, _ver
    with _lock:
        if _det is None:
            _ver = current_version()
            if not (MODELS / _ver / "meta.json").exists():
                raise RuntimeError("No trained model found. Run `python ml/train.py` or copy the Colab output into /models.")
            _det = Detector(MODELS / _ver)
        return _det


def version() -> str:
    get_detector()
    return _ver


def reload():
    global _det
    with _lock:
        _det = None
    return get_detector()
