"""Preprocessing (from the reference notebook) + model training for Cyber Sentinel."""
import json, time, warnings
from pathlib import Path
import joblib, numpy as np, pandas as pd, xgboost as xgb
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest
from sklearn.feature_selection import SelectFromModel
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler

warnings.filterwarnings("ignore")
SEED = 42
LABEL_COLUMNS = ["Source_Dataset", "Original_Label", "Attack_Category", "Attack_Subtype", "Binary_Label"]
TARGET, BENIGN = "Attack_Category", "BENIGN"
CAT_COLS = ["protocol", "service"]
CAP_MULT = 4


def clean(df):
    """Notebook step: inf -> NaN, drop duplicate rows."""
    return df.replace([np.inf, -np.inf], np.nan).drop_duplicates().reset_index(drop=True)


class Preprocessor:
    """encode categoricals -> numeric -> train-median impute -> drop constants
    -> Extra-Trees selection (>= median importance) -> StandardScaler."""

    @staticmethod
    def _norm(s):
        return s.astype("object").where(s.notna(), "unknown").astype(str).str.replace(r"\.0$", "", regex=True)

    def _encode(self, df):
        X = df.reindex(columns=self.raw_columns).copy().replace([np.inf, -np.inf], np.nan)
        for c, m in self.cat_maps.items():
            X[c] = self._norm(X[c]).map(m).fillna(-1)
        return X.apply(pd.to_numeric, errors="coerce")

    def fit(self, df, y, n_estimators=300):
        self.raw_columns = [c for c in df.columns if c not in LABEL_COLUMNS]
        self.cat_maps = {c: {v: i for i, v in enumerate(sorted(self._norm(df[c]).unique()))}
                         for c in CAT_COLS if c in self.raw_columns}
        X = self._encode(df)
        self.median = X.median()
        X = X.fillna(self.median)
        self.kept = [c for c in X.columns if X[c].nunique() > 1]
        X = X[self.kept]
        et = ExtraTreesClassifier(n_estimators=n_estimators, class_weight="balanced_subsample",
                                  n_jobs=-1, random_state=SEED).fit(X, y)
        keep = SelectFromModel(et, threshold="median", prefit=True).get_support()
        self.selected = [c for c, k in zip(self.kept, keep) if k]
        imp = pd.Series(et.feature_importances_, index=self.kept).sort_values(ascending=False)
        self.importance = imp[self.selected].to_dict()
        self.scaler = StandardScaler().fit(X[self.selected])
        return self

    def frame(self, df):
        return self._encode(df).fillna(self.median)[self.selected]

    def transform(self, df):
        return self.scaler.transform(self.frame(df))


def hybrid_resample(X, y):
    """Notebook multi-class branch: SMOTE small classes up, under-sample very large ones (train only)."""
    counts = pd.Series(y).value_counts()
    k = int(max(1, min(5, counts.min() - 1)))
    target = int(max(counts.median(), 1000))
    up = {c: target for c, n in counts.items() if n < target}
    if up:
        X, y = SMOTE(sampling_strategy=up, k_neighbors=k, random_state=SEED).fit_resample(X, y)
    cap = target * CAP_MULT
    down = {c: cap for c, n in pd.Series(y).value_counts().items() if n > cap}
    if down:
        X, y = RandomUnderSampler(sampling_strategy=down, random_state=SEED).fit_resample(X, y)
    return X, y


def _jsonable(o):
    if isinstance(o, dict): return {str(k): _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)): return [_jsonable(v) for v in o]
    if isinstance(o, (np.floating, float)): return None if not np.isfinite(o) else float(o)
    if isinstance(o, np.integer): return int(o)
    if isinstance(o, np.bool_): return bool(o)
    if isinstance(o, np.ndarray): return _jsonable(o.tolist())
    return o


STEPS_README = """Output saved after every training step (models/<version>/steps/)
step1_*_cleaned.csv                inf->NaN, duplicates dropped, rows without a label dropped
step2_train_split / validation     80/20 stratified split of the training data (+ analyst feedback x3 on the train side)
step3_feature_selection.json       encoders, train medians, the 15 features kept by Extra-Trees, importances
step3_X_*_preprocessed.csv         the numeric, scaled matrices the models actually see
step4_X_train_resampled.csv        after SMOTE (small classes up) + under-sampling (huge classes down); step4_class_counts.json
step5_xgboost_validation_probs.csv XGBoost class probabilities on the validation split
step5_threshold_calibration.json   the Youden-J curve and the chosen threat threshold
step6_isolation_forest_...json     benign-score percentiles used to normalise the anomaly score
step6b_rule_thresholds.json        the rule engine's thresholds (99th percentile of benign traffic)
step7_meta_before_evaluation.json  everything the detector needs (classes, features, thresholds)
test_xgboost / test_isolation_forest / test_rule_engine .json   each model tested ALONE on the test set
step8_test_metrics.json            accuracy / macro-F1 / per-class / confusion matrix on the test set
../preprocessor.joblib ../xgb_model.json ../iforest.joblib ../meta.json   the trained model (used for prediction)
../test_predictions.csv            model output for every test row
"""


def predictions_frame(res, df):
    """One row per flow: the true label (if the input has one) + every output of the hybrid detector."""
    p = pd.DataFrame({
        "row": np.arange(len(df)),
        "true_category": df[TARGET].astype(str).values if TARGET in df else None,
        "predicted_category": [r["category"] for r in res],
        "verdict": [r["verdict"] for r in res],
        "risk": [r["risk"] for r in res],
        "severity": [r["severity"] for r in res],
        "confidence": [r["confidence"] for r in res],
        "threat_prob": [r["threat_prob"] for r in res],
        "anomaly": [r["anomaly"] for r in res],
        "vote_xgboost": [r["votes"]["xgboost"] for r in res],
        "vote_isolation_forest": [r["votes"]["isolation_forest"] for r in res],
        "vote_rules": [r["votes"]["rules"] for r in res],
        "rules_hit": [";".join(x["id"] for x in r["rules"]) for r in res],
        "top3": [" | ".join(f"{t['category']}:{t['p']}" for t in r["top"]) for r in res]})
    return p


def _binm(is_att, flag):
    """Attack-vs-benign metrics for a boolean `flag` (True = flagged as attack)."""
    return {"precision": precision_score(is_att, flag, zero_division=0),
            "recall": recall_score(is_att, flag, zero_division=0),
            "f1": f1_score(is_att, flag, zero_division=0),
            "fpr": float(flag[~is_att].mean()) if (~is_att).any() else 0.0}


def compute_metrics(test_df, res, classes):
    """Metrics of the hybrid detector's output `res` against the labels in test_df."""
    y_true = test_df[TARGET].astype(str).values
    y_pred = np.array([r["category"] for r in res])
    is_att = y_true != BENIGN
    binm = lambda flag: _binm(is_att, flag)

    cr = classification_report(y_true, y_pred, labels=classes, output_dict=True, zero_division=0)
    return {
        "test_rows": int(len(test_df)), "accuracy": accuracy_score(y_true, y_pred),
        "macro_f1": f1_score(y_true, y_pred, average="macro", zero_division=0),
        "weighted_f1": f1_score(y_true, y_pred, average="weighted", zero_division=0),
        "xgboost_binary": binm(np.array([r["votes"]["xgboost"] for r in res])),
        "isolation_forest": binm(np.array([r["anomaly"] >= 0.5 for r in res])),
        "rule_engine": binm(np.array([len(r["rules"]) > 0 for r in res])),
        "hybrid": binm(np.array([r["verdict"] != "benign" for r in res])),
        "per_class": {c: {k: cr[c][k] for k in ("precision", "recall", "f1-score", "support")} for c in classes if c in cr},
        "confusion": confusion_matrix(y_true, y_pred, labels=classes).tolist()}


class Run:
    """State of ONE training run, split into stages so every model can be trained and tested in its own notebook cell.
        r = Run('models/v2', version=2, epochs=100).prepare_data(train_df, test_df)
        r.fit_preprocessing(); r.resample()
        r.train_xgboost(); r.train_isolation_forest(); r.build_rule_engine()   # one model per cell
        r.save_model(); r.test_xgboost(); r.test_isolation_forest(); r.test_rule_engine(); r.test_hybrid(); r.finish()
    Every stage can also write its output to out_dir/steps/ (save_steps=True). Saving never touches the random
    generators, so results are identical however the stages are grouped (train_all() below runs them back to back)."""

    def __init__(self, out_dir, version=1, quick=False, epochs=None, save_steps=True, log=print):
        self.out = Path(out_dir); self.out.mkdir(parents=True, exist_ok=True)
        self.steps = self.out / "steps"; self.save_steps = save_steps
        if save_steps: self.steps.mkdir(exist_ok=True)
        self.version, self.quick, self.epochs, self.log = version, quick, epochs, log
        self.t0 = time.time(); self.det = None; self.res = None; self.metrics = None

    def save(self, name, obj):                                    # write one step output
        if not self.save_steps: return
        if isinstance(obj, pd.DataFrame): obj.to_csv(self.steps / name, index=False)
        else: (self.steps / name).write_text(json.dumps(_jsonable(obj), indent=2))

    # ------------------------------------------------------------------ data + preprocessing
    def prepare_data(self, train_df, test_df, extra_train=None):
        """Clean (inf->NaN, drop duplicates / unlabeled rows) and split train 80% / validation 20% (stratified)."""
        train_df, test_df = clean(train_df), clean(test_df)
        train_df = train_df[train_df[TARGET].notna()].reset_index(drop=True)
        test_df = test_df[test_df[TARGET].notna()].reset_index(drop=True)
        self.train_df, self.test_df, self.extra_train = train_df, test_df, extra_train
        self.save("step1_train_cleaned.csv", train_df); self.save("step1_test_cleaned.csv", test_df)
        self.classes = sorted(set(train_df[TARGET].astype(str)) | {BENIGN})
        self.cidx = {c: i for i, c in enumerate(self.classes)}
        tr_raw, val_raw = train_test_split(train_df, test_size=0.20, stratify=train_df[TARGET], random_state=SEED)
        if extra_train is not None and len(extra_train):          # analyst feedback: x3 weight, train side only
            tr_raw = pd.concat([tr_raw] + [extra_train] * 3, ignore_index=True)
        self.tr_raw, self.val_raw = tr_raw, val_raw
        self.save("step2_train_split.csv", tr_raw); self.save("step2_validation_split.csv", val_raw)
        self.y_tr = tr_raw[TARGET].astype(str).map(self.cidx).values
        self.y_val = val_raw[TARGET].astype(str).map(self.cidx).values
        self.log(f"[1/5] preprocessing  train={len(tr_raw)} val={len(val_raw)} test={len(test_df)} classes={len(self.classes)}")
        return self

    def fit_preprocessing(self):
        """Encode -> impute -> drop constants -> Extra-Trees feature selection -> scale (fitted on train only)."""
        pre = Preprocessor().fit(self.tr_raw, self.y_tr, n_estimators=60 if self.quick else 200)
        self.pre, self.Xtr, self.Xval = pre, pre.transform(self.tr_raw), pre.transform(self.val_raw)
        self.log(f"      selected {len(pre.selected)}/{len(pre.kept)} features")
        self.save("step3_feature_selection.json", {"kept_after_constant_drop": pre.kept, "selected": pre.selected,
                                                   "importance": pre.importance, "category_maps": pre.cat_maps,
                                                   "train_medians": pre.median.to_dict()})
        self.save("step3_X_train_preprocessed.csv", pd.DataFrame(self.Xtr, columns=pre.selected).assign(label=np.array(self.classes)[self.y_tr]))
        self.save("step3_X_validation_preprocessed.csv", pd.DataFrame(self.Xval, columns=pre.selected).assign(label=np.array(self.classes)[self.y_val]))
        return self

    def resample(self):
        """SMOTE small classes up, under-sample huge ones (training split only)."""
        self.Xres, self.yres = hybrid_resample(self.Xtr, self.y_tr)
        self.log(f"[2/5] resampled {len(self.Xtr)} -> {len(self.Xres)} rows")
        self.save("step4_X_train_resampled.csv", pd.DataFrame(self.Xres, columns=self.pre.selected).assign(label=np.array(self.classes)[self.yres]))
        self.save("step4_class_counts.json", {"before": pd.Series(np.array(self.classes)[self.y_tr]).value_counts().to_dict(),
                                              "after": pd.Series(np.array(self.classes)[self.yres]).value_counts().to_dict()})
        return self

    # ------------------------------------------------------------------ MODEL 1: XGBoost
    def train_xgboost(self):
        self.log("[3/5] training XGBoost ...")
        # epochs=N -> train exactly N boosting rounds (XGBoost's "epochs"), no early stopping.
        # epochs=None -> original behaviour: up to 200 rounds with early stopping (patience 20).
        epochs = self.epochs
        clf = xgb.XGBClassifier(objective="multi:softprob", n_estimators=epochs or (30 if self.quick else 200), learning_rate=0.15,
                                max_depth=6, subsample=0.9, colsample_bytree=0.9, tree_method="hist",
                                early_stopping_rounds=None if epochs else 20, eval_metric=["mlogloss", "merror"],
                                n_jobs=-1, random_state=SEED)
        clf.fit(self.Xres, self.yres, eval_set=[(self.Xres, self.yres), (self.Xval, self.y_val)], verbose=False)
        ev = clf.evals_result()                                  # per-epoch curves (train = resampled train, val = validation)
        self.curve = pd.DataFrame({
            "epoch": np.arange(1, len(ev["validation_0"]["mlogloss"]) + 1),
            "train_logloss": ev["validation_0"]["mlogloss"], "val_logloss": ev["validation_1"]["mlogloss"],
            "train_error": ev["validation_0"]["merror"], "val_error": ev["validation_1"]["merror"]})
        self.save("step5_training_curve.csv", self.curve)
        self.log(f"      trained {len(self.curve)} epochs | final val logloss {ev['validation_1']['mlogloss'][-1]:.4f}"
                 f" | val accuracy {1 - ev['validation_1']['merror'][-1]:.4f}")
        bi = self.cidx[BENIGN]
        pv = clf.predict_proba(self.Xval); tv = 1 - pv[:, bi]; att_v = self.y_val != bi
        grid = np.linspace(0.30, 0.97, 68)                      # threshold maximising TPR - FPR on validation
        youden = [(tv[att_v] >= g).mean() - (tv[~att_v] >= g).mean() for g in grid]
        self.threat_thr = float(grid[int(np.argmax(youden))])
        self.grid, self.youden, self.clf = grid, youden, clf
        self.log(f"      calibrated threat threshold = {self.threat_thr:.2f}")
        clf.save_model(str(self.out / "xgb_model.json"))        # saved right after training
        self.save("step5_xgboost_validation_probs.csv", pd.DataFrame(pv, columns=self.classes).assign(true=np.array(self.classes)[self.y_val]))
        self.save("step5_threshold_calibration.json", {"threat_threshold": self.threat_thr,
                  "epochs_trained": int(clf.get_booster().num_boosted_rounds()),
                  "best_iteration": int(getattr(clf, "best_iteration", clf.n_estimators - 1)),
                  "grid": grid.tolist(), "youden_J": youden})
        return self

    # ------------------------------------------------------------------ MODEL 2: Isolation Forest
    def train_isolation_forest(self):
        self.log("[4/5] training Isolation Forest on benign traffic ...")
        bi = self.cidx[BENIGN]
        ben_tr = self.Xtr[self.y_tr == bi]
        iso = IsolationForest(n_estimators=100 if self.quick else 200, contamination="auto", random_state=SEED, n_jobs=-1).fit(ben_tr)
        raw = -iso.score_samples(self.Xval[self.y_val == bi])
        lo, thr = float(np.percentile(raw, 50)), float(np.percentile(raw, 95))
        self.calib = {"lo": lo, "hi": 2 * thr - lo}             # normalised score 0.5 == benign p95
        self.iso = iso
        joblib.dump(iso, self.out / "iforest.joblib")           # saved right after training
        self.save("step6_isolation_forest_calibration.json", {**self.calib, "benign_p50": lo, "benign_p95": thr, "n_benign_train": int(len(ben_tr))})
        return self

    # ------------------------------------------------------------------ MODEL 3: rule engine (no training, data-driven thresholds)
    def build_rule_engine(self):
        from detection import rule_thresholds
        self.rule_thr = rule_thresholds(self.train_df[self.train_df[TARGET] == BENIGN])   # 99th percentile of benign traffic
        self.save("step6b_rule_thresholds.json", self.rule_thr)
        return self

    # ------------------------------------------------------------------ save everything the detector needs
    def save_model(self):
        n_fb = int(0 if self.extra_train is None else len(self.extra_train))
        self.meta = {"version": self.version, "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "classes": self.classes,
                     "benign_index": self.cidx[BENIGN], "raw_columns": self.pre.raw_columns, "selected_features": self.pre.selected,
                     "feature_importance": self.pre.importance, "iso_calibration": self.calib, "threat_threshold": self.threat_thr,
                     "rule_thresholds": self.rule_thr, "n_train": int(len(self.tr_raw)), "n_feedback": n_fb}
        joblib.dump(self.pre, self.out / "preprocessor.joblib")
        (self.out / "meta.json").write_text(json.dumps(_jsonable(self.meta)))
        self.save("step7_meta_before_evaluation.json", self.meta)
        return self

    # ------------------------------------------------------------------ testing: every model on the test set, from the SAVED files
    def _scored(self):
        if self.res is None:
            from detection import Detector
            self.log("[5/5] loading the SAVED model from disk and scoring the test set ...")
            self.det = Detector(self.out)                       # uses only the files saved above
            self.res = self.det.analyze(self.test_df)
            self.y_true = self.test_df[TARGET].astype(str).values; self.is_att = self.y_true != BENIGN
        return self.res

    def test_xgboost(self):
        """XGBoost alone: 21-class accuracy + attack-vs-benign at the calibrated threshold."""
        res = self._scored()
        P = self.det.clf.predict_proba(self.det.pre.transform(self.test_df))
        pred = np.array(self.classes)[P.argmax(1)]
        out = {"accuracy": accuracy_score(self.y_true, pred), "macro_f1": f1_score(self.y_true, pred, average="macro", zero_division=0),
               "binary": _binm(self.is_att, np.array([r["votes"]["xgboost"] for r in res]))}
        self.save("test_xgboost.json", out); return out

    def test_isolation_forest(self):
        """Isolation Forest alone: flags a flow when its normalised anomaly score is >= 0.5."""
        res = self._scored()
        out = {"binary": _binm(self.is_att, np.array([r["anomaly"] >= 0.5 for r in res]))}
        self.save("test_isolation_forest.json", out); return out

    def test_rule_engine(self):
        """Rule engine alone: overall + how often each rule fires and how often it is right."""
        res = self._scored(); per = {}
        for r in res:
            for h in r["rules"]: per.setdefault(h["id"], [0, 0])
        for r, att in zip(res, self.is_att):
            for h in r["rules"]: per[h["id"]][0] += 1; per[h["id"]][1] += int(att)
        out = {"binary": _binm(self.is_att, np.array([len(r["rules"]) > 0 for r in res])),
               "per_rule": {k: {"fired": v[0], "precision": (v[1] / v[0]) if v[0] else None} for k, v in sorted(per.items())}}
        self.save("test_rule_engine.json", out); return out

    def test_hybrid(self):
        """The three engines combined (vote -> verdict -> risk score) + full multi-class metrics."""
        res = self._scored()
        self.preds = predictions_frame(res, self.test_df)
        self.preds.to_csv(self.out / "test_predictions.csv", index=False)       # the model's output for every test row
        self.metrics = compute_metrics(self.test_df, res, self.classes)
        return self.metrics

    def finish(self):
        """Write the metrics into meta.json, the demo samples and the steps README; returns meta."""
        if self.metrics is None: self.test_hybrid()
        self.meta["metrics"] = {**self.metrics, "train_seconds": round(time.time() - self.t0, 1)}
        (self.out / "meta.json").write_text(json.dumps(_jsonable(self.meta)))
        self.save("step8_test_metrics.json", self.meta["metrics"])
        pick = pd.concat([g.sample(min(2, len(g)), random_state=SEED) for _, g in self.test_df.groupby(TARGET)])
        samples = [{"label": r[TARGET], "features": {c: (None if pd.isna(r[c]) else r[c]) for c in self.pre.raw_columns}}
                   for _, r in pick.iterrows()]
        (self.out / "samples.json").write_text(json.dumps(_jsonable(samples), default=str))
        if self.save_steps: (self.steps / "README.txt").write_text(STEPS_README)
        m = self.meta["metrics"]
        self.log(f"done in {m['train_seconds']}s | accuracy {m['accuracy']:.4f} | macro-F1 {m['macro_f1']:.4f} | "
                 f"hybrid recall {m['hybrid']['recall']:.4f} FPR {m['hybrid']['fpr']:.4f}")
        return self.meta


def train_all(train_df, test_df, out_dir, version=1, extra_train=None, quick=False, log=print, save_steps=True, epochs=None):
    """Train preprocessing + XGBoost + Isolation Forest + rule thresholds, save artifacts and metrics to out_dir.
    With save_steps=True the output of EVERY step is also written to out_dir/steps/ (see steps/README.txt).
    Same stages as Run, executed back to back (used by train.py and the feedback-retraining loop)."""
    r = Run(out_dir, version, quick, epochs, save_steps, log).prepare_data(train_df, test_df, extra_train)
    r.fit_preprocessing().resample().train_xgboost().train_isolation_forest().build_rule_engine().save_model()
    r.test_hybrid()
    return r.finish()
