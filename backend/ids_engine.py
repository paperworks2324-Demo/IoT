"""
IDS Engine – server-side machine learning for the
Secure and Efficient Software Defined Networking Framework for IoT Applications.

Real scikit-learn / XGBoost training with:
  * leakage-safe preprocessing (scaler fitted on the training split only)
  * Random Forest, XGBoost and a hybrid soft-voting ensemble
  * stratified k-fold cross-validation (mean ± SD)
  * test metrics: accuracy, macro/weighted precision-recall-F1, MCC, Cohen's kappa,
    per-class FPR, one-vs-rest ROC/AUC, log-loss, confusion matrix
  * statistical tests: McNemar (hybrid vs each model, test set) and paired t-test /
    Wilcoxon on cross-validation folds
  * permutation feature importance, training time and inference latency
"""
import io
import os
import platform
import time

import joblib
import numpy as np
import pandas as pd
import scipy
import sklearn
from scipy import stats
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (accuracy_score, cohen_kappa_score, confusion_matrix, f1_score, log_loss,
                             matthews_corrcoef, precision_recall_fscore_support, roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, MinMaxScaler

try:
    import xgboost
    from xgboost import XGBClassifier
    XGB_VERSION = xgboost.__version__
except ImportError:  # keeps the engine usable without xgboost
    from sklearn.ensemble import HistGradientBoostingClassifier
    XGBClassifier = None
    XGB_VERSION = None

ID_COLS = {"id", "who_ch", "time", "timestamp", "flow_id", "flowid", "src_ip", "dst_ip", "unnamed: 0"}
LABEL_HINTS = ("attack_type", "attack type", "label", "class", "category", "attack")


class HybridModel:
    """Soft-voting ensemble of already-fitted pipelines (picklable)."""

    def __init__(self, models, weights):
        self.models, self.weights = models, weights

    def predict_proba(self, X):
        return sum(w * m.predict_proba(X) for m, w in zip(self.models, self.weights))

    def predict(self, X):
        return self.predict_proba(X).argmax(axis=1)


def _xgb(rounds, lr, seed):
    if XGBClassifier is not None:
        return XGBClassifier(n_estimators=rounds, learning_rate=lr, max_depth=6, subsample=0.9, colsample_bytree=0.9,
                             tree_method="hist", eval_metric="mlogloss", random_state=seed, n_jobs=-1)
    return HistGradientBoostingClassifier(max_iter=rounds, learning_rate=lr, random_state=seed)


def _r(x, d=4):
    return None if x is None or (isinstance(x, float) and np.isnan(x)) else round(float(x), d)


class IDSEngine:
    def __init__(self, sample_path, model_dir):
        self.sample_path, self.model_dir = sample_path, model_dir
        os.makedirs(model_dir, exist_ok=True)
        self.df = self.label = self.source = None
        self.bundle = self.report = None
        path = os.path.join(model_dir, "hybrid_ids.joblib")
        if os.path.exists(path):
            try:
                self.bundle = joblib.load(path)
                self.report = self.bundle.get("report")
            except Exception:  # noqa: BLE001
                self.bundle = None

    # ------------------------------------------------------------------ info
    @staticmethod
    def versions():
        return {"python": platform.python_version(), "scikit_learn": sklearn.__version__, "xgboost": XGB_VERSION or "not installed (HistGradientBoosting fallback)",
                "pandas": pd.__version__, "numpy": np.__version__, "scipy": scipy.__version__, "cpu_count": os.cpu_count(), "platform": platform.platform()}

    # ------------------------------------------------------------------ data
    def load(self, csv_text=None, name="uploaded.csv"):
        if csv_text:
            df, self.source = pd.read_csv(io.StringIO(csv_text)), name
        else:
            df, self.source = pd.read_csv(self.sample_path), os.path.relpath(self.sample_path, os.path.dirname(os.path.dirname(self.sample_path)))
        df.columns = [str(c).strip() for c in df.columns]
        lab = next((c for c in df.columns if c.lower() in LABEL_HINTS), df.columns[-1])
        df[lab] = df[lab].astype(str).str.strip()
        self.df, self.label = df, lab
        return self.summary()

    def summary(self):
        if self.df is None:
            self.load()
        df = self.df
        return {"source": self.source, "rows": int(len(df)), "columns": int(df.shape[1]), "label": self.label,
                "class_counts": {k: int(v) for k, v in df[self.label].value_counts().sort_index().items()},
                "head": df.head(5).astype(str).values.tolist(), "header": list(df.columns)}

    def _prepare(self, per_class, seed):
        if self.df is None:
            self.load()
        df, lab, steps = self.df.copy(), self.label, []
        steps.append(f"Loaded {len(df):,} rows × {df.shape[1]} columns from {self.source}; label column '{lab}'")
        drop = [c for c in df.columns if c != lab and c.strip().lower() in ID_COLS]
        df = df.drop(columns=drop)
        steps.append(f"Removed identifier / leakage columns: {', '.join(drop) or 'none'}")
        feats = [c for c in df.columns if c != lab and pd.api.types.is_numeric_dtype(df[c])]
        nonnum = [c for c in df.columns if c != lab and c not in feats]
        if nonnum:
            steps.append(f"Dropped non-numeric columns: {', '.join(nonnum)}")
        n0 = len(df)
        df = df[feats + [lab]].replace([np.inf, -np.inf], np.nan).dropna()
        steps.append(f"Removed {n0 - len(df)} rows with missing / infinite values")
        n1 = len(df)
        df = df.drop_duplicates()
        steps.append(f"Removed {n1 - len(df)} duplicate rows")
        counts0 = df[lab].value_counts().to_dict()
        df = pd.concat([g.sample(min(len(g), per_class), random_state=seed) for _, g in df.groupby(lab)])
        steps.append(f"Class balancing: ≤ {per_class:,} rows per class ({len(df):,} kept; original {', '.join(f'{k}: {v:,}' for k, v in counts0.items())})")
        X = df[feats]
        keep = [c for c in feats if X[c].nunique() > 1]
        if len(keep) < len(feats):
            steps.append(f"Feature selection: removed zero-variance {', '.join(sorted(set(feats) - set(keep)))}")
        steps.append(f"{len(keep)} features used; Min-max scaling fitted on the training split only (no test leakage)")
        enc = LabelEncoder().fit(df[lab])
        classes = list(enc.classes_)
        if "Normal" in classes:  # put Normal first for readability
            order = ["Normal"] + [c for c in classes if c != "Normal"]
            mapping = {c: i for i, c in enumerate(order)}
            y = df[lab].map(mapping).values
            classes = order
        else:
            y = enc.transform(df[lab])
        return df[keep].values.astype(float), y, keep, classes, steps

    # ------------------------------------------------------------------ metrics
    @staticmethod
    def _metrics(y, proba, classes):
        proba = proba / proba.sum(axis=1, keepdims=True)
        pred = proba.argmax(axis=1)
        K = len(classes)
        cm = confusion_matrix(y, pred, labels=list(range(K)))
        p, r, f, s = precision_recall_fscore_support(y, pred, labels=list(range(K)), zero_division=0)
        fpr = [(cm[:, k].sum() - cm[k, k]) / max(1, cm.sum() - cm[k].sum()) for k in range(K)]
        roc, aucs = [], []
        for k in range(K):
            yk = (y == k).astype(int)
            fp, tp, _ = roc_curve(yk, proba[:, k])
            idx = np.unique(np.linspace(0, len(fp) - 1, min(len(fp), 120)).astype(int))
            auc = roc_auc_score(yk, proba[:, k]) if 0 < yk.sum() < len(yk) else float("nan")
            aucs.append(auc)
            roc.append({"auc": _r(auc), "fpr": [_r(v) for v in fp[idx]], "tpr": [_r(v) for v in tp[idx]]})
        pw = precision_recall_fscore_support(y, pred, average="weighted", zero_division=0)
        return {
            "accuracy": _r(accuracy_score(y, pred)), "macro_precision": _r(p.mean()), "macro_recall": _r(r.mean()), "macro_f1": _r(f.mean()),
            "weighted_precision": _r(pw[0]), "weighted_recall": _r(pw[1]), "weighted_f1": _r(pw[2]),
            "mcc": _r(matthews_corrcoef(y, pred)), "kappa": _r(cohen_kappa_score(y, pred)),
            "macro_fpr": _r(np.mean(fpr)), "macro_auc": _r(np.nanmean(aucs)), "log_loss": _r(log_loss(y, np.clip(proba, 1e-12, 1), labels=list(range(K)))),
            "confusion_matrix": cm.tolist(),
            "per_class": [{"class": classes[k], "precision": _r(p[k]), "recall": _r(r[k]), "f1": _r(f[k]), "fpr": _r(fpr[k]), "support": int(s[k]), "auc": _r(aucs[k])} for k in range(K)],
            "roc": roc,
        }

    @staticmethod
    def _mcnemar(y, a, b):
        """a, b = predictions of two models. Exact binomial test when discordant pairs < 25."""
        ca, cb = a == y, b == y
        n01, n10 = int(np.sum(ca & ~cb)), int(np.sum(~ca & cb))
        n = n01 + n10
        if n == 0:
            return {"b": n01, "c": n10, "statistic": 0.0, "p_value": 1.0, "method": "no discordant pairs"}
        if n < 25:
            p = stats.binomtest(min(n01, n10), n, 0.5).pvalue
            return {"b": n01, "c": n10, "statistic": None, "p_value": _r(p, 6), "method": "exact binomial"}
        chi = (abs(n01 - n10) - 1) ** 2 / n
        return {"b": n01, "c": n10, "statistic": _r(chi), "p_value": _r(stats.chi2.sf(chi, 1), 6), "method": "chi-square with continuity correction"}

    # ------------------------------------------------------------------ train
    def train(self, rf_trees=200, xgb_rounds=200, lr=0.2, rf_depth=None, test_size=0.2, cv_folds=5, per_class=20000, seed=42, w_rf=0.5):
        t_start = time.perf_counter()
        X, y, feats, classes, steps = self._prepare(per_class, seed)
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=test_size, stratify=y, random_state=seed)

        def make(kind):
            m = RandomForestClassifier(n_estimators=rf_trees, max_depth=rf_depth, n_jobs=-1, random_state=seed) if kind == "rf" else _xgb(xgb_rounds, lr, seed)
            return Pipeline([("scale", MinMaxScaler()), ("clf", m)])

        # ---- cross-validation on the training split
        cv = {"rf": {"accuracy": [], "macro_f1": []}, "xgb": {"accuracy": [], "macro_f1": []}, "hybrid": {"accuracy": [], "macro_f1": []}}
        skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=seed)
        for tr, va in skf.split(Xtr, ytr):
            mr, mx = make("rf").fit(Xtr[tr], ytr[tr]), make("xgb").fit(Xtr[tr], ytr[tr])
            pr, px = mr.predict_proba(Xtr[va]), mx.predict_proba(Xtr[va])
            for k, pp in (("rf", pr), ("xgb", px), ("hybrid", w_rf * pr + (1 - w_rf) * px)):
                pred = pp.argmax(axis=1)
                cv[k]["accuracy"].append(_r(accuracy_score(ytr[va], pred)))
                cv[k]["macro_f1"].append(_r(f1_score(ytr[va], pred, average="macro")))
        for k in cv:
            for m in ("accuracy", "macro_f1"):
                v = np.array(cv[k][m])
                cv[k][m + "_mean"], cv[k][m + "_sd"] = _r(v.mean()), _r(v.std(ddof=1))

        # ---- final models on the full training split
        t0 = time.perf_counter()
        rf = make("rf").fit(Xtr, ytr)
        t_rf = time.perf_counter() - t0
        t0 = time.perf_counter()
        xg = make("xgb").fit(Xtr, ytr)
        t_xgb = time.perf_counter() - t0
        for m in (rf, xg):  # single-threaded inference: lower per-request latency for the real-time API
            m.named_steps["clf"].set_params(n_jobs=1)
        hy = HybridModel([rf, xg], [w_rf, 1 - w_rf])
        probs = {"rf": rf.predict_proba(Xte), "xgb": xg.predict_proba(Xte), "hybrid": hy.predict_proba(Xte)}
        res = {k: self._metrics(yte, v, classes) for k, v in probs.items()}
        preds = {k: v.argmax(axis=1) for k, v in probs.items()}

        # ---- statistical tests
        tests = {
            "mcnemar_hybrid_vs_rf": self._mcnemar(yte, preds["hybrid"], preds["rf"]),
            "mcnemar_hybrid_vs_xgb": self._mcnemar(yte, preds["hybrid"], preds["xgb"]),
        }
        for other in ("rf", "xgb"):
            a, b = np.array(cv["hybrid"]["macro_f1"]), np.array(cv[other]["macro_f1"])
            t = stats.ttest_rel(a, b) if np.any(a != b) else None
            try:
                w = stats.wilcoxon(a, b).pvalue if np.any(a != b) else 1.0
            except ValueError:
                w = 1.0
            tests[f"cv_f1_hybrid_vs_{other}"] = {"mean_diff": _r((a - b).mean(), 5), "paired_t": _r(t.statistic) if t else 0.0,
                                                 "p_value_t": _r(t.pvalue, 6) if t else 1.0, "p_value_wilcoxon": _r(w, 6)}

        # ---- permutation importance (hybrid) on a test subset
        sub = np.random.RandomState(seed).choice(len(Xte), min(len(Xte), 1500), replace=False)

        pi = permutation_importance(rf, Xte[sub], yte[sub], scoring=lambda _e, Xp, yp: accuracy_score(yp, hy.predict(Xp)),
                                    n_repeats=5, random_state=seed, n_jobs=1)
        order = np.argsort(-pi.importances_mean)
        importance = [{"feature": feats[i], "mean": _r(pi.importances_mean[i], 5), "sd": _r(pi.importances_std[i], 5)} for i in order[:12]]

        # ---- latency
        t0 = time.perf_counter()
        hy.predict_proba(Xte)
        batch_ms = (time.perf_counter() - t0) * 1000 / len(Xte)
        t0 = time.perf_counter()
        for i in range(50):
            hy.predict_proba(Xte[i:i + 1])
        single_ms = (time.perf_counter() - t0) * 1000 / 50

        self.report = {
            "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "dataset": self.source, "classes": classes, "features": feats,
            "n_train": int(len(ytr)), "n_test": int(len(yte)), "preprocessing": steps,
            "params": {"rf_trees": rf_trees, "rf_depth": rf_depth, "xgb_rounds": xgb_rounds, "learning_rate": lr, "cv_folds": cv_folds, "test_size": test_size, "per_class": per_class, "seed": seed, "hybrid_weights": [w_rf, 1 - w_rf], "boosting_library": "xgboost " + XGB_VERSION if XGB_VERSION else "sklearn HistGradientBoosting"},
            "results": res, "cv": cv, "tests": tests, "importance": importance,
            "timing": {"train_rf_s": _r(t_rf, 3), "train_xgb_s": _r(t_xgb, 3), "total_s": _r(time.perf_counter() - t_start, 2), "infer_batch_ms_per_flow": _r(batch_ms, 5), "infer_single_ms": _r(single_ms, 4)},
            "versions": self.versions(),
        }
        self.bundle = {"model": hy, "features": feats, "classes": classes, "report": self.report}
        joblib.dump(self.bundle, os.path.join(self.model_dir, "hybrid_ids.joblib"))
        return self.report

    # ------------------------------------------------------------------ inference
    def predict(self, records):
        if not self.bundle:
            raise RuntimeError("No trained model – call /api/train first")
        feats, classes = self.bundle["features"], self.bundle["classes"]
        X = pd.DataFrame(records).reindex(columns=feats).fillna(0.0).astype(float).values
        t0 = time.perf_counter()
        P = self.bundle["model"].predict_proba(X)
        ms = (time.perf_counter() - t0) * 1000
        return {"classes": classes, "labels": [classes[i] for i in P.argmax(axis=1)], "proba": np.round(P, 5).tolist(), "latency_ms": _r(ms, 3), "latency_ms_per_flow": _r(ms / max(1, len(X)), 4)}
