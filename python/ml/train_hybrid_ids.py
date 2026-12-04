#!/usr/bin/env python3
"""
Hybrid Random Forest + XGBoost intrusion detection model (Figures 4.18 - 4.20) for the
Secure and Efficient Software Defined Networking Framework for IoT Applications.

Steps: load CSV -> clean -> balance -> encode -> normalise -> train RF and XGBoost ->
soft-voting hybrid -> classification report + confusion matrix -> save joblib bundle
used by python/controller/ids_controller.py.

Usage:
    python3 train_hybrid_ids.py                                   # sample dataset in ../../data
    python3 train_hybrid_ids.py --csv WSN-DS.csv --label "Attack type" --per-class 20000
"""
import argparse
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier, VotingClassifier  # noqa: E402
from sklearn.metrics import ConfusionMatrixDisplay, accuracy_score, classification_report, confusion_matrix, f1_score  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.preprocessing import LabelEncoder, MinMaxScaler  # noqa: E402

try:
    from xgboost import XGBClassifier
except ImportError:  # fallback keeps the pipeline runnable without xgboost
    from sklearn.ensemble import HistGradientBoostingClassifier as XGBClassifier
    print("! xgboost not installed - using sklearn HistGradientBoostingClassifier instead")

HERE = os.path.dirname(os.path.abspath(__file__))
DROP_COLS = {"id", "who_CH", "Time", " id", " who CH", " Time"}


def main(a):
    df = pd.read_csv(a.csv)
    df.columns = [c.strip() for c in df.columns]
    label = a.label.strip() if a.label else next((c for c in df.columns if c.lower() in ("attack_type", "attack type", "label", "class")), df.columns[-1])
    print(f"Loaded {df.shape} from {a.csv}; label column = {label}")
    print(df.head())

    # cleaning
    df = df.drop(columns=[c for c in df.columns if c in {d.strip() for d in DROP_COLS}], errors="ignore")
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    df[label] = df[label].astype(str).str.strip()
    # class balancing (dataset imbalance challenge)
    df = pd.concat([g.sample(min(len(g), a.per_class), random_state=42) for _, g in df.groupby(label)])
    print("Class counts after balancing:\n", df[label].value_counts())

    X = df.drop(columns=[label]).select_dtypes(include=[np.number])
    X = X.loc[:, X.nunique() > 1]                       # variance-based feature selection
    enc = LabelEncoder()
    y = enc.fit_transform(df[label])
    scaler = MinMaxScaler()
    Xs = scaler.fit_transform(X)
    Xtr, Xte, ytr, yte = train_test_split(Xs, y, test_size=a.test_size, stratify=y, random_state=42)

    rf = RandomForestClassifier(n_estimators=a.trees, max_depth=a.depth, n_jobs=-1, random_state=42)
    try:
        xgb = XGBClassifier(n_estimators=a.rounds, learning_rate=0.3, max_depth=4, tree_method="hist",
                            objective="multi:softprob", eval_metric="mlogloss", random_state=42)
    except TypeError:
        xgb = XGBClassifier(max_iter=a.rounds, learning_rate=0.3, max_depth=4, random_state=42)

    results = {}
    for name, m in [("Random Forest", rf), ("XGBoost", xgb)]:
        m.fit(Xtr, ytr)
        p = m.predict(Xte)
        results[name] = p
        print(f"\n{name} Results:\n" + classification_report(yte, p, target_names=enc.classes_, digits=2))
        print(f"Accuracy: {accuracy_score(yte, p):.4f}")

    hybrid = VotingClassifier([("rf", rf), ("xgb", xgb)], voting="soft", weights=[0.5, 0.5])
    hybrid.fit(Xtr, ytr)
    p = hybrid.predict(Xte)
    acc = accuracy_score(yte, p)
    print("\nHybrid RF + XGBoost Results:\n" + classification_report(yte, p, target_names=enc.classes_, digits=4))
    print(f"Accuracy: {acc:.4f}  Macro-F1: {f1_score(yte, p, average='macro'):.4f}")

    os.makedirs(a.out, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 6))
    ConfusionMatrixDisplay(confusion_matrix(yte, p), display_labels=enc.classes_).plot(ax=ax, cmap="coolwarm", colorbar=True)
    ax.set_title("Confusion Matrix - Hybrid RF + XGBoost")
    fig.tight_layout()
    fig.savefig(os.path.join(a.out, "confusion_matrix_hybrid.png"), dpi=200)

    imp = pd.Series(rf.feature_importances_, index=X.columns).sort_values(ascending=False)
    print("\nTop features:\n", imp.head(10))
    bundle = {"model": hybrid, "scaler": scaler, "features": list(X.columns), "classes": list(enc.classes_), "accuracy": round(acc, 4)}
    joblib.dump(bundle, os.path.join(a.out, "hybrid_ids.joblib"))
    print(f"\nSaved model bundle -> {os.path.join(a.out, 'hybrid_ids.joblib')}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=os.path.join(HERE, "..", "..", "data", "sdn_iot_traffic_sample.csv"))
    ap.add_argument("--label", default=None)
    ap.add_argument("--per-class", type=int, default=20000)
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--trees", type=int, default=100)
    ap.add_argument("--depth", type=int, default=None)
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--out", default=os.path.join(HERE, "models"))
    main(ap.parse_args())
