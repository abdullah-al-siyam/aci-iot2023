import numpy as np
from sklearn.metrics import (f1_score, accuracy_score, matthews_corrcoef, recall_score,
                             roc_auc_score, confusion_matrix, balanced_accuracy_score)


def evaluate(y, proba, classes):
    pred = proba.argmax(1)
    k = len(classes)
    out = {
        "accuracy": accuracy_score(y, pred),
        "balanced_accuracy": balanced_accuracy_score(y, pred),
        "macro_f1": f1_score(y, pred, average="macro", labels=list(range(k)), zero_division=0),
        "weighted_f1": f1_score(y, pred, average="weighted", zero_division=0),
        "mcc": matthews_corrcoef(y, pred),
    }
    try:
        out["macro_auc_ovr"] = roc_auc_score(y, proba, multi_class="ovr", average="macro", labels=list(range(k))) if k > 2 \
            else roc_auc_score(y, proba[:, 1])
    except Exception:
        out["macro_auc_ovr"] = float("nan")
    rec = recall_score(y, pred, average=None, labels=list(range(k)), zero_division=0)
    out["per_class_recall"] = {c: float(r) for c, r in zip(classes, rec)}
    # binary view: benign (class 0) vs any attack
    yb, pb = (y != 0), (pred != 0)
    out["attack_detection_rate"] = float(pb[yb].mean()) if yb.any() else float("nan")
    out["false_positive_rate"] = float(pb[~yb].mean()) if (~yb).any() else float("nan")
    out["confusion"] = confusion_matrix(y, pred, labels=list(range(k))).tolist()
    return {k_: (float(v) if isinstance(v, (np.floating, float)) else v) for k_, v in out.items()}
