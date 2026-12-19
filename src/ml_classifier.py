"""Real Scikit-learn phishing classifier with TF-IDF + forensic features, calibration, evaluation, and fallback."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.attachment_analyzer import build_attachment_findings
from src.config import DEFAULT_MODEL_META_PATH, DEFAULT_MODEL_PATH, ensure_runtime_dirs
from src.feature_extractor import FEATURE_HUMAN_LABELS, NUMERIC_FEATURE_NAMES, build_text_blob, extract_features
from src.header_analyzer import analyze_headers
from src.models_schema import EmailRecord
from src.url_analyzer import analyze_urls_and_content

MODEL_REGISTRY = {
    "Logistic Regression": lambda: LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
    "Random Forest": lambda: RandomForestClassifier(n_estimators=200, max_depth=12, class_weight="balanced", random_state=42),
    "Gradient Boosting": lambda: GradientBoostingClassifier(n_estimators=150, learning_rate=0.08, max_depth=3, random_state=42),
}


def _extract_row_for_record(rec: EmailRecord) -> Tuple[List[float], str]:
    header_findings, auth_summary, routing_hops = analyze_headers(rec)
    urls, url_findings, content_findings = analyze_urls_and_content(rec, enable_online_enrichment=False)
    att_findings = build_attachment_findings(rec)
    feat_dict = extract_features(
        rec, header_findings, url_findings, content_findings, att_findings, auth_summary, urls, routing_hops
    )
    num_vec = [float(feat_dict.get(name, 0.0)) for name in NUMERIC_FEATURE_NAMES]
    text_blob = build_text_blob(rec)
    return num_vec, text_blob


def _build_pipeline(algorithm_name: str) -> Pipeline:
    if algorithm_name not in MODEL_REGISTRY:
        raise ValueError(f"Unknown algorithm '{algorithm_name}'. Choose from: {list(MODEL_REGISTRY.keys())}")
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), list(range(len(NUMERIC_FEATURE_NAMES)))),
            ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), sublinear_tf=True, min_df=1), len(NUMERIC_FEATURE_NAMES)),
        ],
        remainder="drop",
    )
    return Pipeline([
        ("prep", preprocessor),
        ("clf", MODEL_REGISTRY[algorithm_name]()),
    ])


def _prepare_matrix(labeled_records: List[Tuple[EmailRecord, int]]) -> Tuple[np.ndarray, np.ndarray]:
    rows = []
    labels = []
    for rec, lbl in labeled_records:
        num_vec, text_blob = _extract_row_for_record(rec)
        rows.append(num_vec + [text_blob])
        labels.append(int(lbl))
    # Object array lets ColumnTransformer feed numeric slice to StandardScaler and last col to TfidfVectorizer
    X = np.empty((len(rows), len(NUMERIC_FEATURE_NAMES) + 1), dtype=object)
    for i, r in enumerate(rows):
        for j in range(len(NUMERIC_FEATURE_NAMES)):
            X[i, j] = float(r[j])
        X[i, len(NUMERIC_FEATURE_NAMES)] = str(r[len(NUMERIC_FEATURE_NAMES)])
    return X, np.array(labels, dtype=int)


def train_and_evaluate(
    labeled_records: List[Tuple[EmailRecord, int]],
    algorithm_name: str = "Random Forest",
    test_size: float = 0.25,
    dataset_label: str = "custom_dataset",
    is_synthetic: bool = False,
    calibrate: bool = True,
    save_model: bool = True,
    model_path: Path = DEFAULT_MODEL_PATH,
    meta_path: Path = DEFAULT_MODEL_META_PATH,
) -> Dict[str, Any]:
    """Train, optionally calibrate, evaluate on held-out split, and serialize model bundle."""
    ensure_runtime_dirs()
    if len(labeled_records) < 16:
        raise ValueError("Need at least 16 unique labeled emails (both classes) to train and evaluate safely.")

    X, y = _prepare_matrix(labeled_records)
    classes, counts = np.unique(y, return_counts=True)
    if len(classes) < 2 or min(counts) < 4:
        raise ValueError("Training data must include at least 4 examples of BOTH legitimate (0) and phishing (1) classes.")

    # Use numpy structured/object-safe splitting with pandas DataFrame for ColumnTransformer stability
    import pandas as pd

    col_names = list(NUMERIC_FEATURE_NAMES) + ["text_blob"]
    df_X = pd.DataFrame(X, columns=col_names)
    for c in NUMERIC_FEATURE_NAMES:
        df_X[c] = df_X[c].astype(float)
    df_X["text_blob"] = df_X["text_blob"].astype(str)

    # Use column names inside preprocessor
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), NUMERIC_FEATURE_NAMES),
            ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), sublinear_tf=True, min_df=1), "text_blob"),
        ],
        remainder="drop",
    )
    base_pipe = Pipeline([
        ("prep", preprocessor),
        ("clf", MODEL_REGISTRY[algorithm_name]()),
    ])

    X_train, X_test, y_train, y_test = train_test_split(
        df_X, y, test_size=test_size, random_state=42, stratify=y
    )

    # Probability calibration when enough training samples per class exist (avoids Platt compression on small datasets)
    min_train_class = int(min(np.bincount(y_train)))
    used_calibration = False
    if calibrate and min_train_class >= 100:
        cv_folds = min(5, max(3, min_train_class // 30))
        model = CalibratedClassifierCV(estimator=base_pipe, method="sigmoid", cv=cv_folds)
        model.fit(X_train, y_train)
        used_calibration = True
    else:
        model = base_pipe
        model.fit(X_train, y_train)

    # Fit a transparent reference pipeline on X_train for feature-importance/coefficient explanations
    explainer_pipe = base_pipe if not used_calibration else Pipeline([
        ("prep", ColumnTransformer(
            transformers=[
                ("num", StandardScaler(), NUMERIC_FEATURE_NAMES),
                ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), sublinear_tf=True, min_df=1), "text_blob"),
            ],
            remainder="drop",
        )),
        ("clf", MODEL_REGISTRY[algorithm_name]()),
    ]).fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
    roc_auc = None
    if len(np.unique(y_test)) == 2:
        roc_auc = round(float(roc_auc_score(y_test, y_proba)), 4)

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": roc_auc,
        "confusion_matrix": cm,
        "test_samples": int(len(y_test)),
        "train_samples": int(len(y_train)),
    }

    # Global numeric feature importances for explainability dashboard
    global_importances = _extract_global_numeric_importances(explainer_pipe)

    version = datetime.now(timezone.utc).strftime("v%Y%m%d-%H%M%S")
    metadata = {
        "model_version": version,
        "algorithm": algorithm_name,
        "calibrated": used_calibration,
        "dataset_label": dataset_label,
        "is_synthetic_dataset": is_synthetic,
        "trained_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "total_samples": int(len(y)),
        "legitimate_samples": int((y == 0).sum()),
        "phishing_samples": int((y == 1).sum()),
        "feature_names": NUMERIC_FEATURE_NAMES,
        "metrics": metrics,
        "top_numeric_features": global_importances[:12],
        "warning": (
            "Model trained on synthetic demonstration dataset. Do not cite these metrics as real-world detection accuracy."
            if is_synthetic
            else "Evaluate against independent held-out real-world corpora before production deployment."
        ),
    }

    if save_model:
        bundle = {
            "model": model,
            "explainer_pipe": explainer_pipe,
            "metadata": metadata,
            "feature_names": NUMERIC_FEATURE_NAMES,
        }
        joblib.dump(bundle, model_path)
        meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return metadata


def _extract_global_numeric_importances(pipe: Pipeline) -> List[Dict[str, Any]]:
    clf = pipe.named_steps["clf"]
    if hasattr(clf, "feature_importances_"):
        raw = np.abs(clf.feature_importances_[: len(NUMERIC_FEATURE_NAMES)])
    elif hasattr(clf, "coef_"):
        raw = np.abs(clf.coef_[0][: len(NUMERIC_FEATURE_NAMES)])
    else:
        return []
    pairs = [
        {"feature": name, "label": FEATURE_HUMAN_LABELS.get(name, name), "importance": round(float(val), 4)}
        for name, val in zip(NUMERIC_FEATURE_NAMES, raw)
    ]
    pairs.sort(key=lambda x: x["importance"], reverse=True)
    return pairs


class PhishingMLPredictor:
    """Loads serialized ML pipeline for inference and falls back transparently if unavailable."""

    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH):
        self.model_path = model_path
        self.bundle: Optional[Dict[str, Any]] = None
        self.load()

    def load(self) -> bool:
        if self.model_path.exists():
            try:
                loaded = joblib.load(self.model_path)
                if isinstance(loaded, dict) and "model" in loaded and "metadata" in loaded:
                    self.bundle = loaded
                    return True
            except Exception:
                self.bundle = None
        return False

    @property
    def is_available(self) -> bool:
        return self.bundle is not None

    @property
    def metadata(self) -> Dict[str, Any]:
        return self.bundle.get("metadata", {}) if self.bundle else {}

    def predict(self, features: Dict[str, float], text_blob: str) -> Dict[str, Any]:
        """Predict phishing probability and top contributing numeric forensic features."""
        if not self.is_available or self.bundle is None:
            return {
                "available": False,
                "probability": None,
                "prediction": "FALLBACK_ONLY",
                "model_name": "Rule-based fallback (no trained ML model loaded)",
                "contributors": [],
            }

        import pandas as pd

        row = {name: [float(features.get(name, 0.0))] for name in NUMERIC_FEATURE_NAMES}
        row["text_blob"] = [text_blob or ""]
        df = pd.DataFrame(row)

        model = self.bundle["model"]
        proba = float(model.predict_proba(df)[0][1])
        pred_label = "PHISHING" if proba >= 0.5 else "LEGITIMATE"
        contributors = self._explain_instance(df, features)

        return {
            "available": True,
            "probability": proba,
            "prediction": pred_label,
            "model_name": f"{self.metadata.get('algorithm', 'ML')} ({self.metadata.get('model_version', 'local')})",
            "is_synthetic_model": bool(self.metadata.get("is_synthetic_dataset", False)),
            "contributors": contributors,
        }

    def _explain_instance(self, df, features: Dict[str, float]) -> List[Dict[str, Any]]:
        if not self.bundle or "explainer_pipe" not in self.bundle:
            return []
        pipe: Pipeline = self.bundle["explainer_pipe"]
        clf = pipe.named_steps["clf"]
        scaler: StandardScaler = pipe.named_steps["prep"].named_transformers_["num"]
        X_scaled = scaler.transform(df[NUMERIC_FEATURE_NAMES])[0]

        contributions = []
        if hasattr(clf, "coef_"):
            weights = clf.coef_[0][: len(NUMERIC_FEATURE_NAMES)]
            for i, name in enumerate(NUMERIC_FEATURE_NAMES):
                contrib = float(weights[i] * X_scaled[i])
                if abs(contrib) > 0.05 and features.get(name, 0.0) != 0:
                    contributions.append({
                        "feature": name,
                        "label": FEATURE_HUMAN_LABELS.get(name, name),
                        "value": round(float(features.get(name, 0.0)), 2),
                        "contribution": round(contrib, 3),
                        "direction": "increases_risk" if contrib > 0 else "decreases_risk",
                    })
            contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        elif hasattr(clf, "feature_importances_"):
            imps = clf.feature_importances_[: len(NUMERIC_FEATURE_NAMES)]
            for i, name in enumerate(NUMERIC_FEATURE_NAMES):
                val = float(features.get(name, 0.0))
                if val > 0 and imps[i] > 0.005:
                    contributions.append({
                        "feature": name,
                        "label": FEATURE_HUMAN_LABELS.get(name, name),
                        "value": round(val, 2),
                        "contribution": round(float(imps[i] * (1.0 + min(abs(X_scaled[i]), 3.0) * 0.25)), 3),
                        "direction": "increases_risk",
                    })
            contributions.sort(key=lambda x: x["contribution"], reverse=True)

        return contributions[:8]
