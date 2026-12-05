"""Reproducible ML training and evaluation pipeline for email threat classification."""

import argparse
import csv
import json
from pathlib import Path
from typing import List, Tuple

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline

from ml_pipeline.dataset import SAMPLE_LABELED_EMAILS


def load_dataset(csv_path: str | None = None) -> Tuple[List[str], List[str]]:
    if csv_path:
        texts, labels = [], []
        with open(csv_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                if row.get("text") and row.get("label"):
                    texts.append(row["text"])
                    labels.append(row["label"])
        return texts, labels
    return [t for t, _ in SAMPLE_LABELED_EMAILS], [l for _, l in SAMPLE_LABELED_EMAILS]


def train_and_evaluate(output_dir: Path, csv_path: str | None = None) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    texts, labels = load_dataset(csv_path)

    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=5000, stop_words="english")),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
        ]
    )

    # Stratified cross-validation for honest evaluation metrics
    cv = StratifiedKFold(n_splits=min(5, min(labels.count(l) for l in set(labels))), shuffle=True, random_state=42)
    y_pred = cross_val_predict(pipeline, texts, labels, cv=cv)

    classes = sorted(list(set(labels)))
    report = classification_report(labels, y_pred, labels=classes, output_dict=True, zero_division=0)
    cm = confusion_matrix(labels, y_pred, labels=classes).tolist()

    # Fit final model on full dataset
    pipeline.fit(texts, labels)
    model_path = output_dir / "sklearn_phishing_pipeline.joblib"
    joblib.dump(pipeline, model_path)

    metrics = {
        "model_type": "TF-IDF + LogisticRegression",
        "dataset_size": len(texts),
        "classes": classes,
        "cv_folds": cv.n_splits,
        "classification_report": report,
        "confusion_matrix": cm,
        "note": "Metrics computed via stratified cross-validation. Do not claim production-level accuracy without a large-scale labeled corpus.",
    }
    metrics_path = output_dir / "metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main():
    parser = argparse.ArgumentParser(description="Train and evaluate email threat classifier.")
    parser.add_argument("--csv", type=str, default=None, help="Optional CSV path with 'text' and 'label' columns.")
    parser.add_argument("--out", type=str, default="./ml_models", help="Output directory for trained model and metrics.")
    args = parser.parse_args()

    metrics = train_and_evaluate(Path(args.out), args.csv)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
