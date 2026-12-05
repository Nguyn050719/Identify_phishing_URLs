"""Nạp các mô hình đã huấn luyện (models/) và dự đoán xác suất Phishing cho danh sách URL."""
import json
import os

import joblib
import numpy as np
import pandas as pd

from url_features import DEFAULT_THRESHOLD, FEATURE_COLUMNS

MODEL_ORDER = ["Random Forest", "XGBoost", "SVM", "Hybrid"]
DEFAULT_FILES = {"Random Forest": "random_forest.joblib", "XGBoost": "xgboost.joblib",
                 "SVM": "svm_tfidf.joblib", "Hybrid": "hybrid_xgboost.joblib"}


class PhishingPredictor:
    def __init__(self, models_dir="models"):
        self.models_dir = models_dir
        self.meta = {}
        meta_path = os.path.join(models_dir, "model_meta.json")
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as f:
                self.meta = json.load(f)
        self.hybrid_extra = self.meta.get("hybrid_extra_feature", "svm_tfidf_prob")
        self.models = {}
        self.load_warnings = []
        if self.meta.get('feature_columns', FEATURE_COLUMNS) != FEATURE_COLUMNS:
            self.load_warnings.append('Feature schema mismatch; load matching code and model bundle')
            self.main_model = None
            return
        for name, fname in self.meta.get("model_files", DEFAULT_FILES).items():
            path = os.path.join(models_dir, fname)
            if os.path.exists(path):
                try:
                    self.models[name] = joblib.load(path)
                except Exception as e:
                    print(f"Lỗi tải mô hình {name}: {e}")
        if "Hybrid" in self.models and "SVM" not in self.models:
            self.models.pop("Hybrid")
            self.load_warnings.append("Hybrid unavailable: missing SVM dependency")
        # Mô hình quyết định chính: Hybrid -> Random Forest -> mô hình bất kỳ còn lại
        self.main_model = next((m for m in [self.meta.get("main_model", "Hybrid"), "Hybrid", "Random Forest"]
                                + MODEL_ORDER if m in self.models), None)

    def threshold(self, name):
        return float(self.meta.get("thresholds", {}).get(name, DEFAULT_THRESHOLD))

    @property
    def main_threshold(self):
        return self.threshold(self.main_model) if self.main_model else DEFAULT_THRESHOLD

    def predict_proba(self, features_list):
        """features_list: list các dict trả về từ url_features.extract_features.

        Trả về dict {tên mô hình: np.ndarray xác suất phishing}.
        """
        X = pd.DataFrame(features_list)[FEATURE_COLUMNS]
        texts = [f.get("normalized_url", "") for f in features_list]
        probs = {}
        for name in ("Random Forest", "XGBoost"):
            if name in self.models:
                probs[name] = self.models[name].predict_proba(X)[:, 1]
        if "SVM" in self.models:
            probs["SVM"] = self.models["SVM"].predict_proba(texts)[:, 1]
            if "Hybrid" in self.models:
                probs["Hybrid"] = self.models["Hybrid"].predict_proba(
                    X.assign(**{self.hybrid_extra: probs["SVM"]}))[:, 1]
        return probs

    def main_proba(self, probs):
        if self.main_model in probs:
            return probs[self.main_model]
        raise RuntimeError("Selected model unavailable; refusing to mix probabilities and thresholds")
