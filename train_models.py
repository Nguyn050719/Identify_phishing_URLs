"""Huấn luyện & đánh giá các mô hình phát hiện Phishing URL.

Quy trình (đã sửa các lỗi của phiên bản cũ):
  1. Chuẩn hóa URL (bỏ http(s)://), loại URL trùng lặp và URL có nhãn mâu thuẫn.
  2. Trích xuất 18 đặc trưng bằng url_features.extract_features (cùng code với GUI),
     chạy song song bằng Pool.map -> GIỮ NGUYÊN THỨ TỰ dòng (phiên bản cũ bị lệch dòng).
  3. Chia Train / Validation / Test theo TÊN MIỀN (GroupShuffleSplit): domain ở tập test
     không xuất hiện khi train -> đánh giá khả năng phát hiện trang phishing MỚI.
  4. Mô hình:
       - Random Forest, XGBoost        : trên 18 đặc trưng
       - SVM (LinearSVC + TF-IDF)       : trên n-gram ký tự & từ của chuỗi URL
       - Hybrid (XGBoost)               : 18 đặc trưng + xác suất của SVM (stacking out-of-fold)
  5. Ngưỡng phân loại của từng mô hình được chọn trên tập validation (tối đa F1).
"""
import os
import sys
import glob
import json
import time
import hashlib
import platform
import importlib.metadata
from datetime import datetime
from multiprocessing import Pool

import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import xgboost as xgb
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (accuracy_score, auc, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import GroupKFold, GroupShuffleSplit
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC
from svm_pipeline import WeightedSVMPipeline

from url_features import FEATURE_COLUMNS, extract_features, get_registered_domain, normalize_url

RANDOM_STATE = 42
RAW_PATH = os.path.join("data", "raw", "phishing_site_urls.csv")
PROCESSED_PATH = os.path.join("data", "processed", "features_extracted.csv")
VN_DIR = os.path.join("data", "raw", "vn")   # dữ liệu URL Việt Nam bổ sung (tùy chọn)
VN_SAMPLE_WEIGHT = 1.0  # > 1 để mô hình chú trọng hơn vào URL từ data/raw/vn/
MODELS_DIR = "models"
FIG_DIR = os.path.join("reports", "figures")
CSV_DIR = os.path.join("reports", "csv")
HYBRID_EXTRA = "svm_tfidf_prob"
MODEL_NAMES = ["Random Forest", "XGBoost", "SVM", "Hybrid"]


def _features_worker(url):
    feats = extract_features(url, auto_unshorten=False)
    return [feats[c] for c in FEATURE_COLUMNS] + [get_registered_domain(url)]


def build_svm_vectorizer():
    """TF-IDF n-gram ký tự (1-5) + n-gram từ (1-2) trên chuỗi URL."""
    return FeatureUnion([
        ("char", TfidfVectorizer(analyzer="char", ngram_range=(1, 5), max_features=300_000,
                                 min_df=3, sublinear_tf=True, dtype=np.float32)),
        ("word", TfidfVectorizer(token_pattern=r"[a-z0-9]+", ngram_range=(1, 2), max_features=200_000,
                                 min_df=2, sublinear_tf=True, dtype=np.float32)),
    ])


def build_svm_classifier(C, urls, y, groups):
    # Both calibration and outer OOF hold out entire domains. TF-IDF is
    # inside the estimator, so even inner calibration folds learn no IDF
    # or vocabulary from their held-out domains.
    splits = list(GroupKFold(n_splits=3).split(urls, y, groups))
    for a, b in splits:
        if len(np.unique(y[a])) != 2 or len(np.unique(y[b])) != 2:
            raise ValueError("Calibration fold needs both classes; revise group split")
    estimator = WeightedSVMPipeline([
        ("tfidf", build_svm_vectorizer()),
        ("svm", LinearSVC(C=C, class_weight="balanced", max_iter=5000,
                          random_state=RANDOM_STATE)),
    ])
    return CalibratedClassifierCV(estimator, cv=splits, method="sigmoid")


def clean_rows(raw):
    from urllib.parse import urlsplit
    raw = raw.copy()
    labels = raw["Label"].astype("string").str.strip().str.lower().map(_LABEL_MAP)
    if labels.isna().any():
        raise ValueError("Missing or unsupported labels; refusing implicit benign labels")
    raw["Label_encoded"] = labels.astype(int)
    raw["URL"] = raw["URL"].map(normalize_url)
    def valid(u):
        try:
            p = urlsplit('http://' + u)
            return bool(u and p.hostname and ('.' in p.hostname or ':' in p.hostname)
                        and not any(c.isspace() or ord(c) < 32 for c in u)
                        and p.port != 0)
        except ValueError:
            return False
    return raw[raw["URL"].map(valid)].copy()


def best_threshold(y, prob):
    grid = np.round(np.arange(0.05, 0.951, 0.01), 2)
    scores = [f1_score(y, (prob >= t).astype(int), zero_division=0) for t in grid]
    return float(grid[int(np.argmax(scores))])


def metrics(y, prob, thr):
    pred = (prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return {"Accuracy": accuracy_score(y, pred), "Precision": precision_score(y, pred),
            "Recall": recall_score(y, pred), "F1-Score": f1_score(y, pred),
            "ROC-AUC": roc_auc_score(y, prob), "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)}


_LABEL_MAP = {"bad": 1, "phishing": 1, "phish": 1, "malicious": 1, "1": 1,
              "good": 0, "benign": 0, "legitimate": 0, "safe": 0, "0": 0}


def load_vn_data():
    """Đọc mọi file CSV trong data/raw/vn/ (cột URL, Label; Label = good/bad, benign/phishing hoặc 0/1)."""
    files = sorted(glob.glob(os.path.join(VN_DIR, "*.csv")))
    if not files:
        print(f"    - Không có dữ liệu Việt Nam bổ sung ({VN_DIR}/*.csv)")
        return pd.DataFrame(columns=["URL", "Label", "origin"])
    frames = []
    for f in files:
        d = pd.read_csv(f)
        cols = {c.lower().strip(): c for c in d.columns}
        if "url" not in cols or "label" not in cols:
            raise ValueError(f"{f}: cần có cột 'URL' và 'Label' (hiện có: {list(d.columns)})")
        d = d[[cols["url"], cols["label"]]].rename(columns={cols["url"]: "URL", cols["label"]: "Label"})
        lab = d["Label"].astype(str).str.strip().str.lower().map(_LABEL_MAP)
        if lab.isna().any():
            bad = d.loc[lab.isna(), "Label"].unique()[:5]
            raise ValueError(f"{f}: nhãn không hợp lệ {list(bad)} (dùng good/bad, benign/phishing hoặc 0/1)")
        d["Label"] = np.where(lab == 1, "bad", "good")
        d["origin"] = "vn"
        frames.append(d)
        print(f"    - {os.path.basename(f)}: {len(d):,} URL (phishing {(lab == 1).mean():.1%})")
    return pd.concat(frames, ignore_index=True)


def load_and_prepare():
    print(f"[*] Đọc dữ liệu gốc {RAW_PATH} ...")
    raw = pd.read_csv(RAW_PATH)
    raw["origin"] = "kaggle"
    print(f"[*] Đọc dữ liệu Việt Nam bổ sung ({VN_DIR}) ...")
    # Dữ liệu VN đặt trước để khi trùng URL thì giữ nhãn nguồn gốc 'vn'
    raw = pd.concat([load_vn_data(), raw], ignore_index=True)
    n0 = len(raw)
    raw = clean_rows(raw)
    n_valid = len(raw)
    conflict = raw.groupby("URL")["Label_encoded"].transform("nunique") > 1
    n_conflict = raw.loc[conflict, "URL"].nunique()
    n_conflict_rows = int(conflict.sum())
    raw = raw[~conflict].drop_duplicates("URL").reset_index(drop=True)
    print(f"    - {n0:,} dòng -> {len(raw):,} URL duy nhất "
          f"(loại {n0 - len(raw):,} dòng trùng/mâu thuẫn, {n_conflict} URL mâu thuẫn nhãn)")
    print(f"    - Theo nguồn: {raw['origin'].value_counts().to_dict()}")

    print("[*] Trích xuất 18 đặc trưng (song song, giữ thứ tự) ...")
    t0 = time.time()
    with Pool(min(8, max(1, (os.cpu_count() or 2) - 2))) as pool:
        rows = pool.map(_features_worker, raw["URL"].tolist(), chunksize=2000)
    feats = pd.DataFrame(rows, columns=FEATURE_COLUMNS + ["reg_domain"])
    df = pd.concat([raw[["URL", "Label", "Label_encoded", "origin"]], feats], axis=1)
    df.attrs['cleaning_counts'] = {
        'raw_rows': n0, 'invalid_url_rows': n0 - n_valid,
        'conflicting_urls': int(n_conflict), 'conflicting_rows': n_conflict_rows,
        'duplicate_same_label_rows': n_valid - n_conflict_rows - len(df),
        'retained_rows': len(df),
    }
    print(f"    - Xong trong {time.time() - t0:.0f}s")

    # Kiểm tra căn chỉnh dòng: url_length phải bằng độ dài URL (đã unquote) của chính dòng đó
    import urllib.parse
    aligned = (df["URL"].map(lambda u: len(urllib.parse.unquote(u))) == df["url_length"]).mean()
    assert aligned > 0.999, f"Đặc trưng bị lệch dòng! (chỉ {aligned:.2%} khớp)"
    print(f"    - Kiểm tra căn chỉnh đặc trưng/URL: {aligned:.2%} khớp")
    # Recompute all 18 columns for a deterministic sample, including domain.
    for i in np.random.default_rng(RANDOM_STATE).choice(len(df), min(1000, len(df)), replace=False):
        expected = _features_worker(df.iloc[i]["URL"])
        assert np.allclose(df.iloc[i][FEATURE_COLUMNS].astype(float), expected[:-1])
        assert df.iloc[i]["reg_domain"] == expected[-1]

    return df


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sns.set_theme(style="whitegrid")
    for d in (MODELS_DIR, FIG_DIR, CSV_DIR, os.path.dirname(PROCESSED_PATH)):
        os.makedirs(d, exist_ok=True)

    df = load_and_prepare()
    y_all = df["Label_encoded"].values
    groups = df["reg_domain"].values

    # ---- Chia tập theo tên miền: 70% train / 10% val / 20% test ----
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=RANDOM_STATE)
    trval_idx, test_idx = next(gss.split(df, y_all, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.125, random_state=RANDOM_STATE)
    tr_rel, val_rel = next(gss2.split(trval_idx, y_all[trval_idx], groups[trval_idx]))
    train_idx, val_idx = trval_idx[tr_rel], trval_idx[val_rel]
    df["split"] = "train"
    df.loc[val_idx, "split"] = "val"
    df.loc[test_idx, "split"] = "test"
    sets = {name: set(groups[idx]) for name, idx in
            [("train", train_idx), ("val", val_idx), ("test", test_idx)]}
    overlap = {f"{a}_{b}": len(sets[a] & sets[b])
               for a, b in [("train", "val"), ("train", "test"), ("val", "test")]}
    assert not any(overlap.values()), overlap
    manifest = df[["URL", "reg_domain", "Label_encoded", "origin", "split"]].copy()
    manifest["url_sha256"] = manifest.pop("URL").map(lambda u: hashlib.sha256(u.encode()).hexdigest())
    manifest.to_csv(os.path.join(CSV_DIR, "split_manifest.csv.gz"), index=False, compression="gzip")
    audit = {"domain_overlap": overlap, "unique_urls": bool(df.URL.is_unique),
             "cleaning_counts": df.attrs['cleaning_counts'],
             "n_samples": len(df), "feature_schema": FEATURE_COLUMNS,
             "python": platform.python_version(),
             "versions": {n: importlib.metadata.version(n) for n in
                          ["numpy", "pandas", "scikit-learn", "xgboost", "tldextract"]},
             "source_sha256": {f: hashlib.sha256(open(f, "rb").read()).hexdigest()
                 for f in [RAW_PATH] + sorted(glob.glob(os.path.join(VN_DIR, "*.csv")))}}
    with open(os.path.join(CSV_DIR, "data_audit.json"), "w", encoding="utf-8") as f:
        json.dump(audit, f, ensure_ascii=False, indent=2)
    df.to_csv(PROCESSED_PATH, index=False)
    print(f"[✓] Đã lưu {PROCESSED_PATH}")
    for name, idx in [("Train", train_idx), ("Validation", val_idx), ("Test", test_idx)]:
        print(f"    - {name:10s}: {len(idx):,} mẫu | {len(set(groups[idx])):,} tên miền | phishing {y_all[idx].mean():.1%}")

    X = df[FEATURE_COLUMNS]
    urls = df["URL"].values
    y_tr, y_val, y_te = y_all[train_idx], y_all[val_idx], y_all[test_idx]
    ratio = (y_tr == 0).sum() / (y_tr == 1).sum()
    # Trọng số mẫu: URL từ data/raw/vn/ được nhân VN_SAMPLE_WEIGHT
    w_tr = np.where(df["origin"].values[train_idx] == "vn", VN_SAMPLE_WEIGHT, 1.0)
    # Tập con Việt Nam để báo cáo riêng: dữ liệu bổ sung hoặc tên miền .vn
    is_vn = ((df["origin"] == "vn") | df["reg_domain"].astype(str).str.endswith(".vn")).values
    prob_val, prob_te, times, models = {}, {}, {}, {}

    # ---- 1. Random Forest ----
    print("\n[*] Huấn luyện Random Forest (18 đặc trưng) ...")
    t0 = time.time()
    rf = RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_split=5, class_weight="balanced",
                                n_jobs=-1, random_state=RANDOM_STATE).fit(X.iloc[train_idx], y_tr, sample_weight=w_tr)
    times["Random Forest"] = time.time() - t0
    models["Random Forest"] = rf
    prob_val["Random Forest"] = rf.predict_proba(X.iloc[val_idx])[:, 1]
    prob_te["Random Forest"] = rf.predict_proba(X.iloc[test_idx])[:, 1]

    # ---- 2. XGBoost ----
    print("[*] Huấn luyện XGBoost (18 đặc trưng) ...")
    t0 = time.time()
    xg = xgb.XGBClassifier(n_estimators=1000, max_depth=10, learning_rate=0.05, subsample=0.8,
                           colsample_bytree=0.8, scale_pos_weight=ratio, eval_metric="logloss",
                           early_stopping_rounds=50, n_jobs=-1, random_state=RANDOM_STATE)
    xg.fit(X.iloc[train_idx], y_tr, sample_weight=w_tr, eval_set=[(X.iloc[val_idx], y_val)], verbose=False)
    times["XGBoost"] = time.time() - t0
    models["XGBoost"] = xg
    prob_val["XGBoost"] = xg.predict_proba(X.iloc[val_idx])[:, 1]
    prob_te["XGBoost"] = xg.predict_proba(X.iloc[test_idx])[:, 1]
    print(f"    - best_iteration = {xg.best_iteration}")

    # ---- 3. SVM trên TF-IDF ----
    print("[*] Vector hóa TF-IDF chuỗi URL ...")
    t0 = time.time()
    vec = build_svm_vectorizer()
    V_tr = vec.fit_transform(urls[train_idx])
    V_val = vec.transform(urls[val_idx])
    V_te = vec.transform(urls[test_idx])
    print(f"    - {V_tr.shape[1]:,} đặc trưng TF-IDF ({time.time() - t0:.0f}s)")

    print("[*] Chọn tham số C cho LinearSVC trên tập validation ...")
    best_C, best_auc = None, -1
    for C in (0.1, 0.3, 1.0):
        s = LinearSVC(C=C, class_weight="balanced", max_iter=5000, random_state=RANDOM_STATE).fit(V_tr, y_tr, sample_weight=w_tr)
        a = roc_auc_score(y_val, s.decision_function(V_val))
        print(f"    - C={C}: AUC(val)={a:.4f}")
        if a > best_auc:
            best_C, best_auc = C, a
    print(f"    -> chọn C={best_C}")

    print("[*] Huấn luyện SVM (LinearSVC + hiệu chỉnh xác suất) ...")
    t0 = time.time()
    svm_clf = build_svm_classifier(best_C, urls[train_idx], y_tr, groups[train_idx]).fit(urls[train_idx], y_tr, sample_weight=w_tr)
    times["SVM"] = time.time() - t0
    models["SVM"] = svm_clf
    prob_val["SVM"] = svm_clf.predict_proba(urls[val_idx])[:, 1]
    prob_te["SVM"] = svm_clf.predict_proba(urls[test_idx])[:, 1]

    # ---- 4. Hybrid: stacking 18 đặc trưng + xác suất SVM ----
    print("[*] Tạo xác suất SVM out-of-fold (GroupKFold theo tên miền) cho Hybrid ...")
    t0 = time.time()
    oof = np.zeros(len(train_idx), dtype=np.float32)
    for k, (a, b) in enumerate(GroupKFold(n_splits=4).split(V_tr, y_tr, groups[train_idx]), 1):
        oof[b] = build_svm_classifier(best_C, urls[train_idx][a], y_tr[a], groups[train_idx][a]).fit(urls[train_idx][a], y_tr[a], sample_weight=w_tr[a]).predict_proba(urls[train_idx][b])[:, 1]
        print(f"    - fold {k}/4 xong")
    H_tr = X.iloc[train_idx].assign(**{HYBRID_EXTRA: oof})
    H_val = X.iloc[val_idx].assign(**{HYBRID_EXTRA: prob_val["SVM"]})
    H_te = X.iloc[test_idx].assign(**{HYBRID_EXTRA: prob_te["SVM"]})
    print("[*] Huấn luyện Hybrid (XGBoost trên 18 đặc trưng + xác suất SVM) ...")
    hy = xgb.XGBClassifier(n_estimators=1000, max_depth=8, learning_rate=0.05, subsample=0.8,
                           colsample_bytree=0.8, scale_pos_weight=ratio, eval_metric="logloss",
                           early_stopping_rounds=50, n_jobs=-1, random_state=RANDOM_STATE)
    hy.fit(H_tr, y_tr, sample_weight=w_tr, eval_set=[(H_val, y_val)], verbose=False)
    times["Hybrid"] = time.time() - t0
    models["Hybrid"] = hy
    prob_val["Hybrid"] = hy.predict_proba(H_val)[:, 1]
    prob_te["Hybrid"] = hy.predict_proba(H_te)[:, 1]

    # ---- Ngưỡng & đánh giá ----
    thresholds = {m: best_threshold(y_val, prob_val[m]) for m in MODEL_NAMES}
    rows = []
    print("\n" + "=" * 96)
    print(f"KẾT QUẢ TRÊN TẬP TEST ({len(test_idx):,} URL, tên miền chưa từng thấy khi huấn luyện)")
    print("=" * 96)
    for m in MODEL_NAMES:
        r = metrics(y_te, prob_te[m], thresholds[m])
        rows.append({"Mô hình": m, "Ngưỡng": thresholds[m], **r, "Thời gian train (s)": round(times[m], 1)})
        print(f"{m:14s} thr={thresholds[m]:.2f} | Acc={r['Accuracy']:.2%} Prec={r['Precision']:.2%} "
              f"Rec={r['Recall']:.2%} F1={r['F1-Score']:.2%} AUC={r['ROC-AUC']:.2%} | "
              f"FP={r['FP']:,} FN={r['FN']:,}")
    res = pd.DataFrame(rows)
    res.to_csv(os.path.join(CSV_DIR, "model_results.csv"), index=False, encoding="utf-8-sig")
    print(f"[✓] Đã lưu {CSV_DIR}/model_results.csv")

    # ---- Kết quả riêng trên tập con Việt Nam ----
    vn_mask = is_vn[test_idx]
    vn_rows = []
    print(f"\n[*] Tập test Việt Nam (origin=vn hoặc tên miền .vn): {vn_mask.sum():,} URL, "
          f"phishing {y_te[vn_mask].sum():,}")
    if vn_mask.sum() >= 30 and 0 < y_te[vn_mask].sum() < vn_mask.sum():
        for m in MODEL_NAMES:
            r = metrics(y_te[vn_mask], prob_te[m][vn_mask], thresholds[m])
            vn_rows.append({"Mô hình": m, "Ngưỡng": thresholds[m], **r})
            print(f"{m:14s} Acc={r['Accuracy']:.2%} Prec={r['Precision']:.2%} Rec={r['Recall']:.2%} "
                  f"F1={r['F1-Score']:.2%} AUC={r['ROC-AUC']:.2%} | FP={r['FP']:,} FN={r['FN']:,}")
        pd.DataFrame(vn_rows).to_csv(os.path.join(CSV_DIR, "model_results_vn.csv"), index=False, encoding="utf-8-sig")
        print(f"[✓] Đã lưu {CSV_DIR}/model_results_vn.csv")
    else:
        print("    - Chưa đủ dữ liệu (cần >= 30 URL và có cả 2 nhãn) để đánh giá riêng. "
              f"Hãy thêm file CSV vào {VN_DIR}/")

    # ---- Lưu mô hình ----
    files = {"Random Forest": "random_forest.joblib", "XGBoost": "xgboost.joblib",
             "SVM": "svm_tfidf.joblib", "Hybrid": "hybrid_xgboost.joblib"}
    for m, f in files.items():
        joblib.dump(models[m], os.path.join(MODELS_DIR, f), compress=3)
    meta = {
        "pipeline_version": "2-fold-local-tfidf-group-calibration",
        "data_audit": audit,
        "trained_at": datetime.now().isoformat(timespec="seconds"),
        "feature_columns": FEATURE_COLUMNS,
        "hybrid_extra_feature": HYBRID_EXTRA,
        "model_files": files,
        "main_model": "Hybrid",
        "thresholds": thresholds,
        "svm_C": best_C,
        "split": "GroupShuffleSplit theo tên miền: 70% train / 10% validation / 20% test",
        "n_samples": {"total": int(len(df)), "train": int(len(train_idx)), "val": int(len(val_idx)), "test": int(len(test_idx)),
                      "vn_extra": int((df["origin"] == "vn").sum()), "test_vn": int(vn_mask.sum())},
        "vn_sample_weight": VN_SAMPLE_WEIGHT,
        "test_metrics": {r["Mô hình"]: {k: (round(float(v), 4) if isinstance(v, float) else v)
                                        for k, v in r.items() if k != "Mô hình"} for r in rows},
        "test_metrics_vn": {r["Mô hình"]: {k: (round(float(v), 4) if isinstance(v, float) else v)
                                           for k, v in r.items() if k != "Mô hình"} for r in vn_rows},
    }
    with open(os.path.join(MODELS_DIR, "model_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(f"[✓] Đã lưu 4 mô hình + model_meta.json vào {MODELS_DIR}/")

    # ---- Biểu đồ ----
    colors = {"Random Forest": "#2563eb", "XGBoost": "#f97316", "SVM": "#16a34a", "Hybrid": "#9333ea"}

    plt.figure(figsize=(7, 5))
    counts = df["Label_encoded"].map({0: "Benign (0)", 1: "Phishing (1)"}).value_counts()
    ax = sns.barplot(x=counts.index, y=counts.values, hue=counts.index, palette=["#16a34a", "#dc2626"], legend=False)
    for i, v in enumerate(counts.values):
        ax.text(i, v, f"{v:,}\n({v / counts.sum():.1%})", ha="center", va="bottom", fontweight="bold")
    plt.title("Phân bố nhãn (sau khi loại URL trùng lặp)", fontweight="bold")
    plt.ylabel("Số lượng URL")
    plt.ylim(0, counts.max() * 1.18)
    plt.tight_layout(); plt.savefig(os.path.join(FIG_DIR, "label_distribution.png"), dpi=200); plt.close()

    fig, axes = plt.subplots(1, 4, figsize=(22, 5))
    for ax, m, cmap in zip(axes, MODEL_NAMES, ["Blues", "Oranges", "Greens", "Purples"]):
        cm = confusion_matrix(y_te, (prob_te[m] >= thresholds[m]).astype(int))
        sns.heatmap(cm, annot=True, fmt=",d", cmap=cmap, ax=ax, cbar=False, annot_kws={"size": 13, "weight": "bold"})
        ax.set_title(f"{m} (ngưỡng {thresholds[m]:.2f})", fontweight="bold")
        ax.set_xlabel("Dự đoán (0: Benign, 1: Phishing)"); ax.set_ylabel("Thực tế")
    plt.tight_layout(); plt.savefig(os.path.join(FIG_DIR, "confusion_matrices.png"), dpi=200); plt.close()

    plt.figure(figsize=(9, 7))
    for m in MODEL_NAMES:
        fpr, tpr, _ = roc_curve(y_te, prob_te[m])
        plt.plot(fpr, tpr, color=colors[m], lw=2.2, label=f"{m} (AUC = {auc(fpr, tpr):.4f})")
    plt.plot([0, 1], [0, 1], "--", color="#94a3b8", label="Ngẫu nhiên")
    plt.xlabel("False Positive Rate"); plt.ylabel("True Positive Rate (Recall)")
    plt.title("Đường cong ROC trên tập test (tên miền mới)", fontweight="bold")
    plt.legend(loc="lower right"); plt.tight_layout()
    plt.savefig(os.path.join(FIG_DIR, "roc_curves_comparison.png"), dpi=200); plt.close()

    fig, axes = plt.subplots(1, 3, figsize=(22, 8))
    for ax, m, cols, c in [(axes[0], "Random Forest", FEATURE_COLUMNS, "#3b82f6"),
                           (axes[1], "XGBoost", FEATURE_COLUMNS, "#f97316"),
                           (axes[2], "Hybrid", FEATURE_COLUMNS + [HYBRID_EXTRA], "#9333ea")]:
        pd.Series(models[m].feature_importances_, index=cols).sort_values().plot(kind="barh", ax=ax, color=c, edgecolor="black")
        ax.set_title(f"Tầm quan trọng đặc trưng: {m}", fontweight="bold")
    plt.tight_layout(); plt.savefig(os.path.join(FIG_DIR, "feature_importance.png"), dpi=200); plt.close()

    plt.figure(figsize=(14, 11))
    corr = df[FEATURE_COLUMNS + ["Label_encoded"]].corr()
    sns.heatmap(corr, mask=np.triu(np.ones_like(corr, dtype=bool)), cmap=sns.diverging_palette(230, 20, as_cmap=True),
                vmin=-1, vmax=1, center=0, square=True, linewidths=.5, annot=True, fmt=".2f", cbar_kws={"shrink": .8})
    plt.title("Ma trận tương quan 18 đặc trưng", fontweight="bold", fontsize=14)
    plt.tight_layout(); plt.savefig(os.path.join(FIG_DIR, "feature_correlation_heatmap.png"), dpi=200); plt.close()

    mdf = res.set_index("Mô hình")[["Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC"]]
    ax = mdf.plot(kind="bar", figsize=(13, 6), colormap="viridis", edgecolor="black")
    for cont in ax.containers:
        ax.bar_label(cont, fmt="%.3f", fontsize=7, rotation=90, padding=2)
    plt.title("So sánh hiệu năng các mô hình trên tập test (tên miền mới)", fontweight="bold")
    plt.ylabel("Điểm (0 - 1)"); plt.ylim(0.4, 1.08); plt.xticks(rotation=0, fontweight="bold")
    plt.legend(loc="lower right", ncol=5, fontsize=9); plt.tight_layout()
    plt.savefig(os.path.join(FIG_DIR, "metrics_comparison.png"), dpi=200); plt.close()
    print(f"[✓] Đã lưu 6 biểu đồ vào {FIG_DIR}/")
    print("\n[OK] HOÀN TẤT!")


if __name__ == "__main__":
    main()
