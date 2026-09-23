import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, roc_curve, auc
)
import xgboost as xgb

sys.stdout.reconfigure(encoding='utf-8')
sns.set_theme(style="whitegrid")
plt.rcParams['font.sans-serif'] = 'DejaVu Sans'

FEATURE_COLUMNS = [
    'url_length',
    'host_path_length',
    'subdomain_count',
    'subdomain_abuse',
    'has_ip',
    'abnormal_double_slash',
    'has_at_symbol',
    'is_shortened',
    'has_security_keywords',
    'security_keyword_count',
    'targets_brand',
    'is_official_domain',
    'count_dots',
    'count_hyphens',
    'count_digits',
    'shannon_entropy',
    'brand_min_distance',
    'digit_letter_ratio'
]

data_path = os.path.join("data", "processed", "features_extracted.csv")
print(f"[*] Đang tải dữ liệu từ {data_path}...")
df = pd.read_csv(data_path)
print(f"[*] Kích thước dữ liệu: {df.shape}")

X = df[FEATURE_COLUMNS]
y = df['Label_encoded']

print("[*] Phân bố nhãn:")
print(f"    - Benign (0): {(y == 0).sum():,} mẫu ({(y == 0).mean()*100:.2f}%)")
print(f"    - Phishing (1): {(y == 1).sum():,} mẫu ({(y == 1).mean()*100:.2f}%)")
ratio = (y == 0).sum() / (y == 1).sum()
print(f"    - Tỷ lệ mất cân bằng (Benign / Phishing): {ratio:.2f}")

print("[*] Chia tập Train / Test (80 / 20) với stratify...")
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"    - Train set: {len(X_train):,} mẫu")
print(f"    - Test set : {len(X_test):,} mẫu")

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

models_dir = "models"
os.makedirs(models_dir, exist_ok=True)
joblib.dump(scaler, os.path.join(models_dir, "scaler.joblib"))
print("[✓] Đã lưu StandardScaler vào models/scaler.joblib")

models = {
    "Random Forest": RandomForestClassifier(
        n_estimators=100, max_depth=20, min_samples_split=5,
        class_weight='balanced', n_jobs=-1, random_state=42
    ),
    "XGBoost": xgb.XGBClassifier(
        n_estimators=100, max_depth=10, learning_rate=0.1,
        scale_pos_weight=round(ratio, 2), n_jobs=-1, random_state=42,
        eval_metric='logloss'
    ),
    "Support Vector Machine (SVM)": CalibratedClassifierCV(
        SGDClassifier(
            loss='hinge', penalty='l2', max_iter=1000,
            random_state=42, class_weight='balanced', n_jobs=-1
        )
    )
}

results = []
models_eval = {}

print("\n" + "="*80)
print("BẮT ĐẦU HUẤN LUYỆN VÀ ĐÁNH GIÁ 3 MÔ HÌNH HỌC MÁY (18 ĐẶC TRƯNG + CLASS WEIGHTS)")
print("="*80)

for name, model in models.items():
    print(f"\n[*] Đang huấn luyện {name}...")
    t0 = time.time()
    if "SVM" in name:
        model.fit(X_train_scaled, y_train)
        y_pred = model.predict(X_test_scaled)
        y_prob = model.predict_proba(X_test_scaled)[:, 1]
    else:
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)[:, 1]
    t_elapsed = time.time() - t0

    models_eval[name] = {'y_pred': y_pred, 'y_prob': y_prob}
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc_val = roc_auc_score(y_test, y_prob)

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    save_filename = name.lower().replace(" ", "_").replace("(", "").replace(")", "") + ".joblib"
    joblib.dump(model, os.path.join(models_dir, save_filename))

    print(f"[✓] {name} hoàn thành trong {t_elapsed:.2f}s:")
    print(f"    - Accuracy : {acc*100:.2f}%")
    print(f"    - Precision: {prec*100:.2f}%")
    print(f"    - Recall   : {rec*100:.2f}%")
    print(f"    - F1-Score : {f1*100:.2f}%")
    print(f"    - ROC-AUC  : {auc_val*100:.2f}%")
    print(f"    - Confusion Matrix: TN={tn:,}, FP={fp:,}, FN={fn:,}, TP={tp:,}")
    print(f"    - Đã lưu mô hình: models/{save_filename}")

    results.append({
        "Mô hình": name,
        "Accuracy": f"{acc*100:.2f}%",
        "Precision": f"{prec*100:.2f}%",
        "Recall": f"{rec*100:.2f}%",
        "F1-Score": f"{f1*100:.2f}%",
        "ROC-AUC": f"{auc_val*100:.2f}%",
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "TP": tp,
        "Thời gian (s)": f"{t_elapsed:.2f}"
    })

results_df = pd.DataFrame(results)
print("\n" + "="*80)
print("BẢNG TỔNG HỢP KẾT QUẢ ĐÁNH GIÁ TRÊN 109,870 MẪU TEST")
print("="*80)
print(results_df.to_string(index=False))

# Xuất báo cáo đồ thị vào reports/figures/
figures_dir = os.path.join("reports", "figures")
os.makedirs(figures_dir, exist_ok=True)

# 1. Confusion Matrices
fig, axes = plt.subplots(1, 3, figsize=(18, 5))
cm_colors = ['Blues', 'Oranges', 'Greens']
for idx, (name, eval_data) in enumerate(models_eval.items()):
    cm = confusion_matrix(y_test, eval_data['y_pred'])
    sns.heatmap(cm, annot=True, fmt=',d', cmap=cm_colors[idx], ax=axes[idx], cbar=False,
                annot_kws={"size": 14, "weight": "bold"})
    axes[idx].set_title(f"Confusion Matrix: {name}", fontsize=13, fontweight='bold')
    axes[idx].set_xlabel("Predicted Label (0: Benign, 1: Phishing)", fontsize=11)
    axes[idx].set_ylabel("True Label", fontsize=11)
plt.tight_layout()
plt.savefig(os.path.join(figures_dir, 'confusion_matrices.png'), dpi=300)
plt.close()
print("[✓] Đã lưu reports/figures/confusion_matrices.png")

# 2. ROC Curves Comparison
plt.figure(figsize=(9, 7))
colors_dict = {'Random Forest': '#2563eb', 'XGBoost': '#f97316', 'Support Vector Machine (SVM)': '#16a34a'}
for name, eval_data in models_eval.items():
    fpr, tpr, _ = roc_curve(y_test, eval_data['y_prob'])
    roc_auc = auc(fpr, tpr)
    plt.plot(fpr, tpr, color=colors_dict[name], lw=2.5, label=f'{name} (AUC = {roc_auc:.4f})')
plt.plot([0, 1], [0, 1], color='#94a3b8', lw=1.5, linestyle='--', label='Random Guess')
plt.xlim([0.0, 1.0])
plt.ylim([0.0, 1.05])
plt.xlabel('False Positive Rate (FPR)', fontsize=12)
plt.ylabel('True Positive Rate (TPR / Recall)', fontsize=12)
plt.title('So sánh Đường cong ROC - 3 Mô hình Học máy (18 Đặc trưng)', fontsize=14, fontweight='bold')
plt.legend(loc="lower right", fontsize=11)
plt.tight_layout()
plt.savefig(os.path.join(figures_dir, 'roc_curves_comparison.png'), dpi=300)
plt.close()
print("[✓] Đã lưu reports/figures/roc_curves_comparison.png")

# 3. Feature Importance
rf_m = models["Random Forest"]
xgb_m = models["XGBoost"]
fig, axes = plt.subplots(1, 2, figsize=(18, 8))

rf_imp = pd.Series(rf_m.feature_importances_, index=FEATURE_COLUMNS).sort_values(ascending=True)
rf_imp.plot(kind='barh', ax=axes[0], color='#3b82f6', edgecolor='black')
axes[0].set_title("Tầm quan trọng đặc trưng: Random Forest", fontsize=13, fontweight='bold')
axes[0].set_xlabel("Gini Importance", fontsize=11)

xgb_imp = pd.Series(xgb_m.feature_importances_, index=FEATURE_COLUMNS).sort_values(ascending=True)
xgb_imp.plot(kind='barh', ax=axes[1], color='#f97316', edgecolor='black')
axes[1].set_title("Tầm quan trọng đặc trưng: XGBoost", fontsize=13, fontweight='bold')
axes[1].set_xlabel("Weight / Gain", fontsize=11)

plt.tight_layout()
plt.savefig(os.path.join(figures_dir, 'feature_importance.png'), dpi=300)
plt.close()
print("[✓] Đã lưu reports/figures/feature_importance.png")

# 4. Correlation Heatmap
plt.figure(figsize=(14, 11))
cols = FEATURE_COLUMNS + ['Label_encoded']
corr = df[cols].corr()
mask = np.triu(np.ones_like(corr, dtype=bool))
sns.heatmap(corr, mask=mask, cmap=sns.diverging_palette(230, 20, as_cmap=True),
            vmax=1.0, vmin=-1.0, center=0, square=True, linewidths=.5,
            annot=True, fmt=".2f", cbar_kws={"shrink": .8})
plt.title('Biểu đồ Ma trận Tương quan 18 Đặc trưng (Heatmap)', fontweight='bold', fontsize=14)
plt.tight_layout()
plt.savefig(os.path.join(figures_dir, 'feature_correlation_heatmap.png'), dpi=300)
plt.close()
print("[✓] Đã lưu reports/figures/feature_correlation_heatmap.png")

# 5. Metrics Comparison Bar Chart
metrics_data = []
for name, eval_data in models_eval.items():
    metrics_data.append({
        'Model': name,
        'Accuracy': accuracy_score(y_test, eval_data['y_pred']),
        'Precision': precision_score(y_test, eval_data['y_pred']),
        'Recall': recall_score(y_test, eval_data['y_pred']),
        'F1-Score': f1_score(y_test, eval_data['y_pred']),
        'ROC-AUC': roc_auc_score(y_test, eval_data['y_prob'])
    })
metrics_df = pd.DataFrame(metrics_data).set_index('Model')
plt.figure(figsize=(12, 6))
ax = metrics_df.plot(kind='bar', figsize=(12, 6), colormap='viridis', edgecolor='black')
plt.title('So sánh Hiệu năng Tổng thể 3 Mô hình (18 Đặc trưng + Balanced Weights)', fontsize=14, fontweight='bold')
plt.ylabel('Điểm số (0.0 - 1.0)', fontsize=12)
plt.ylim(0.5, 1.05)
plt.xticks(rotation=0, fontsize=11, fontweight='bold')
plt.legend(loc='lower right', fontsize=11)
plt.tight_layout()
plt.savefig(os.path.join(figures_dir, 'metrics_comparison.png'), dpi=300)
plt.close()
print("[✓] Đã lưu reports/figures/metrics_comparison.png")

print("\n[OK] QUÁ TRÌNH HUẤN LUYỆN VÀ ĐÁNH GIÁ ĐÃ HOÀN TẤT THÀNH CÔNG!")
