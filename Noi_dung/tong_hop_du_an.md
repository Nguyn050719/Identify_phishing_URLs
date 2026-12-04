# 📋 Tổng Hợp Dự Án: Identify Phishing URLs

> **Môn học:** Học máy cho Bảo mật (Machine Learning for Cybersecurity)  
> **Trường:** Đại học Công Thương TP.HCM  
> **Năm học:** Năm 4  
> **Cập nhật:** 09/11/2026: sửa lỗi dữ liệu, đánh giá theo tên miền, thay SVM, thêm mô hình Hybrid, bổ sung dữ liệu và đặc trưng Việt Nam

---

## 1. 🎯 Tổng Quan Đề Tài

Dự án xây dựng **hệ thống phân loại URL Phishing tự động** bằng học máy, trên **526,182 URL**. Dữ liệu gồm 507,189 URL từ dataset gốc và 18,993 URL Việt Nam từ bộ PhishVN. Hệ thống gồm các thành phần:
- **18 đặc trưng cấu trúc & toán học** trích xuất từ URL, có thêm thương hiệu và từ khóa tiếng Việt
- **TF-IDF n-gram** trên chuỗi ký tự của URL
- **4 mô hình:** Random Forest, XGBoost, SVM (LinearSVC), **Hybrid (Stacking)**. Hybrid là mô hình chính
- **Bộ lọc whitelist** tên miền chính chủ (gồm khoảng 60 tên miền Việt Nam) và luật cảnh báo link rút gọn
- **Giao diện Desktop GUI** để kiểm tra URL đơn lẻ và hàng loạt (CSV/Excel)

---

## 2. 📦 Bộ Dữ Liệu & Quy Trình Đánh Giá

| Thuộc tính | Thông số |
|---|---|
| Dataset gốc (Kaggle) | 549,346 dòng → **507,189 URL** sau chuẩn hóa & loại 42,157 dòng trùng / mâu thuẫn |
| Dữ liệu Việt Nam (PhishVN v3.1.0, tier gold + silver) | **18,993 URL**: 2,583 phishing (NCSC Tín Nhiệm Mạng) + 16,410 an toàn (danh sách tổ chức uy tín, Tranco) |
| Tổng cộng | **526,182 URL**: Benign **409,306** / Phishing **116,876** (tỷ lệ 3.50 : 1) |
| Cách chia | **Theo tên miền** (`GroupShuffleSplit`), tên miền ở tập test không xuất hiện khi train |
| Tập huấn luyện | **388,109 URL** (114,268 tên miền, 20.8% phishing) |
| Tập validation | **43,263 URL** (16,325 tên miền, 30.0% phishing), dùng để chọn ngưỡng, tham số C và early stopping |
| Tập kiểm tra | **94,810 URL** (32,648 tên miền, 24.4% phishing), trong đó **4,229 URL Việt Nam** |
| Dữ liệu đã xử lý | `data/processed/features_extracted.csv` (18 đặc trưng + `reg_domain` + `origin` + `split`) |

> [!NOTE]
> **Vì sao chia theo tên miền?** Nếu chia ngẫu nhiên, nhiều URL của cùng một tên miền sẽ nằm ở cả train lẫn test. Khi đó mô hình chỉ cần "nhớ" tên miền là đoán đúng, nên kết quả bị đánh giá cao hơn thực tế. Chia theo tên miền buộc mô hình phải nhận diện trang phishing **mới**, sát với tình huống sử dụng thật.

> [!WARNING]
> **Lỗi của phiên bản trước (đã sửa):** file `features_extracted.csv` cũ bị **lệch dòng giữa đặc trưng và URL/nhãn**. Đặc trưng được tính song song theo khối rồi ghép sai thứ tự, nên chỉ 52/110 khối nằm đúng vị trí. Pipeline mới dùng `Pool.map` (giữ thứ tự) và có bước kiểm tra tự động `url_length == len(URL)`.

> [!NOTE]
> **Về dữ liệu PhishVN:**
> - Bộ dữ liệu có giấy phép CC BY 4.0, DOI `10.17632/b97hxbxtpd.4`.
> - Nhãn "phishing" của PhishVN rộng hơn phishing thông thường: bao gồm mọi trang bị danh sách chống lừa đảo liệt kê, kể cả trang cờ bạc và lừa đảo đầu tư.
> - Đã thử thêm tier bronze (34,119 URL phishing từ ChongLuaDao/OpenPhish). Kết quả là F1 trên URL Việt Nam giảm từ 76% xuống 67%, số báo nhầm tăng gần 4 lần, nên **không dùng**.

---

## 3. 🔍 18 Đặc Trưng Trích Xuất Từ URL

Toàn bộ đặc trưng nằm trong **`url_features.py`**, được dùng chung cho huấn luyện và GUI. Trước khi trích xuất, URL được chuẩn hóa bằng cách bỏ `http(s)://`, vì dataset gốc gần như không có tiền tố này.

### Nhóm A: Cấu trúc & Độ dài

| # | Tên Đặc trưng | Mô tả |
|:---:|:---|:---|
| 1 | `url_length` | Tổng độ dài chuỗi URL (sau Unquote UTF-8) |
| 2 | `host_path_length` | Độ dài phần Tên miền & Đường dẫn (loại bỏ query params) |
| 3 | `subdomain_count` | Số lượng sub-domain trong URL |
| 4 | `subdomain_abuse` | Cờ báo lạm dụng sub-domain (> 3 cấp) |
| 13 | `count_dots` | Số lượng dấu chấm (`.`) trong URL |
| 14 | `count_hyphens` | Số lượng dấu gạch ngang (`-`) trong URL |
| 15 | `count_digits` | Số lượng chữ số trong URL |

### Nhóm B: Kỹ thuật Lừa đảo

| # | Tên Đặc trưng | Mô tả |
|:---:|:---|:---|
| 5 | `has_ip` | URL dùng địa chỉ IP trực tiếp (IPv4/Hex) thay vì tên miền |
| 6 | `abnormal_double_slash` | Có ký tự `//` bất thường ngoài vị trí giao thức |
| 7 | `has_at_symbol` | Ký tự `@` để đánh lừa trình duyệt bỏ qua hostname thực |
| 8 | `is_shortened` | Nhận diện > 190 dịch vụ rút gọn link (bit.ly, tinyurl, bom.so, sum.vn, s.id…) + tự động Unshorten (trong GUI) |

### Nhóm C: Ngữ nghĩa & Thương hiệu

| # | Tên Đặc trưng | Mô tả |
|:---:|:---|:---|
| 9 | `has_security_keywords` | Có từ khóa nhạy cảm (login, verify… và tiếng Việt không dấu: dangnhap, xacminh, taikhoan, nganhang, trungthuong, nhanqua…) |
| 10 | `security_keyword_count` | Số lượng từ khóa bảo mật trong URL |
| 11 | `targets_brand` | Dấu hiệu mạo danh thương hiệu (PayPal, Apple… và Việt Nam: vietcombank, techcombank, momo, zalopay, shopee, dichvucong…) |
| 12 | `is_official_domain` | Tên miền thuộc whitelist uy tín (gồm khoảng 60 tên miền Việt Nam) hoặc đuôi `gov.vn` / `edu.vn` / `gov` / `edu` |

### Nhóm D: Toán học & Thống kê

| # | Tên Đặc trưng | Mô tả |
|:---:|:---|:---|
| 16 | `shannon_entropy` | Độ hỗn loạn Shannon, giúp phát hiện tên miền sinh tự động (DGA) và hash token |
| 17 | `brand_min_distance` | Khoảng cách Levenshtein tối thiểu tới thương hiệu, tính trên cả tên miền và từng phần tách theo `-`. Nhờ vậy bắt được `vietcornbank-xacminh` → `vietcombank` (khoảng cách 2) |
| 18 | `digit_letter_ratio` | Tỷ lệ chữ số / chữ cái, giúp phát hiện link chứa IP hoặc tham số số dày đặc |

---

## 4. 🤖 Các Mô Hình Học Máy

### 4.1 Random Forest 🌲 *(18 đặc trưng)*

```python
RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_split=5,
                       class_weight='balanced', n_jobs=-1, random_state=42)
```

| Đặc điểm | Chi tiết |
|---|---|
| Loại | Ensemble (Bagging) |
| Xử lý mất cân bằng | `class_weight='balanced'` |
| Ngưỡng (chọn trên validation) | 0.63 |

### 4.2 XGBoost ⚡ *(18 đặc trưng)*

```python
xgb.XGBClassifier(n_estimators=1000, max_depth=10, learning_rate=0.05,
                  subsample=0.8, colsample_bytree=0.8,
                  scale_pos_weight=ratio, early_stopping_rounds=50,
                  eval_metric='logloss', random_state=42)
```

| Đặc điểm | Chi tiết |
|---|---|
| Loại | Ensemble (Boosting) |
| Early stopping | Dừng sau 50 vòng không cải thiện trên validation (dừng ở vòng 869) |
| Xử lý mất cân bằng | `scale_pos_weight = Benign/Phishing` (≈ 3.8 trên tập train) |
| Ngưỡng | 0.65 |

### 4.3 Support Vector Machine (LinearSVC) 📈 *(TF-IDF chuỗi URL)*

```python
FeatureUnion([
    ("char", TfidfVectorizer(analyzer="char", ngram_range=(1, 5), max_features=300_000,
                             min_df=3, sublinear_tf=True)),
    ("word", TfidfVectorizer(token_pattern=r"[a-z0-9]+", ngram_range=(1, 2),
                             max_features=200_000, min_df=2, sublinear_tf=True)),
])
CalibratedClassifierCV(LinearSVC(C=0.1, class_weight='balanced'), cv=3, method='sigmoid')
```

| Đặc điểm | Chi tiết |
|---|---|
| Đầu vào | 500,000 đặc trưng TF-IDF: n-gram ký tự (1–5) và n-gram từ (1–2) |
| Mô hình | SVM tuyến tính (`LinearSVC`), phù hợp với dữ liệu thưa nhiều chiều |
| Tham số C | 0.1, chọn trên validation trong các giá trị {0.1, 0.3, 1.0} |
| Xác suất | `CalibratedClassifierCV` (sigmoid / Platt scaling) |
| Ngưỡng | 0.41 |

### 4.4 Hybrid (Stacking) ⭐ *(Mô hình chính)*

| Đặc điểm | Chi tiết |
|---|---|
| Ý tưởng | Kết hợp 18 đặc trưng dễ giải thích với "ý kiến" của SVM về chuỗi URL |
| Đầu vào | 18 đặc trưng + `svm_tfidf_prob` (xác suất phishing do SVM dự đoán) |
| Mô hình | XGBoost (`max_depth=8`, `learning_rate=0.05`, early stopping) |
| Chống rò rỉ | `svm_tfidf_prob` của tập train được tạo **out-of-fold** (GroupKFold 4 phần theo tên miền), tức mỗi URL được chấm điểm bởi một SVM chưa từng thấy URL đó |
| Ngưỡng | 0.78 |
| Đặc trưng quan trọng nhất | `security_keyword_count` (0.25), `is_official_domain` (0.21), `has_security_keywords` (0.20), `svm_tfidf_prob` (0.13), `targets_brand` (0.07) |

---

## 5. 📊 Kết Quả Đánh Giá

### 5.1 Toàn bộ tập test (94,810 URL, tên miền mới)

| Mô hình | Ngưỡng | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| ⭐ **Hybrid** | 0.78 | **96.93%** | **94.96%** | **92.30%** | **93.61%** | **99.15%** |
| 📈 **SVM** | 0.41 | 95.76% | 91.53% | 91.02% | 91.27% | 98.54% |
| ⚡ **XGBoost** | 0.65 | 88.34% | 77.86% | 72.85% | 75.27% | 92.01% |
| 🌲 **Random Forest** | 0.63 | 88.67% | 81.47% | 69.26% | 74.87% | 91.63% |

| Mô hình | TN (Đúng Benign) | FP (Báo nhầm) | FN (Bỏ sót) | TP (Bắt trúng Phishing) |
|:---|:---:|:---:|:---:|:---:|
| **Hybrid** | 70,574 | **1,132** | **1,778** | 21,326 |
| **SVM** | 69,760 | 1,946 | 2,075 | 21,029 |
| **XGBoost** | 66,920 | 4,786 | 6,273 | 16,831 |
| **Random Forest** | 68,067 | 3,639 | 7,102 | 16,002 |

### 5.2 URL Việt Nam trong tập test (4,229 URL, 601 phishing)

| Mô hình | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FP | FN |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| ⭐ **Hybrid** | **93.62%** | **76.91%** | 78.70% | **77.80%** | **96.58%** | 142 | 128 |
| 📈 **SVM** | 90.85% | 62.86% | **87.02%** | 72.99% | 95.15% | 309 | 78 |
| ⚡ **XGBoost** | 90.71% | 72.32% | 56.07% | 63.17% | 90.32% | 129 | 264 |
| 🌲 **Random Forest** | 90.21% | 68.02% | 58.74% | 63.04% | 90.64% | 166 | 248 |

### 5.3 Tác dụng của dữ liệu Việt Nam (so sánh trên cùng tập test)

| Hybrid | Không có dữ liệu VN | Có dữ liệu VN |
|:---|:---:|:---:|
| F1 toàn bộ test | 91.88% | **93.61%** |
| Accuracy trên URL Việt Nam | 70.30% | **93.62%** |
| Precision trên URL Việt Nam | 30.49% | **76.91%** |
| F1 trên URL Việt Nam | 44.91% | **77.80%** |
| Báo nhầm trên URL Việt Nam | 1,167 | **142** |

### 5.4 So Sánh Với Phiên Bản Đầu Tiên

| Phiên bản | Mô hình chính | Accuracy | Precision | Recall | F1 | ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|
| Đầu tiên: dữ liệu lệch dòng, chia ngẫu nhiên, có URL trùng | Random Forest | 84.64% | 70.70% | 78.68% | 74.48% | 91.80% |
| Đầu tiên: SVM | SGDClassifier trên 18 đặc trưng | 78.46% | 74.72% | 36.81% | 49.32% | 78.87% |
| **Hiện tại: chia theo tên miền, có dữ liệu VN** | **Hybrid** | **96.93%** | **94.96%** | **92.30%** | **93.61%** | **99.15%** |

> [!IMPORTANT]
> **Hybrid** được chọn làm mô hình chính vì có Accuracy, Precision, F1 và ROC-AUC cao nhất, cả trên toàn bộ tập test lẫn trên URL Việt Nam. So với SVM đơn lẻ, Hybrid giảm khoảng 42% số báo nhầm (1,132 so với 1,946).

### 5.5 Nhận Xét Phân Tích

| Điểm | Nhận xét |
|---|---|
| **18 đặc trưng đã chạm giới hạn** | RF và XGB chỉ đạt F1 khoảng 0.75 với tên miền mới. Các cờ nhị phân hiếm khi bật (`has_ip` chỉ có ở khoảng 3% URL phishing) |
| **TF-IDF + SVM mạnh** | Học được các mẫu ký tự đặc trưng như `login`, `paypal`, `.exe`, `.js`, `.ru/`, `vn-`, chuỗi ký tự ngẫu nhiên. F1 đạt 91.27% |
| **Hybrid tốt nhất** | Hai nguồn thông tin bổ trợ cho nhau, Precision tăng từ 91.5% lên 95.0% |
| **URL Việt Nam** | Có dữ liệu VN, kết quả cải thiện rõ, nhưng Precision (76.9%) vẫn thấp hơn mức chung, do dữ liệu phishing Việt Nam ít và phần lớn là tên miền trơn |
| **Overfitting** | AUC train / test: RF 0.961 / 0.916, XGB 0.975 / 0.919, SVM 0.998 / 0.985. Có chênh lệch nhưng hiệu năng trên tên miền mới vẫn cao |
| **Ngưỡng** | Được chọn trên validation để tối đa F1, không còn cố định 0.35 như trước |

---

## 6. ⚙️ Pipeline Huấn Luyện (`train_models.py`)

```
Dataset gốc (549,346 dòng) + data/raw/vn/*.csv (PhishVN: 18,993 URL)
        ↓
  Chuẩn hóa URL (bỏ http(s)://) + loại trùng / mâu thuẫn nhãn → 526,182 URL
        ↓
  Trích xuất 18 đặc trưng (Pool.map giữ thứ tự) + kiểm tra căn chỉnh
        ↓
  Chia Train / Val / Test = 70 / 10 / 20 theo tên miền
        ↓
  RF, XGBoost (18 đặc trưng) │ TF-IDF → LinearSVC (chọn C trên val)
        ↓
  SVM out-of-fold (GroupKFold 4) → Hybrid XGBoost
        ↓
  Chọn ngưỡng tối ưu F1 trên validation → đánh giá trên test (toàn bộ + riêng URL Việt Nam)
        ↓
  Lưu models/*.joblib + model_meta.json, reports/csv/model_results*.csv, 6 biểu đồ
```

Thời gian huấn luyện toàn bộ khoảng 15–25 phút (CPU 12 luồng). Dự đoán 1,000 URL mất khoảng 0.5 giây (chưa tính thời gian giải mã link rút gọn).

---

## 7. 📁 Cấu Trúc Dự Án

| Thành phần | Mô tả |
|---|---|
| `url_features.py` | Chuẩn hóa URL + trích xuất 18 đặc trưng, whitelist, thương hiệu, từ khóa (dùng chung) |
| `phishing_model.py` | `PhishingPredictor`: nạp mô hình, dự đoán xác suất, ngưỡng |
| `train_models.py` | Pipeline huấn luyện & đánh giá 4 mô hình |
| `scripts/prepare_phishvn.py` | Chuyển bộ PhishVN về định dạng `URL,Label` |
| `gui_app.py` | Ứng dụng Desktop GUI (kiểm tra đơn lẻ & hàng loạt) |
| `notebooks/model_training.ipynb` | Notebook thuyết minh, dùng lại các module trên |
| `data/raw/vn/` | Dữ liệu URL Việt Nam bổ sung (`vn_phishvn.csv`) + hướng dẫn |
| `models/` | `random_forest.joblib` (44MB), `xgboost.joblib` (10MB), `svm_tfidf.joblib` (14MB), `hybrid_xgboost.joblib` (3MB), `model_meta.json` |
| `reports/csv/` | `model_results.csv` (toàn bộ test), `model_results_vn.csv` (URL Việt Nam) |
| `reports/figures/` | 6 biểu đồ báo cáo |

---

## 8. 📈 Biểu Đồ Báo Cáo (6 hình)

| Tên File | Nội dung |
|---|---|
| `label_distribution.png` | Phân bố nhãn Benign / Phishing (sau loại trùng) |
| `feature_correlation_heatmap.png` | Ma trận tương quan 18 đặc trưng |
| `confusion_matrices.png` | Ma trận nhầm lẫn của 4 mô hình |
| `roc_curves_comparison.png` | So sánh đường cong ROC 4 mô hình |
| `metrics_comparison.png` | Biểu đồ cột so sánh 5 chỉ số đánh giá |
| `feature_importance.png` | Tầm quan trọng đặc trưng (RF, XGBoost, Hybrid) |

---

## 9. ⚠️ Hạn Chế & Hướng Phát Triển

| Hạn chế | Hướng cải thiện |
|---|---|
| Dữ liệu phishing Việt Nam còn ít (2,583 URL, phần lớn là tên miền trơn), nên Precision trên URL Việt Nam chỉ 76.9% | Thu thập thêm URL Việt Nam có đường dẫn đầy đủ, bổ sung nhiều URL an toàn để có thể dùng thêm nguồn ChongLuaDao |
| Nhãn PhishVN gồm cả trang cờ bạc / lừa đảo nói chung | Ghi rõ phạm vi khi báo cáo, có thể lọc theo `scenario` |
| Chỉ phân tích chuỗi URL, không xem nội dung trang | Kết hợp phân tích HTML/JS, WHOIS, chứng chỉ SSL |
| Mô hình tĩnh | Cập nhật định kỳ với dữ liệu phishing mới |
| SVM / TF-IDF khó giải thích từng dự đoán | Hiển thị các n-gram có trọng số cao, kết hợp 18 đặc trưng trong Hybrid |
