#  Identify Phishing URLs

> **Đồ án môn học:** Học máy cho bảo mật (Machine Learning for Cybersecurity)  
> **Repository GitHub:** [https://github.com/Nguyn050719/Identify_phishing_URLs](https://github.com/Nguyn050719/Identify_phishing_URLs)

---

##  Giới thiệu Đề tài

Trong bối cảnh an ninh mạng ngày càng phức tạp, các đường liên kết lừa đảo (**Phishing URLs**) là phương thức hàng đầu được kẻ tấn công sử dụng để đánh cắp thông tin tài khoản, mật khẩu và dữ liệu nhạy cảm của người dùng.

Dự án xây dựng một **Hệ thống Phân loại Phishing URL tự động dựa trên Học máy (Machine Learning)** với **526,182 URL** (507,189 URL từ dataset gốc + 18,993 URL Việt Nam từ bộ PhishVN). Hệ thống sử dụng **Random Forest**, **XGBoost** (trên **18 đặc trưng cấu trúc & toán học URL**), **Support Vector Machine (LinearSVC trên TF-IDF n-gram của chuỗi URL)** và mô hình chính **Hybrid** (stacking 18 đặc trưng + xác suất SVM), kết hợp bộ lọc **Tên miền Chính chủ Uy tín (Official Domain Whitelist)**, bao gồm khoảng 60 tên miền chính chủ của Việt Nam (ngân hàng, ví điện tử, thương mại điện tử, báo chí…).

---

## Tính năng 

1. **🔍 Kiểm tra URL Đơn lẻ:**
   - Phân tích trực quan 18 nhóm đặc trưng kỹ thuật và toán học của URL thời gian thực.
   - Hiển thị xác suất của 4 mô hình (RF, XGBoost, SVM, Hybrid); kết luận cuối cùng theo mô hình **Hybrid** với ngưỡng tối ưu chọn trên tập validation (Đỏ: Phishing / Xanh: An toàn).
   - Tự động chuẩn hóa URL (bỏ `http(s)://`) để khớp định dạng dữ liệu huấn luyện.


2. **Kiểm tra Hàng loạt từ File CSV / Excel :**
   - Tải lên tệp CSV hoặc Excel (`.csv`, `.xlsx`, `.xls`) chứa danh sách URL (gồm 1 cột URL).
   - **Thuật toán Xử lý Lô Vector hóa (Vectorized Batch Processing):** Đạt tốc độ cực nhanh, phân loại **1,000 URLs trong khoảng 0.5 giây** (đo phần trích xuất đặc trưng + mô hình, chưa tính thời gian giải mã link rút gọn qua mạng) và hỗ trợ các tệp dữ liệu lớn (**300,000+ dòng**).
   - Bấm nút xuất báo cáo chi tiết ra file CSV hoặc Excel.

---

## Bộ 18 Nhóm Đặc trưng Trích xuất từ URL

| STT | Tên Đặc trưng (`Feature`) | Mô tả chi tiết |
| :---: | :--- | :--- |
| 1 | `url_length` | Tổng độ dài toàn bộ chuỗi URL (sau khi Unquote UTF-8). |
| 2 | `host_path_length` | Độ dài riêng phần Tên miền & Đường dẫn (loại bỏ nhiễu từ tham số tìm kiếm). |
| 3 | `subdomain_count` | Số lượng Sub-domains có trong URL. |
| 4 | `subdomain_abuse` | Cảnh báo lạm dụng quá nhiều Sub-domains (> 3 cấp). |
| 5 | `has_ip` | URL sử dụng trực tiếp địa chỉ IP (IPv4 / Hex) thay vì tên miền chuẩn. |
| 6 | `abnormal_double_slash` | Xuất hiện ký tự `//` bất thường tại vị trí khác sau giao thức `http(s)://`. |
| 7 | `has_at_symbol` | Sử dụng ký tự `@` nhằm đánh lừa trình duyệt bỏ qua hostname thực. |
| 8 | `is_shortened` | Nhận diện >190+ dịch vụ rút gọn liên kết (Quốc tế và Việt Nam: *bit.ly*, *tinyurl*, *bom.so*, *sum.vn*, *shorten.asia*, *vnshort*, *link1s*, *s.id*...). Tự động Unshorten giải mã URL đích và cảnh báo che giấu chuyển hướng lừa đảo. |
| 9 | `has_security_keywords` | Kiểm tra sự xuất hiện của các từ khóa nhạy cảm (`login`, `banking`, `verify`...). |
| 10 | `security_keyword_count` | Số lượng từ khóa bảo mật xuất hiện trong URL. |
| 11 | `targets_brand` | Phát hiện dấu hiệu mạo danh các thương hiệu lớn (*PayPal*, *Apple*, *Amazon*...). |
| 12 | `is_official_domain` | Xác nhận tên miền chính chủ thuộc danh sách uy tín toàn cầu. |
| 13 | `count_dots` | Số lượng dấu chấm (`.`) có trong URL. |
| 14 | `count_hyphens` | Số lượng dấu gạch ngang (`-`) có trong URL. |
| 15 | `count_digits` | Số lượng chữ số xuất hiện trong chuỗi URL. |
| 16 | `shannon_entropy` | Độ hỗn loạn ký tự Shannon (phát hiện tên miền sinh tự động DGA, hash token). |
| 17 | `brand_min_distance` | Khoảng cách Levenshtein tối thiểu tới thương hiệu lớn (bắt bẫy chính tả Typosquatting). |
| 18 | `digit_letter_ratio` | Tỷ lệ chữ số trên chữ cái (phát hiện link chèn tham số/IP số dày đặc). |

---

## Kết quả Đánh giá Mô hình Học máy

**Dữ liệu & quy trình đánh giá:**
- Dataset gốc `phishing_site_urls.csv` (549,346 dòng): chuẩn hóa URL, loại **42,157 dòng trùng lặp / mâu thuẫn nhãn** → **507,189 URL**.
- Bổ sung **18,993 URL Việt Nam** từ bộ [PhishVN v3.1.0](https://data.mendeley.com/datasets/b97hxbxtpd) (tier gold + silver: 2,583 phishing từ NCSC Tín Nhiệm Mạng, 16,410 an toàn) → tổng **526,182 URL**.
- Chia Train / Validation / Test = **70 / 10 / 20 theo tên miền** (`GroupShuffleSplit`): tên miền ở tập test **không xuất hiện** khi huấn luyện → đo khả năng phát hiện trang phishing *mới*, tránh mô hình "học thuộc" tên miền.
- Ngưỡng phân loại của từng mô hình được chọn trên tập validation (tối đa F1), lưu trong `models/model_meta.json`.

Kết quả trên **94,810 URL test** (`reports/csv/model_results.csv`):

| Mô hình | Đầu vào | Ngưỡng | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| ⭐ **Hybrid** *(mô hình chính)* | 18 đặc trưng + xác suất SVM | 0.78 | **96.93%** | **94.96%** | **92.30%** | **93.61%** | **99.15%** |
| 📈 **SVM** (LinearSVC) | TF-IDF n-gram ký tự & từ của URL | 0.41 | 95.76% | 91.53% | 91.02% | 91.27% | 98.54% |
| ⚡ **XGBoost** | 18 đặc trưng | 0.65 | 88.34% | 77.86% | 72.85% | 75.27% | 92.01% |
| 🌲 **Random Forest** | 18 đặc trưng | 0.63 | 88.67% | 81.47% | 69.26% | 74.87% | 91.63% |

Kết quả riêng trên **4,229 URL Việt Nam** của tập test (`reports/csv/model_results_vn.csv`):

| Mô hình | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| ⭐ **Hybrid** | **93.62%** | **76.91%** | 78.70% | **77.80%** | **96.58%** |
| 📈 **SVM** | 90.85% | 62.86% | **87.02%** | 72.99% | 95.15% |
| ⚡ **XGBoost** | 90.71% | 72.32% | 56.07% | 63.17% | 90.32% |
| 🌲 **Random Forest** | 90.21% | 68.02% | 58.74% | 63.04% | 90.64% |

> **Ghi chú:**
> - Bổ sung dữ liệu Việt Nam giúp F1 của Hybrid trên URL Việt Nam tăng từ **44.91% lên 77.80%** (báo nhầm giảm từ 1,167 xuống 142), so sánh trên cùng tập test.
> - Phiên bản đầu tiên (RF Acc 84.64% / F1 74.48%) bị lỗi **lệch dòng giữa đặc trưng và nhãn** trong `features_extracted.csv` và đánh giá trên tập có URL trùng lặp. Lỗi đã được sửa trong `train_models.py`.
> - Đã thử thêm tier bronze của PhishVN nhưng kết quả trên URL Việt Nam kém hơn, nên không dùng (chi tiết trong `data/raw/vn/README.md`).

---

##  Cấu trúc Thư mục Dự án

```text
Identify_phishing_URLs/
├── .gitignore                 # Bỏ qua bytecode __pycache__ và venv
├── README.md                  # Tài liệu hướng dẫn đồ án
├── requirements.txt           # Danh sách các thư viện cần thiết
├── gui_app.py                 # Ứng dụng Desktop GUI
├── url_features.py            # Chuẩn hóa URL + trích xuất 18 đặc trưng (dùng chung GUI & train)
├── phishing_model.py          # Nạp mô hình & dự đoán xác suất (PhishingPredictor)
├── train_models.py            # Pipeline huấn luyện & đánh giá 4 mô hình
├── scripts/
│   └── prepare_phishvn.py     # Chuyển bộ PhishVN về định dạng URL,Label
├── data/
│   ├── raw/
│   │   ├── phishing_site_urls.csv # Dataset gốc
│   │   └── vn/                # Dữ liệu URL Việt Nam bổ sung (vn_phishvn.csv, README.md)
│   └── processed/             # features_extracted.csv (18 đặc trưng + tên miền + nguồn + split)
├── models/                    # Bộ mô hình học máy đã huấn luyện (.joblib)
│   ├── random_forest.joblib
│   ├── xgboost.joblib
│   ├── svm_tfidf.joblib       # Pipeline TF-IDF + LinearSVC
│   ├── hybrid_xgboost.joblib  # Mô hình chính
│   └── model_meta.json        # Ngưỡng & metrics
├── notebooks/                 # Jupyter Notebook báo cáo thuyết minh & huấn luyện mô hình
│   └── model_training.ipynb
├── reports/
│   ├── csv/                   # model_results.csv, model_results_vn.csv
│   └── figures/               # 6 Biểu đồ trực quan hóa báo cáo đồ án
│       ├── label_distribution.png
│       ├── feature_correlation_heatmap.png
│       ├── confusion_matrices.png
│       ├── roc_curves_comparison.png
│       ├── metrics_comparison.png
│       └── feature_importance.png
```

---

##  Hướng dẫn Cài đặt & Khởi chạy

### 1. Yêu cầu Hệ thống
- Python 3.10 trở lên.
- Hệ điều hành: Windows / macOS / Linux.

### 2. Cài đặt Môi trường
Mở Terminal / PowerShell tại thư mục dự án và thực hiện các lệnh sau:

```bash
# 1. Tạo môi trường ảo Python
python -m venv venv

# 2. Kích hoạt môi trường ảo
# Trên Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Trên macOS/Linux:
source venv/bin/activate

# 3. Cài đặt toàn bộ thư viện phụ thuộc
pip install -r requirements.txt
```

### 3. Huấn luyện lại mô hình (khoảng 15-25 phút)
```bash
# (Tùy chọn) chuẩn bị dữ liệu Việt Nam: giải nén PhishVN vào data/raw/vn/phishvn_v3.1.0/ rồi chạy
python scripts/prepare_phishvn.py

python train_models.py
```

### 4. Khởi chạy Ứng dụng Desktop App GUI
```bash
python gui_app.py
```

### 5. Mở Jupyter Notebook để xem Báo cáo & Đồ họa
```bash
jupyter notebook notebooks/model_training.ipynb
```

---

## Nguồn dữ liệu

- **Phishing Site URLs** (Kaggle): `data/raw/phishing_site_urls.csv`.
- **PhishVN v3.1.0**: A Time-Stamped Vietnamese URL Phishing Dataset, Mendeley Data, DOI [10.17632/b97hxbxtpd.4](https://doi.org/10.17632/b97hxbxtpd.4), giấy phép CC BY 4.0. Nguồn gốc dữ liệu: NCSC "Tín Nhiệm Mạng" và danh sách Tranco.
