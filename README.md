# Nhận diện URL độc hại bằng học máy — Nhóm 8

Đồ án môn Học máy cho bảo mật. **Giữa kỳ: dữ liệu, huấn luyện và đánh giá model. Cuối kỳ: triển khai web/app.** Bản web trong repo là nguyên mẫu chạy cùng model, không thay thế kết quả đánh giá độc lập.

Phân loại nhị phân theo nhãn nguồn: benign (0), bad/phishing (1). Nhãn PhishVN có cả các dạng lạm dụng ngoài phishing hẹp. Chưa chứng minh phát hiện mọi loại URL độc hại hoặc bảo đảm URL dưới ngưỡng là an toàn.

## Bản sửa này thay đổi gì?

- TF-IDF nằm trong estimator của bộ hiệu chỉnh. Cả 4 fold OOF ngoài và 3 fold hiệu chỉnh trong chia theo nhóm tên miền. Từ vựng/IDF không fit trên fold giữ lại.
- Xác thực URL thiếu và nhãn sai, kiểm tra cả 18 đặc trưng, lưu hash dữ liệu và manifest chia tập.
- Dùng PSL đóng gói gồm private suffix; không tải danh sách qua mạng khi suy luận. Nhận diện hostname và IPv6 đúng qua parser chuẩn.
- Bỏ toàn bộ giải mã URL qua HTTP, gồm các đường gọi trực tiếp. Whitelist và link rút gọn không ghi đè xác suất/kết luận.
- Hybrid chỉ được chọn khi nạp được SVM. Model dự phòng dùng ngưỡng của chính nó.
- Thêm API/web, giới hạn 500 URL/request và xử lý theo lô 64, giữ thứ tự kết quả, xuất CSV và thông báo thiếu model.

## Chạy nhanh

Python **3.12**. Chạy ở thư mục gốc repo:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Giải nén data/raw/phishing_site_urls.csv.zip vào data/raw/ nếu chưa có CSV
python train_models.py
uvicorn web_app:app --host 127.0.0.1 --port 8000 --workers 1
```

Mở [web local](http://127.0.0.1:8000). Nếu dùng bộ model phát hành sẵn, giải nén đúng thư mục `models/` thay cho bước train. Không nạp joblib từ nguồn không tin cậy. Bộ model cũ có thể không tương thích với phiên bản thư viện này.

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
python scripts/verify_saved_models.py
python scripts/benchmark.py
```

Notebook: cài thêm `pip install -r requirements-notebook.txt`, chạy `jupyter lab`. Notebook đọc metadata hiện hành và dùng cùng pipeline. Huấn luyện là thao tác chủ động với `RUN_TRAINING=True`, không tự chạy chỉ vì mở notebook.

GUI desktop lịch sử: `python gui_app.py`. Web là đường triển khai mới đã bổ sung kiểm tra API. Xem [hướng dẫn máy chủ, Docker, DNS và HTTPS](docs/DEPLOY.md). **Chưa đăng ký .id.vn hoặc xác minh triển khai công khai.**

## Dữ liệu và cách chia tập

568.339 dòng đầu vào = 549.346 Kaggle + 18.993 PhishVN đã chuyển đổi. Sau xác thực, loại trùng và mâu thuẫn còn **525,382 URL**. Số loại gồm nhiều nguyên nhân, không được gọi toàn bộ là URL trùng. Export PhishVN cục bộ đã lọc khác với số bản ghi công bố trên nguồn, không phải toàn bộ dataset gốc.

| Tập | Số URL |
|---|---:|
| Train | 379,030 |
| Validation | 55,004 |
| Test | 91,348 |

70/10/20 áp dụng cho **số nhóm tên miền**, không cho số URL. Kiểm tra giao nhau nhóm train/validation, train/test, validation/test đều bằng **0**. PSL private suffix tách các tenant như a.github.io/b.github.io. Chia nhóm chưa tương đương đánh giá theo thời gian.

![Số lượng mẫu, tỷ lệ nhãn và chia tập](reports/figures/data_split_audit.png)

## Kết quả sau sửa và tái huấn luyện

Pipeline: `2-fold-local-tfidf-group-calibration`. Thời điểm ghi metadata: `2026-12-05T22:36:13` theo đồng hồ máy chạy. C của SVM: 0.3. Mỗi model chọn ngưỡng tối đa F1 trên validation, test không tham gia chọn C/ngưỡng.

Toàn bộ test (91,348 URL):

| Mô hình | Ngưỡng | Accuracy | Precision | Recall | F1 | ROC-AUC | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Random Forest | 0.74 | 88.24% | 91.04% | 59.80% | 72.19% | 91.54% | 1,372 | 9,370 |
| XGBoost | 0.74 | 88.66% | 86.82% | 65.48% | 74.66% | 91.90% | 2,317 | 8,046 |
| SVM | 0.20 | 96.06% | 90.83% | 94.07% | 92.42% | 99.03% | 2,213 | 1,382 |
| Hybrid | 0.57 | 96.79% | 92.51% | 95.13% | 93.80% | 99.37% | 1,796 | 1,135 |


![So sánh các chỉ số trên cùng tập kiểm tra](reports/figures/metrics_comparison.png)

![Ma trận nhầm lẫn của bốn mô hình](reports/figures/confusion_matrices.png)

Tập Việt Nam (4,294 URL, xác định bởi nguồn vn hoặc hậu tố .vn):

| Mô hình | Ngưỡng | Accuracy | Precision | Recall | F1 | ROC-AUC | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Random Forest | 0.74 | 90.43% | 82.61% | 46.70% | 59.67% | 91.35% | 64 | 347 |
| XGBoost | 0.74 | 90.89% | 82.66% | 50.54% | 62.73% | 91.57% | 69 | 322 |
| SVM | 0.20 | 90.57% | 63.46% | 89.09% | 74.12% | 97.04% | 334 | 71 |
| Hybrid | 0.57 | 93.08% | 73.17% | 85.87% | 79.01% | 97.63% | 205 | 92 |


![Precision, Recall và F1 trên tập Việt Nam](reports/figures/vn_metrics_comparison.png)

Đọc Recall/F1 và FP/FN cùng Accuracy. Mô hình tốt nhất theo một chỉ số có thể thua theo chỉ số khác. Tập Việt Nam được chọn theo provenance/tên miền, không phải nhận diện ngôn ngữ hay quốc tịch người dùng.

![FPR và FNR ở các ngưỡng đã chọn](reports/figures/error_rates_comparison.png)

![ROC trên tập kiểm tra](reports/figures/roc_curves_comparison.png)

![Độ quan trọng đặc trưng của model cây](reports/figures/feature_importance.png)

![Tương quan đặc trưng](reports/figures/feature_correlation_heatmap.png)

## Bằng chứng có thể kiểm tra lại

- [Metadata, ngưỡng và confusion counts](models/model_meta.json).
- [Hash nguồn, môi trường, schema và giao nhau nhóm](reports/csv/data_audit.json).
- [Manifest hash URL, nhóm, nhãn, nguồn và split](reports/csv/split_manifest.csv.gz).
- [Kiểm chứng nạp lại model và tính lại đặc trưng trên toàn test](reports/csv/reload_verification.json).
- [Xác suất test theo từng dòng](reports/csv/test_predictions.csv.gz), dùng hash URL để đối chiếu, không phải cơ chế ẩn danh tuyệt đối.
- [Môi trường đầy đủ đã cài](requirements-lock.txt). Model, code, metadata và môi trường phải khớp nhau.

Không trình bày kết quả lịch sử 96,93% Accuracy / 93,61% F1 như kết quả bản sửa. Bản cũ được giữ ở [reports/legacy](reports/legacy/) để tham khảo. Dữ liệu, private suffix và phép chia đã đổi nên không quy kết chênh lệch điểm số cho riêng lỗi OOF.

## Web nguyên mẫu cuối kỳ

![Web chạy local với model sau sửa](demo/screenshots/web_desktop.png)

Nhập URL không làm server mở URL đó. Kết luận dựa trên xác suất so với ngưỡng. Cảnh báo ngữ cảnh giữ riêng và không sửa xác suất. Điểm thấp không bảo đảm URL an toàn.

## Benchmark có phạm vi

Một lượt sau warm-up, gồm trích đặc trưng + suy luận ngoại tuyến, lô 64, chưa gồm HTTP, đọc tệp hay nạp model. RSS đo cuối lượt, không phải đỉnh RAM.

| URL | Thời gian (s) | URL/s | RSS (MiB) |
|---|---:|---:|---:|
| 1 | 0.083 | 12.1 | 888.6 |
| 100 | 0.265 | 377.1 | 888.7 |
| 1000 | 2.082 | 480.4 | 888.8 |

[Cấu hình và kết quả máy đo](reports/csv/benchmark.json). Chưa kiểm chứng tệp 300.000 URL hoặc tải đồng thời trên máy chủ. Không giữ quảng cáo 1.000 URL/0,5 giây từ bản trước.

## Hạn chế và kế hoạch tiếp theo

Chưa có temporal split, test nguồn độc lập và đo tải công khai. File PhishVN chuyển đổi có source/tier/scenario nhưng thiếu timestamp; cần dữ liệu gốc để khôi phục. Script chuyển đổi đã giữ các cột thời gian nếu có. Không đủ bằng chứng để khẳng định bronze khiến mô hình “học sai quy luật”; cần ablation giữ test và cấu hình cố định. Các đối chứng có/không PhishVN và bronze lịch sử chưa được tái lập trong lần sửa này.

Chuỗi URL không phản ánh toàn bộ nội dung trang. Website chính chủ có thể chứa nội dung người dùng hoặc bị xâm nhập. Giải mã link qua mạng chỉ nên được bổ sung khi có môi trường egress cách ly và biện pháp chống SSRF đầy đủ.

## Tài liệu bàn giao

![Tổng quan bản slide 20 trang có 10 hình minh chứng](demo/screenshots/slides_overview.png)

- [Word giữa kỳ đã sửa](Bao_cao/Nhom8_BaoCao_GiuaKy_DaSua.docx).
- [Bản đối chiếu thay đổi nội dung](Bao_cao/Nhom8_BaoCao_BanDoiChieu.docx), chỉ theo dõi phần sửa biên tập cốt lõi; các bảng/ảnh mới nằm ở bản hoàn chỉnh.
- Slide được sửa trong bản trình chiếu Spaces liên kết ở bài bàn giao. Các PPTX cũ trong Bao_cao là bản lưu trữ, không phải kết quả sau sửa.

## Nguồn

[Phishing Site URLs, Kaggle](https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls), [PhishVN v3.1.0, DOI .4, CC BY 4.0](https://data.mendeley.com/datasets/b97hxbxtpd/4), [scikit-learn calibration](https://scikit-learn.org/1.5/modules/calibration.html), [cross-validation theo nhóm](https://scikit-learn.org/1.5/modules/cross_validation.html).
