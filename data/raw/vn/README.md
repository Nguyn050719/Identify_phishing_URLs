# Dữ liệu URL Việt Nam bổ sung

Đặt các file `.csv` vào thư mục này. `train_models.py` sẽ tự động đọc **tất cả** file `*.csv` ở đây, gộp với dataset gốc rồi huấn luyện.

## Định dạng

Mỗi file cần có 2 cột `URL` và `Label`. Có thể có thêm cột khác, các cột đó sẽ bị bỏ qua.

```csv
URL,Label
https://vietcombank.com.vn/vi-VN/Ca-nhan,good
vietcornbank-xacminh.com/dangnhap,bad
```

- `Label` nhận các giá trị: `good` / `bad`, `benign` / `phishing`, `legitimate` / `phishing`, hoặc `0` / `1` (1 = phishing).
- URL có hay không có `http(s)://` đều được, pipeline sẽ tự chuẩn hóa.
- URL trùng với dataset gốc sẽ bị loại. Nếu cùng một URL có nhãn mâu thuẫn giữa các nguồn, URL đó bị bỏ.

## Quy ước đặt tên file (theo nguồn)

Mỗi nguồn nên để một file riêng, để dễ kiểm soát và dễ cập nhật:

| File | Nguồn | Nhãn |
|---|---|---|
| `vn_phishvn.csv` | Bộ dữ liệu PhishVN (Mendeley Data) | cả hai |
| `vn_phishing_chongluadao.csv` | Blocklist ChongLuaDao | bad |
| `vn_phishing_tinnhiemmang.csv` | Danh sách đen tinnhiemmang.vn (NCSC) | bad |
| `vn_benign_tranco.csv` | Tên miền `.vn` trong Tranco Top 1M | good |
| `vn_benign_manual.csv` | URL tự thu thập từ các trang chính chủ | good |

## Nhật ký lịch sử: tier bronze (chưa tái lập trong bản sửa)

Đã thử thêm tier bronze (34.119 URL phishing từ ChongLuaDao/OpenPhish, chỉ có nhãn phishing) và so sánh trên cùng tập test:

| Hybrid trên URL Việt Nam đã kiểm chứng | Không bronze | Có bronze |
|---|---|---|
| Precision | **76,26%** | 51,71% |
| F1 | **76,47%** | 67,17% |
| Báo nhầm | **132** | 495 |

Nhật ký cũ ghi số báo nhầm tăng gần 4 lần khi thêm bronze. Chưa có đủ model và manifest để tái lập, nên chưa đủ bằng chứng quy kết nguyên nhân; cần ablation giữ nguyên test, cấu hình và seed. Hiện dự án chỉ dùng tier gold và silver (lệnh `python scripts/prepare_phishvn.py`, không có `--include-bronze`). Nếu muốn dùng bronze, cần bổ sung thêm nhiều URL Việt Nam an toàn để cân bằng.

## Lưu ý

- **Cân bằng nhãn:** nên có cả URL an toàn lẫn URL phishing của Việt Nam. Nếu chỉ thêm URL phishing `.vn`, có nguy cơ mô hình học tương quan rằng "cứ `.vn` là nguy hiểm".
- **URL an toàn nên có đường dẫn đầy đủ** (ví dụ `vnexpress.net/the-gioi/...`), không chỉ tên miền trơn, để giống phân bố của dataset gốc.
- **Trọng số:** vì dữ liệu Việt Nam ít hơn nhiều so với khoảng 500 nghìn URL gốc, có thể tăng `VN_SAMPLE_WEIGHT` trong `train_models.py` (ví dụ 3.0) để mô hình chú ý hơn tới dữ liệu này.
- Sau khi huấn luyện, kết quả riêng trên tập Việt Nam nằm ở `reports/csv/model_results_vn.csv`.
