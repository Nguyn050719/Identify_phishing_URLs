# Chạy web và gắn tên miền sau

Web dùng cùng bộ trích đặc trưng, model và ngưỡng với pipeline đánh giá. Hệ thống không truy cập URL do người dùng nhập, không tự giải mã qua HTTP và không thay đổi xác suất bằng whitelist.

## Chạy trên máy

Python 3.12, tối thiểu bộ nhớ đủ nạp các model. Chạy từ thư mục gốc repo:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Giải nén data/raw/phishing_site_urls.csv.zip nếu chưa có CSV
python train_models.py
uvicorn web_app:app --host 127.0.0.1 --port 8000 --workers 1
```

Mở http://127.0.0.1:8000. `/api/health` phải trả `ready: true`. Không có model thì API trả 503 với thông báo hướng dẫn, không tự tạo kết quả giả.

## Docker trên máy chủ

Huấn luyện trước rồi giữ đủ bốn `.joblib`, `models/model_meta.json` và module `svm_pipeline.py` tương ứng. Các model không được Git theo dõi vì kích thước; không nạp joblib không rõ nguồn gốc.

```sh
docker build -t nhom8-url-guard .
docker run -d --restart unless-stopped --name url-guard -p 127.0.0.1:8000:8000 nhom8-url-guard
```

Container chạy một worker, giới hạn concurrency để tránh nhân bản model và tăng RAM. Chưa xác minh Docker trên host này; cần build và smoke test trên máy chủ triển khai.

Đặt reverse proxy có HTTPS phía trước, ví dụ Caddy:

```caddyfile
ten-da-dang-ky.id.vn {
    request_body {
        max_size 1MB
    }
    reverse_proxy 127.0.0.1:8000
}
```

Chuỗi tên miền trên là chỗ điền, chưa đăng ký. Sau khi có tên miền: trỏ DNS A/AAAA đến máy chủ, mở cổng 80/443, kiểm tra chứng chỉ HTTPS và `/api/health`, thử một URL, một lô URL và tải CSV. Nếu phục vụ công cộng, cấu hình giới hạn tần suất ở proxy và theo dõi RAM/độ trễ trước khi mở rộng.

Tên miền không bao gồm máy chủ chạy Python. Chi phí và điều kiện miễn phí .id.vn phụ thuộc nhà đăng ký/chương trình tại thời điểm đăng ký. Người dùng đã chọn đăng ký sau; hiện chưa có tên miền hoặc máy chủ công khai được cấu hình.

## Kiểm tra trước khi bàn giao

```sh
pip install -r requirements-dev.txt
python -m pytest -q
python scripts/benchmark.py
```

Không khẳng định hỗ trợ 300.000 URL trong một request. API nhận tối đa 500 URL và suy luận theo lô 64. Cần benchmark tải thực tế trên cấu hình triển khai trước khi công bố SLA.
