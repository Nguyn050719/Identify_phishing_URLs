# Kịch bản demo - Kiểm tra URL đơn lẻ

Chạy app: `python gui_app.py` → tab **"Kiểm tra URL Đơn lẻ"** → dán từng URL → bấm **KIỂM TRA URL**.
Kết quả mong đợi bên dưới đã được chạy thử với mô hình hiện tại (ngưỡng Hybrid = 0.78).

> ⚠️ Các URL phishing ở đây là **tên miền tự đặt để minh họa**. Chỉ dán vào app, **không mở bằng trình duyệt**.

## Thứ tự demo gợi ý (~4 phút)

| # | URL | Kết quả | Ý để nói |
|---|---|---|---|
| 1 | `https://huit.edu.vn` | AN TOÀN | Tên miền chính chủ (whitelist `.edu.vn`) |
| 2 | `vietcornbank-xacminh.com/dangnhap` | PHISHING | Giả Vietcombank ("rn" thay "m", khoảng cách 2 ký tự) + từ khóa tiếng Việt "xacminh", "dangnhap" |
| 3 | `http://vietcombank.com.vn.secure-update.com/login` | PHISHING | Lấy tên miền thật làm subdomain; tên miền thật là `secure-update.com` |
| 4 | `http://www.google.com@evil-site.ru/login` | PHISHING | Thủ thuật `@`: trình duyệt bỏ qua phần trước `@`, thực chất vào `evil-site.ru` |
| 5 | `https://www.tiktok.com/@vtv24news` | AN TOÀN | Đối chứng với #4: `@` ở đường dẫn là bình thường (lỗi báo nhầm đã sửa) |
| 6 | `https://youtu.be/dQw4w9WgXcQ` | AN TOÀN | Link rút gọn được giải mã thành `youtube.com/watch?v=...` (xem dòng "URL Đích giải mã") |
| 7 | `https://bit.ly/3xYz12_paypal_secure_update` | PHISHING | Link rút gọn chứa tên thương hiệu + từ khóa bảo mật |
| 8 | `http://192.168.1.1/paypal.com/cgi-bin/webscr/login.php` | PHISHING | Dùng địa chỉ IP thay tên miền, giả PayPal |

## Các URL dự phòng

**An toàn**

| URL | Ghi chú |
|---|---|
| `https://vietcombank.com.vn` | Ngân hàng chính chủ (đối chứng với #2, #3) |
| `https://shopee.vn/search?keyword=tai%20nghe` | TMĐT VN, có tham số |
| `https://dichvucong.gov.vn` | Cổng dịch vụ công `.gov.vn` |
| `https://github.com/Nguyn050719/Identify_phishing_URLs` | Repo của đồ án |
| `https://vnexpress.net/the-gioi` | Báo điện tử |
| `https://en.wikipedia.org/wiki/Phishing` | Trang quốc tế |

**Phishing**

| URL | Dấu hiệu |
|---|---|
| `tpbank-khoa-taikhoan.online/xacthuc` | Thương hiệu VN + "khóa tài khoản / xác thực" |
| `momo-nhanqua-trungthuong.com` | Lừa nhận quà, trúng thưởng |
| `https://mbbank-hotro-khachhang.com/xacthuc-otp` | Giả hỗ trợ khách hàng, lừa lấy OTP |
| `shopee-khuyenmai-tri-an.top` | Khuyến mãi tri ân giả, đuôi `.top` |
| `http://103.27.60.12/vcb/dangnhap.html` | IP + trang đăng nhập |
| `faceb00k.com/login.php` | Chữ "o" thay bằng số "0" |
| `http://appleid.apple.com-verify-account.info/signin` | Giả Apple ID |
| `http://facebook-login-security-check.weebly.com` | Dựng trên nền tảng tạo web miễn phí |

## Demo kiểm tra hàng loạt

Tab **"Kiểm tra Hàng loạt"** → **Chọn Tệp** → `demo/demo_hang_loat.csv` → **KIỂM TRA HÀNG LOẠT**.
Kết quả mong đợi: **24 URL - 14 Phishing - 10 An toàn**. Sau đó bấm **Xuất Kết Quả File** để lưu CSV/Excel.

## Test bằng URL lừa đảo thật

Link phishing thật thường chỉ tồn tại vài giờ đến vài ngày → lấy mới ngay trước buổi báo cáo:

- OpenPhish: <https://openphish.com/feed.txt>
- PhishTank: <https://phishtank.org> (mục "Recent Submissions")
- ChongLuaDao (link lừa đảo Việt Nam): <https://chongluadao.vn>

Chỉ copy link và dán vào app. **Không mở link bằng trình duyệt.**
