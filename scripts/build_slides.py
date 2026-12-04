"""Dựng slide báo cáo môn học theo mẫu HUIT.

Chạy từ thư mục gốc dự án:  python scripts/build_slides.py
Kết quả: Bao_Cao_Phishing_URL.pptx
Số liệu lấy từ models/model_meta.json, reports/csv/model_results*.csv và Thay_Doi_So_Voi_Mo_Hinh_Cu.docx.
"""
import os
import sys

from lxml import etree
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "huit-pptx", "scripts"))
from huit_deck import (Deck, _run, _tb, NAVY, BLUE, SKY, YELLOW, RED, BLACK, WHITE,  # noqa: E402
                       L, R, CW, TOP, BOTTOM)

LIGHT = RGBColor(0xF2, 0xF6, 0xFB)
PALE = RGBColor(0xEA, 0xF2, 0xFA)
MUTED = RGBColor(0x59, 0x59, 0x59)
OUT = os.path.join(ROOT, "Bao_Cao_Phishing_URL.pptx")
SHOT = os.path.join(ROOT, "demo", "screenshots", "demo_phishing.png")


# ---------------- tiện ích vẽ ----------------
def box(s, x, y, w, h, fill=LIGHT, line=None, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.06):
    b = s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        b.adjustments[0] = radius
    b.fill.solid(); b.fill.fore_color.rgb = fill
    if line is None:
        b.line.fill.background()
    else:
        b.line.color.rgb = line; b.line.width = Pt(1.5)
    b.shadow.inherit = False
    return b


def box_text(b, lines, size=16, color=BLACK, bold_first=False, align=PP_ALIGN.CENTER):
    tf = b.text_frame; tf.word_wrap = True; tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.08)
    for i, ln in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        _run(p, ln, size if i == 0 or not bold_first else size - 2, color, bold=(bold_first and i == 0))


def arrow(s, x1, y1, x2, y2, color=NAVY, width=2.25):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color; c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    tail = etree.SubElement(ln, "{http://schemas.openxmlformats.org/drawingml/2006/main}tailEnd")
    tail.set("type", "triangle"); tail.set("w", "med"); tail.set("len", "med")
    return c


def bullet_list(tf, items, size=18, color=BLACK, space=8):
    for i, it in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(space)
        _run(p, "• " + it, size, color)


def result_strip(s, label, text, y=5.95, h=0.9):
    """Dải kết quả nền xanh: nhãn vàng + nội dung trắng."""
    b = box(s, L, y, CW, h, fill=BLUE, radius=0.12)
    tf = b.text_frame; tf.word_wrap = True; tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.3)
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.LEFT
    _run(p, label + "  ", 20, YELLOW, bold=True)
    _run(p, text, 18, WHITE)


def problem_fix(d, title, problems, fixes, result, size=17):
    """Slide lỗi: cột trái 'Bản cũ', cột phải 'Cách sửa', dải kết quả phía dưới."""
    s = d._slide("Title Only"); d._title(s, title)
    gap = 0.9; w = (CW - gap) / 2; y0 = TOP; h = 3.65
    for k, (head, items, accent) in enumerate((("Bản cũ mắc lỗi", problems, RED),
                                                ("Cách sửa", fixes, BLUE))):
        x = L + k * (w + gap)
        box(s, x, y0, w, h, fill=LIGHT)
        bar = box(s, x, y0, 0.12, h, fill=accent, shape=MSO_SHAPE.RECTANGLE)
        _, tf = _tb(s, x + 0.35, y0 + 0.15, w - 0.5, 0.5)
        _run(tf.paragraphs[0], head, 22, accent if k == 0 else BLUE, bold=True)
        _, tf = _tb(s, x + 0.35, y0 + 0.8, w - 0.55, h - 0.9)
        bullet_list(tf, items, size)
    # mũi tên giữa hai cột
    a = box(s, L + w + 0.15, y0 + h / 2 - 0.35, gap - 0.3, 0.7, fill=YELLOW, shape=MSO_SHAPE.RIGHT_ARROW)
    result_strip(s, "Kết quả:", result)
    return s


def panels(d, title, left, right, lh, rh, size=17):
    s = d._slide("Title Only"); d._title(s, title)
    gap = 0.5; w = (CW - gap) / 2; h = BOTTOM - TOP - 0.1
    for k, (head, items, accent) in enumerate(((lh, left, NAVY), (rh, right, BLUE))):
        x = L + k * (w + gap)
        box(s, x, TOP, w, h, fill=LIGHT)
        box(s, x, TOP, w, 0.7, fill=accent, radius=0.15)
        _, tf = _tb(s, x + 0.3, TOP + 0.1, w - 0.5, 0.5, MSO_ANCHOR.MIDDLE)
        _run(tf.paragraphs[0], head, 22, WHITE, bold=True)
        _, tf = _tb(s, x + 0.3, TOP + 0.95, w - 0.5, h - 1.05)
        bullet_list(tf, items, size, space=12)
    return s


# ---------------- nội dung ----------------
def build():
    d = Deck(os.path.join(ROOT, "huit-pptx", "assets", "huit-template.pptx"))

    # 1. Bìa
    d.title_slide("Nhận diện URL lừa đảo (Phishing URL) bằng học máy",
                  "Báo cáo môn học: Học máy cho bảo mật",
                  ["Giảng viên hướng dẫn: ThS. Hoàng Quốc Việt"])

    # 2. Đặt vấn đề
    d.cards("Đặt vấn đề và mục tiêu", [
        ("Phishing qua link", "Kẻ gian tạo URL gần giống ngân hàng, ví điện tử, mạng xã hội để lừa lấy tài khoản, OTP"),
        ("Bản cũ chưa đáng tin", "Random Forest chỉ đạt Accuracy 84.64%, F1 74.48%; gần như không nhận ra URL Việt Nam"),
        ("Mục tiêu", "Tìm và sửa lỗi bản cũ, đánh giá trung thực hơn, xây dựng app kiểm tra URL thực tế"),
    ], size=18)

    # 3. Tổng quan thay đổi
    d.table("Bản mới khác gì bản cũ", [
        ["Hạng mục", "Bản cũ", "Bản mới"],
        ["Mô hình chính", "Random Forest (18 đặc trưng)", "Hybrid: XGBoost + xác suất SVM"],
        ["SVM", "SGDClassifier trên 18 đặc trưng", "LinearSVC trên TF-IDF n-gram của URL"],
        ["Dữ liệu", "549,346 dòng, lệch dòng, 7.67% trùng", "526,182 URL duy nhất, khớp 100%"],
        ["Cách chia dữ liệu", "Ngẫu nhiên 80/20", "Theo tên miền 70/10/20"],
        ["Ngưỡng phân loại", "0.35 (GUI) / 0.5 (đánh giá)", "Chọn trên validation (Hybrid 0.78)"],
        ["URL Việt Nam", "Không hỗ trợ", "+18,993 URL PhishVN, whitelist VN"],
    ], size=16, col_widths=[2.6, 4.3, 4.6])

    # 4. Lỗi 1
    problem_fix(d, "Lỗi 1: đặc trưng lệch dòng với nhãn",
                ["Trích đặc trưng song song theo khối rồi ghép sai thứ tự",
                 "Chỉ 48% dòng có url_length khớp với URL của chính nó",
                 "Khoảng 8% mẫu mang nhãn sai → mô hình học trên dữ liệu nhiễu"],
                ["Dùng Pool.map: chạy song song nhưng giữ nguyên thứ tự",
                 "Kiểm tra url_length == độ dài URL cho mọi dòng, pipeline dừng nếu lệch",
                 "Hiện tại khớp 100%"],
                "Random Forest F1 74.48% → 80.08%, ROC-AUC 91.80% → 94.98%")

    # 5. Lỗi 2
    problem_fix(d, "Lỗi 2: URL trùng và rò rỉ tên miền",
                ["42,154 URL trùng (7.67%): cùng URL ở cả tập train và test",
                 "Chia ngẫu nhiên: cùng tên miền nằm ở cả 2 tập → mô hình \"nhớ\" tên miền",
                 "Cùng mô hình TF-IDF: chia ngẫu nhiên 98.2%, tên miền mới chỉ 92.0%"],
                ["Loại dòng trùng và mâu thuẫn nhãn → 507,189 URL duy nhất",
                 "Chia theo tên miền (GroupShuffleSplit) 70/10/20",
                 "Tập test 94,810 URL, không tên miền nào xuất hiện khi train"],
                "Điểm thấp hơn nhưng trung thực: RF F1 80.08% → 72.06% khi gặp tên miền mới")

    # 6. Lỗi 3 - sơ đồ Hybrid
    s = d._slide("Title Only"); d._title(s, "Lỗi 3: SVM yếu → TF-IDF và Hybrid")
    tw = 4.3
    box(s, L, TOP, tw, 3.65, fill=LIGHT)
    box(s, L, TOP, 0.12, 3.65, fill=RED, shape=MSO_SHAPE.RECTANGLE)
    _, tf = _tb(s, L + 0.35, TOP + 0.15, tw - 0.5, 0.5)
    _run(tf.paragraphs[0], "Bản cũ mắc lỗi", 22, RED, bold=True)
    _, tf = _tb(s, L + 0.35, TOP + 0.8, tw - 0.55, 2.8)
    bullet_list(tf, ["SVM tuyến tính trên chỉ 18 đặc trưng: Recall 36.81%, bỏ sót 63% phishing",
                     "18 đặc trưng đã chạm giới hạn: RF/XGBoost F1 ≈ 73%"], 17)
    # sơ đồ
    gx = L + tw + 0.5
    _, tf = _tb(s, gx, TOP - 0.05, R - gx, 0.45)
    _run(tf.paragraphs[0], "Cách sửa: mô hình Hybrid (stacking)", 20, BLUE, bold=True)
    u = box(s, gx, 3.35, 1.1, 0.8, fill=NAVY); box_text(u, ["URL"], 18, WHITE)
    f18 = box(s, gx + 1.55, 2.6, 2.35, 0.95, fill=PALE, line=BLUE); box_text(f18, ["18 đặc trưng", "cấu trúc URL"], 15)
    svm = box(s, gx + 1.55, 3.95, 2.35, 1.15, fill=PALE, line=BLUE)
    box_text(svm, ["TF-IDF n-gram", "ký tự + từ", "→ LinearSVC"], 15)
    hy = box(s, gx + 4.35, 3.2, 2.05, 1.1, fill=BLUE); box_text(hy, ["XGBoost", "(Hybrid)"], 17, WHITE)
    arrow(s, gx + 1.1, 3.75, gx + 1.55, 3.07)
    arrow(s, gx + 1.1, 3.75, gx + 1.55, 4.52)
    arrow(s, gx + 3.9, 3.07, gx + 4.35, 3.55)
    arrow(s, gx + 3.9, 4.52, gx + 4.35, 3.95)
    _, tf = _tb(s, gx + 1.55, 5.12, 2.35, 0.4)
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    _run(p, "xác suất SVM làm đặc trưng thứ 19", 12, MUTED)
    out = box(s, gx + 4.35, 4.65, 2.05, 0.85, fill=YELLOW); box_text(out, ["≥ 0.78 → PHISHING"], 15, BLACK)
    arrow(s, gx + 5.375, 4.3, gx + 5.375, 4.65)
    result_strip(s, "Kết quả:", "SVM Recall 36.81% → 91.02%; Hybrid F1 93.61%, ROC-AUC 99.15%")

    # 7. Lỗi 4
    problem_fix(d, "Lỗi 4: ngưỡng và định dạng URL lệch",
                ["Đánh giá dùng ngưỡng 0.5 nhưng GUI dùng 0.35",
                 "Ở ngưỡng 0.35, Precision RF chỉ 48%: cứ 2 cảnh báo có 1 cảnh báo sai",
                 "Dataset gần như không có http(s)://, người dùng thì có → đặc trưng bị lệch"],
                ["Ngưỡng từng mô hình chọn để F1 cao nhất trên tập validation",
                 "Lưu ngưỡng trong model_meta.json, GUI đọc trực tiếp",
                 "normalize_url() bỏ http(s):// cả lúc huấn luyện và dự đoán"],
                "Precision mô hình chính 70.70% → 94.96%; báo nhầm 10,203 → 1,132")

    # 8. Lỗi 5 - URL Việt Nam
    s = d._slide("Title Only"); d._title(s, "Lỗi 5: không nhận ra URL Việt Nam")
    stats = [("77.80%", "F1 trên URL Việt Nam", "trước: 44.91%"),
             ("142", "trang VN an toàn bị báo nhầm", "trước: 1,167"),
             ("18,993", "URL Việt Nam bổ sung từ PhishVN", "tier gold + silver, CC BY 4.0")]
    w = (CW - 0.6) / 3
    for i, (v, lab, sub) in enumerate(stats):
        x = L + i * (w + 0.3)
        box(s, x, TOP, w, 3.55, fill=LIGHT)
        _, tf = _tb(s, x + 0.3, TOP + 0.3, w - 0.5, 1.2, MSO_ANCHOR.BOTTOM)
        _run(tf.paragraphs[0], v, 60, BLUE, bold=True)
        _, tf = _tb(s, x + 0.3, TOP + 1.7, w - 0.5, 1.0)
        _run(tf.paragraphs[0], lab, 18, BLACK, bold=True)
        _, tf = _tb(s, x + 0.3, TOP + 2.7, w - 0.5, 0.6)
        _run(tf.paragraphs[0], sub, 16, MUTED)
    result_strip(s, "Cách sửa:", "thêm dữ liệu PhishVN, ~60 tên miền chính chủ VN, 21 thương hiệu, 14 từ khóa")

    # 9. Lỗi 6 - mã nguồn
    s = d._slide("Title Only"); d._title(s, "Lỗi 6: mã nguồn trùng ở 3 nơi")
    lw = 4.3
    _, tf = _tb(s, L, TOP - 0.05, lw, 0.45)
    _run(tf.paragraphs[0], "Bản cũ: 3 bản sao", 20, RED, bold=True)
    for i, name in enumerate(["gui_app.py", "train_models.py", "notebook"]):
        b = box(s, L, 2.6 + i * 0.95, lw, 0.75, fill=LIGHT, line=RED)
        box_text(b, [name, "hàm đặc trưng riêng"], 16)
    _, tf = _tb(s, L, 5.45, lw, 0.45)
    _run(tf.paragraphs[0], "→ 3 bản đã lệch nhau theo thời gian", 14, MUTED)
    rx = L + lw + 0.9
    _, tf = _tb(s, rx, TOP - 0.05, R - rx, 0.45)
    _run(tf.paragraphs[0], "Bản mới: một nguồn duy nhất", 20, BLUE, bold=True)
    core = box(s, rx, 3.35, 2.6, 1.3, fill=YELLOW)
    box_text(core, ["url_features.py", "18 đặc trưng, whitelist"], 16, BLACK, bold_first=True)
    users = ["train_models.py", "phishing_model.py", "gui_app.py", "notebook"]
    ux = rx + 3.35; uw = R - ux
    for i, name in enumerate(users):
        y = 2.55 + i * 0.8
        b = box(s, ux, y, uw, 0.62, fill=PALE, line=BLUE); box_text(b, [name], 16)
        arrow(s, rx + 2.6, 4.0, ux, y + 0.31, color=BLUE, width=1.75)
    a = box(s, L + lw + 0.15, 3.65, 0.6, 0.7, fill=YELLOW, shape=MSO_SHAPE.RIGHT_ARROW)
    result_strip(s, "Kết quả:", "Bỏ ~340 dòng code trùng trong GUI; đặc trưng lúc train và lúc dự đoán luôn giống nhau")

    # 10. Từng bước cải thiện
    steps = ["Bản cũ", "Sửa lệch dòng", "Loại URL trùng", "Chia theo tên miền", "TF-IDF + LR",
             "SVM + ngưỡng", "Hybrid", "+ Dữ liệu VN"]
    f1 = [74.48, 80.08, 75.85, 72.06, 84.94, 91.16, 92.83, 93.61]
    s = d.chart("F1 tăng qua từng bước cải thiện", "bar", steps[::-1], {"F1 (%)": [round(v * 100) for v in f1[::-1]]},
                notes_bullets=["Bước 2–3 giảm vì cách đánh giá khắt khe hơn, không phải mô hình kém đi",
                               "Bước nhảy lớn nhất: chuyển sang TF-IDF trên chuỗi URL",
                               "Hybrid kết hợp cả hai → F1 cao nhất 93.61%"], size=14)
    _style_chart(s, '0"."00', maxv=10000)

    # 11. Kết quả trước / sau
    s = d._slide("Title Only"); d._title(s, "Kết quả: F1 tăng từ 74.48% lên 93.61%")
    metrics = [("Accuracy", "84.64%", "96.93%"), ("F1-Score", "74.48%", "93.61%"), ("ROC-AUC", "91.80%", "99.15%")]
    w = (CW - 0.6) / 3
    for i, (m, old, new) in enumerate(metrics):
        x = L + i * (w + 0.3)
        box(s, x, TOP, w, 3.6, fill=LIGHT)
        _, tf = _tb(s, x + 0.3, TOP + 0.2, w - 0.5, 0.5)
        _run(tf.paragraphs[0], m, 22, NAVY, bold=True)
        _, tf = _tb(s, x + 0.3, TOP + 0.8, w - 0.5, 1.2, MSO_ANCHOR.MIDDLE)
        _run(tf.paragraphs[0], new, 60, BLUE, bold=True)
        _, tf = _tb(s, x + 0.3, TOP + 2.2, w - 0.5, 0.9)
        p = tf.paragraphs[0]
        _run(p, "Bản cũ: " + old, 18, MUTED)
    result_strip(s, "Lỗi giảm:", "báo nhầm 10,203 → 1,132 · bỏ sót 6,669 → 1,778 · test trên tên miền mới")

    # 12. So sánh 4 mô hình
    s = d.chart("Hybrid dẫn đầu trong 4 mô hình", "column",
                ["Random Forest", "XGBoost", "SVM (TF-IDF)", "Hybrid"],
                {"F1 toàn bộ test (%)": [7487, 7527, 9127, 9361],
                 "F1 URL Việt Nam (%)": [6304, 6317, 7299, 7780]},
                notes_bullets=["Test: 94,810 URL tên miền mới, trong đó 4,229 URL Việt Nam",
                               "SVM trên TF-IDF mạnh nhất trong 3 mô hình đơn",
                               "RF, XGBoost chỉ dùng 18 đặc trưng → giữ để đối chứng",
                               "Hybrid: ROC-AUC 99.15%; Accuracy trên URL VN 93.62%"], size=14)
    _style_chart(s, '0"."00', maxv=10000)

    # 13. Demo
    s = d._slide("Title Only"); d._title(s, "Demo ứng dụng kiểm tra URL")
    iw = 6.7
    from PIL import Image
    with Image.open(SHOT) as im:
        ar = im.width / im.height
    ih = iw / ar
    pic = s.shapes.add_picture(SHOT, Inches(R - iw), Inches(TOP), Inches(iw), Inches(ih))
    pic.line.color.rgb = NAVY; pic.line.width = Pt(1)
    _, tf = _tb(s, R - iw, TOP + ih + 0.05, iw, 0.4)
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    _run(p, "Kết quả với URL giả mạo vietcornbank-xacminh.com/dangnhap", 12, MUTED)
    tw = CW - iw - 0.4
    _, tf = _tb(s, L, TOP - 0.05, tw, 0.45)
    _run(tf.paragraphs[0], "Chức năng", 20, BLUE, bold=True)
    _, tf = _tb(s, L, TOP + 0.5, tw, 2.3)
    bullet_list(tf, ["Kiểm tra từng URL: 18 đặc trưng, xác suất 4 mô hình, yếu tố rủi ro",
                     "Tự giải mã link rút gọn",
                     "Kiểm tra hàng loạt CSV/Excel, xuất kết quả"], 16, space=6)
    _, tf = _tb(s, L, TOP + 2.95, tw, 0.45)
    _run(tf.paragraphs[0], "Kịch bản demo", 20, BLUE, bold=True)
    _, tf = _tb(s, L, TOP + 3.45, tw, 1.5)
    for i, (u, ok) in enumerate([("huit.edu.vn", "An toàn"), ("vietcornbank-xacminh.com", "Phishing"),
                                 ("google.com@evil-site.ru", "Phishing"), ("tiktok.com/@vtv24news", "An toàn")]):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(4)
        _run(p, f"{i + 1}. {u}  ", 16, BLACK)
        _run(p, "→ " + ok, 16, RED if ok == "Phishing" else BLUE, bold=True)

    # 14. Hạn chế & hướng phát triển
    panels(d, "Hạn chế và hướng phát triển",
              ["Precision trên URL VN (76.91%) thấp hơn mức chung (94.96%): ít dữ liệu phishing VN",
               "RF, XGBoost Recall chỉ 69–73%: 18 đặc trưng đã chạm giới hạn",
               "Nhãn PhishVN gồm cả cờ bạc, lừa đảo đầu tư",
               "Lỗi báo nhầm '@' ở đường dẫn (tiktok.com/@...): đã phát hiện và sửa"],
              ["Thu thập thêm URL lừa đảo Việt Nam",
               "Bổ sung thông tin ngoài URL: tuổi tên miền, nội dung trang",
               "Tăng regularization cho SVM (AUC train 0.998, test 0.985)",
               "Đóng gói thành tiện ích trình duyệt"],
              "Hạn chế", "Hướng phát triển")

    # 15. Cảm ơn
    d.closing("Cảm ơn thầy và các bạn!", sub="Hỏi – Đáp")

    d.save(OUT)
    print("Đã lưu", OUT)


def _style_chart(s, fmt, maxv=None):
    from pptx.enum.chart import XL_LABEL_POSITION
    ch = [sh for sh in s.shapes if sh.has_chart][0].chart
    pl = ch.plots[0]
    pl.data_labels.number_format = fmt
    pl.data_labels.number_format_is_linked = False
    pl.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
    pl.gap_width = 60
    if maxv:
        ch.value_axis.maximum_scale = maxv
    ch.value_axis.has_major_gridlines = False
    ch.value_axis.visible = False
    ch.category_axis.tick_labels.font.size = Pt(14)


if __name__ == "__main__":
    build()
