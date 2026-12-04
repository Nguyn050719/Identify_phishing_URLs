"""Helper dựng PPT theo mẫu HUIT. Dùng: from huit_deck import *  (thêm thư mục scripts vào sys.path)

    d = Deck()                                  # mở template, chưa xoá slide mẫu
    d.title_slide("TÊN ĐỀ TÀI", "Môn học / Báo cáo ...", ["SV: ...", "GVHD: ..."])
    d.section("PHẦN 1", "Giới thiệu")
    d.bullets("Tiêu đề", ["ý 1", ("ý con", 1), "ý 2"])
    d.two_col("Tiêu đề", ["trái..."], ["phải..."], left_head="A", right_head="B")
    d.cards("Tiêu đề", [("Mục 1","mô tả"),("Mục 2","mô tả"),("Mục 3","mô tả")])
    d.stats("Tiêu đề", [("85%","Tỉ lệ ..."),("120","Số ...")])
    d.image_text("Tiêu đề", "duong_dan.png", ["ý 1","ý 2"])
    d.table("Tiêu đề", [["Cột A","Cột B"],["1","2"]])
    d.chart("Tiêu đề", "bar", ["Q1","Q2"], {"Doanh thu":[1,2]}, notes_bullets=["nhận xét"])
    d.closing("CẢM ƠN QUÝ THẦY CÔ VÀ CÁC BẠN ĐÃ LẮNG NGHE!")
    d.save("out.pptx")                          # tự xoá toàn bộ slide mẫu của template
"""
import os
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "..", "assets", "huit-template.pptx")

NAVY = RGBColor(0x03, 0x4E, 0xA2)   # xanh đậm chính thức
BLUE = RGBColor(0x20, 0x72, 0xB7)   # xanh chủ đạo (nền slide nhấn mạnh)
SKY = RGBColor(0x4C, 0xC4, 0xEB)    # xanh nhạt
YELLOW = RGBColor(0xFE, 0xC0, 0x1D) # vàng nhấn
RED = RGBColor(0xED, 0x1C, 0x24)    # đỏ (chỉ cho tiêu đề bìa / điểm cần chú ý)
BLACK = RGBColor(0x26, 0x26, 0x26)
GRAY = RGBColor(0xE7, 0xE6, 0xE6)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
FONT = "Arial"

# Vùng nội dung an toàn (inch) — header xanh cao 0.78, footer từ y=7.2
L, R = 0.92, 12.42
CW = R - L
TOP, BOTTOM = 2.0, 6.95


def _run(p, text, size, color=BLACK, bold=False, italic=False):
    r = p.add_run(); r.text = text
    f = r.font; f.name = FONT; f.size = Pt(size); f.bold = bold; f.italic = italic
    f.color.rgb = color
    return r


def _tb(slide, x, y, w, h, anchor=MSO_ANCHOR.TOP):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame; tf.word_wrap = True; tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    return tb, tf


class Deck:
    def __init__(self, template=TEMPLATE):
        self.prs = Presentation(template)
        self._n_samples = len(self.prs.slides)
        self.layouts = {l.name: l for l in self.prs.slide_layouts}

    # ---------- nội bộ ----------
    def _slide(self, layout):
        return self.prs.slides.add_slide(self.layouts[layout])

    def _title(self, s, text, color=NAVY):
        t = s.shapes.title
        t.text_frame.clear()
        p = t.text_frame.paragraphs[0]
        _run(p, text.upper(), 32, color, bold=True)
        t.text_frame.word_wrap = True
        t.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        return t

    def _drop_empty(self, s):
        for ph in list(s.placeholders):
            if ph.placeholder_format.type is not None and ph.has_text_frame and not ph.text_frame.text.strip() \
               and ph != s.shapes.title and ph.placeholder_format.idx != 12 :
                ph._element.getparent().remove(ph._element)

    def notes(self, s, text):
        s.notes_slide.notes_text_frame.text = text

    # ---------- các loại slide ----------
    def title_slide(self, title, subtitle="", lines=()):
        s = self._slide("Title Slide")
        _, tf = _tb(s, 1.2, 1.2, 10.9, 1.6, MSO_ANCHOR.MIDDLE)
        p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
        _run(p, title.upper(), 36, RED, bold=True)
        if subtitle:
            _, tf = _tb(s, 1.2, 2.9, 10.9, 0.9, MSO_ANCHOR.MIDDLE)
            p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
            _run(p, subtitle, 24, NAVY, bold=True)
        if lines:
            _, tf = _tb(s, 1.2, 3.9, 10.9, 1.5)
            for i, ln in enumerate(lines):
                p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
                p.alignment = PP_ALIGN.CENTER
                _run(p, ln, 18, BLACK, bold=(i == 0))
        return s

    def section(self, label, title):
        """Slide chuyển phần: nền xanh, chữ trắng."""
        s = self._slide("Blank")
        bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(0.78), self.prs.slide_width, Inches(6.42))
        bg.fill.solid(); bg.fill.fore_color.rgb = BLUE; bg.line.fill.background()
        _, tf = _tb(s, L, 2.6, CW, 0.7, MSO_ANCHOR.BOTTOM)
        _run(tf.paragraphs[0], label.upper(), 24, YELLOW, bold=True)
        _, tf = _tb(s, L, 3.3, CW, 1.6)
        _run(tf.paragraphs[0], title.upper(), 40, WHITE, bold=True)
        return s

    def bullets(self, title, items, size=20):
        """items: str hoặc (str, level). Tối đa ~6 ý, mỗi ý ≤ 2 dòng."""
        s = self._slide("Title and Content")
        self._title(s, title)
        body = [ph for ph in s.placeholders if ph.placeholder_format.idx == 1][0]
        tf = body.text_frame; tf.clear(); tf.word_wrap = True
        for i, it in enumerate(items):
            text, lvl = (it, 0) if isinstance(it, str) else it
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.level = lvl
            p.space_after = Pt(8)
            _run(p, text, size - 2 * lvl, BLACK)
        return s

    def two_col(self, title, left, right, left_head="", right_head="", size=18):
        s = self._slide("Title Only")
        self._title(s, title)
        w = (CW - 0.5) / 2
        for k, (head, items) in enumerate(((left_head, left), (right_head, right))):
            x = L + k * (w + 0.5); y = TOP
            if head:
                _, tf = _tb(s, x, y, w, 0.5)
                _run(tf.paragraphs[0], head, 22, BLUE, bold=True); y += 0.65
            _, tf = _tb(s, x, y, w, BOTTOM - y)
            for i, it in enumerate(items):
                p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
                p.space_after = Pt(8)
                _run(p, "• " + it, size)
        return s

    def cards(self, title, cards, size=18):
        """2–4 thẻ ngang: (tiêu đề thẻ, mô tả)."""
        s = self._slide("Title Only")
        self._title(s, title)
        n = len(cards); gap = 0.35
        w = (CW - gap * (n - 1)) / n
        palette = [BLUE, SKY, YELLOW, NAVY]
        for i, (h, d) in enumerate(cards):
            x = L + i * (w + gap)
            c = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(TOP), Inches(w), Inches(3.9))
            c.adjustments[0] = 0.04
            c.fill.solid(); c.fill.fore_color.rgb = RGBColor(0xF2, 0xF6, 0xFB); c.line.fill.background()
            badge = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x + 0.25), Inches(TOP + 0.25), Inches(0.6), Inches(0.6))
            badge.fill.solid(); badge.fill.fore_color.rgb = palette[i % 4]; badge.line.fill.background()
            btf = badge.text_frame; btf.vertical_anchor = MSO_ANCHOR.MIDDLE
            bp = btf.paragraphs[0]; bp.alignment = PP_ALIGN.CENTER
            _run(bp, str(i + 1), 20, WHITE if i % 4 != 2 and i % 4 != 1 else BLACK, bold=True)
            _, tf = _tb(s, x + 0.2, TOP + 1.05, w - 0.4, 0.8, MSO_ANCHOR.TOP)
            _run(tf.paragraphs[0], h, 20, NAVY, bold=True)
            _, tf = _tb(s, x + 0.2, TOP + 1.85, w - 0.4, 2.0)
            _run(tf.paragraphs[0], d, size, BLACK)
        return s

    def stats(self, title, stats):
        """2–4 số liệu lớn: (giá trị, nhãn)."""
        s = self._slide("Title Only")
        self._title(s, title)
        n = len(stats); w = CW / n
        for i, (v, lab) in enumerate(stats):
            x = L + i * w
            _, tf = _tb(s, x, 2.7, w - 0.2, 1.4, MSO_ANCHOR.BOTTOM)
            _run(tf.paragraphs[0], v, 60, BLUE, bold=True)
            _, tf = _tb(s, x, 4.2, w - 0.4, 1.6)
            _run(tf.paragraphs[0], lab, 18, BLACK)
        return s

    def image_text(self, title, image, items, size=18, image_left=False):
        s = self._slide("Title Only")
        self._title(s, title)
        tw, iw = 5.8, 5.2
        tx, ix = (L + iw + 0.5, L) if image_left else (L, L + tw + 0.5)
        _, tf = _tb(s, tx, TOP, tw, BOTTOM - TOP)
        for i, it in enumerate(items):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.space_after = Pt(8); _run(p, "• " + it, size)
        from PIL import Image
        with Image.open(image) as im: ar = im.width / im.height
        h = min(BOTTOM - TOP, iw / ar); w = h * ar
        s.shapes.add_picture(image, Inches(ix), Inches(TOP), Inches(w), Inches(h))
        return s

    def table(self, title, rows, size=14, col_widths=None):
        """rows[0] là hàng tiêu đề. Tối đa ~7 hàng × 5 cột trên 1 slide."""
        s = self._slide("Title Only")
        self._title(s, title)
        nr, nc = len(rows), len(rows[0])
        h = min(0.55 * nr, BOTTOM - TOP)
        gt = s.shapes.add_table(nr, nc, Inches(L), Inches(TOP), Inches(CW), Inches(h)).table
        for c in range(nc):
            if col_widths: gt.columns[c].width = Inches(col_widths[c])
        for r in range(nr):
            for c in range(nc):
                cell = gt.cell(r, c); cell.text = ""
                p = cell.text_frame.paragraphs[0]
                head = r == 0
                _run(p, str(rows[r][c]), size, WHITE if head else BLACK, bold=head)
                cell.fill.solid()
                cell.fill.fore_color.rgb = BLUE if head else (WHITE if r % 2 else RGBColor(0xEA, 0xF2, 0xFA))
                cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        return s

    def chart(self, title, kind, categories, series, notes_bullets=(), size=14):
        """kind: bar | column | line | pie. series: {tên: [giá trị]}. Biểu đồ bên trái, nhận xét bên phải."""
        s = self._slide("Title Only")
        self._title(s, title)
        cd = CategoryChartData(); cd.categories = categories
        for k, v in series.items(): cd.add_series(k, v)
        t = {"bar": XL_CHART_TYPE.BAR_CLUSTERED, "column": XL_CHART_TYPE.COLUMN_CLUSTERED,
             "line": XL_CHART_TYPE.LINE_MARKERS, "pie": XL_CHART_TYPE.PIE}[kind]
        w = CW if not notes_bullets else 7.2
        gf = s.shapes.add_chart(t, Inches(L), Inches(TOP), Inches(w), Inches(BOTTOM - TOP), cd)
        ch = gf.chart
        ch.font.size = Pt(size); ch.font.name = FONT
        ch.has_legend = len(series) > 1 or kind == "pie"
        if ch.has_legend:
            ch.legend.position = XL_LEGEND_POSITION.BOTTOM; ch.legend.include_in_layout = False
        cols = [BLUE, YELLOW, SKY, NAVY, RED]
        if kind == "pie":
            pl = ch.plots[0]; pl.has_data_labels = True
            pl.data_labels.font.size = Pt(size); pl.data_labels.number_format = "0%"; pl.data_labels.show_percentage = True; pl.data_labels.show_value = False
            for i in range(len(categories)):
                pt = pl.series[0].points[i]; pt.format.fill.solid(); pt.format.fill.fore_color.rgb = cols[i % 5]
        else:
            pl = ch.plots[0]; pl.has_data_labels = True; pl.data_labels.font.size = Pt(size - 2)
            for i, se in enumerate(pl.series):
                if kind == "line":
                    se.format.line.color.rgb = cols[i % 5]
                else:
                    se.format.fill.solid(); se.format.fill.fore_color.rgb = cols[i % 5]
            ch.value_axis.major_gridlines.format.line.color.rgb = GRAY
            ch.value_axis.minimum_scale = 0
        if notes_bullets:
            _, tf = _tb(s, L + w + 0.4, TOP, CW - w - 0.4, BOTTOM - TOP)
            for i, it in enumerate(notes_bullets):
                p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
                p.space_after = Pt(8); _run(p, "• " + it, 16)
        return s

    def closing(self, text="CẢM ƠN QUÝ THẦY CÔ VÀ CÁC BẠN ĐÃ LẮNG NGHE!", sub=""):
        s = self._slide("Blank")
        bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(0.78), self.prs.slide_width, Inches(6.42))
        bg.fill.solid(); bg.fill.fore_color.rgb = BLUE; bg.line.fill.background()
        _, tf = _tb(s, 1.5, 2.5, 10.3, 1.8, MSO_ANCHOR.MIDDLE)
        p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
        _run(p, text.upper(), 36, YELLOW, bold=True)
        if sub:
            _, tf = _tb(s, 1.5, 4.4, 10.3, 0.8)
            p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
            _run(p, sub, 20, WHITE)
        return s

    # ---------- lưu ----------
    def save(self, path):
        """Xoá các slide mẫu gốc của template (chỉ giữ slide mới thêm) rồi lưu."""
        lst = self.prs.slides._sldIdLst
        for sldId in list(lst)[: self._n_samples]:
            self.prs.part.drop_rel(sldId.rId)
            lst.remove(sldId)
        self.prs.save(path)
