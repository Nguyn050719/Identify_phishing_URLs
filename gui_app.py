import os
import sys
import re
import math
from collections import Counter
import warnings
import urllib.parse
import pandas as pd
import numpy as np
import joblib
import tldextract
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from rapidfuzz.distance import Levenshtein

warnings.filterwarnings("ignore")

try:
    import customtkinter as ctk
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    USE_CTK = True
except ImportError:
    USE_CTK = False

from url_features import (
    OFFICIAL_LEGITIMATE_DOMAINS, SHORTENING_SERVICES, SECURITY_KEYWORDS, TARGETED_BRANDS,
    FEATURE_COLUMNS, extract_features, unshorten_url, normalize_url
)
from phishing_model import PhishingPredictor, MODEL_ORDER

MODEL_DISPLAY_NAMES = {
    "Random Forest": "Random Forest",
    "XGBoost": "XGBoost",
    "SVM": "SVM (TF-IDF chuỗi URL)",
    "Hybrid": "Hybrid (18 đặc trưng + SVM) - Mô hình chính",
}


class PhishingDetectorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing URL Detector")
        self.root.geometry("1100x800")
        self.root.resizable(True, True)

        self.models_dir = "models"
        self.models = {}
        self.predictor = None
        self.batch_df_result = None
        self.load_models()

        self.setup_ui()

    def load_models(self):
        # Random Forest, XGBoost (18 đặc trưng), SVM (TF-IDF chuỗi URL), Hybrid (stacking)
        self.predictor = PhishingPredictor(self.models_dir)
        self.models = self.predictor.models

    def setup_ui(self):
        if USE_CTK:
            self.setup_ctk_ui()
        else:
            self.setup_standard_ui()

    def setup_ctk_ui(self):
        # Header Frame
        header_frame = ctk.CTkFrame(self.root, corner_radius=10, fg_color="#1f2937")
        header_frame.pack(fill="x", padx=15, pady=(15, 10))

        title_label = ctk.CTkLabel(
            header_frame, 
            text="HỆ THỐNG TỰ ĐỘNG NHẬN DIỆN & PHÂN LOẠI PHISHING URL", 
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#60a5fa"
        )
        title_label.pack(pady=12)

        # Tabview navigation
        self.tabview = ctk.CTkTabview(self.root, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.tab_single = self.tabview.add("Kiểm tra URL Đơn lẻ")
        self.tab_batch = self.tabview.add("Kiểm tra Hàng loạt (File CSV/Excel)")

        self.setup_tab_single()
        self.setup_tab_batch()

    def setup_tab_single(self):
        input_frame = ctk.CTkFrame(self.tab_single, corner_radius=10)
        input_frame.pack(fill="x", padx=10, pady=10)

        url_label = ctk.CTkLabel(input_frame, text="Nhập đường link (URL) cần kiểm tra:", font=ctk.CTkFont(size=14, weight="bold"))
        url_label.pack(anchor="w", padx=15, pady=(10, 5))

        entry_container = ctk.CTkFrame(input_frame, fg_color="transparent")
        entry_container.pack(fill="x", padx=15, pady=(0, 10))

        self.url_entry = ctk.CTkEntry(
            entry_container, 
            placeholder_text="Ví dụ: http://192.168.1.1/paypal/login.php hoặc https://google.com",
            font=ctk.CTkFont(size=13),
            height=40
        )
        self.url_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        btn_analyze = ctk.CTkButton(
            entry_container, 
            text="KIỂM TRA URL", 
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            height=40,
            command=self.analyze_url
        )
        btn_analyze.pack(side="right")

        sample_frame = ctk.CTkFrame(input_frame, fg_color="transparent")
        sample_frame.pack(fill="x", padx=15, pady=(0, 10))
        
        lbl_samples = ctk.CTkLabel(sample_frame, text="URL Mẫu kiểm thử nhanh:", font=ctk.CTkFont(size=12), text_color="#9ca3af")
        lbl_samples.pack(side="left", padx=(0, 10))

        samples = [
            ("Phishing IP Mẫu", "http://192.168.1.1/paypal.com/cgi-bin/webscr/login.php"),
            ("Phishing Shortener", "https://bit.ly/3xYz12_paypal_secure_update"),
            ("Google Translate", "https://translate.google.com/?sl=vi&tl=en&text=nh%E1%BA%ADn%20di%E1%BB%87n%20url%20l%E1%BB%ABa%20%C4%91%E1%BA%A3o&op=translate"),
            ("Legitimate Good", "https://google.com")
        ]

        for label, url in samples:
            btn = ctk.CTkButton(
                sample_frame, 
                text=label, 
                font=ctk.CTkFont(size=11), 
                fg_color="#374151", 
                hover_color="#4b5563",
                height=26,
                command=lambda u=url: self.set_sample_url(u)
            )
            btn.pack(side="left", padx=5)

        content_frame = ctk.CTkFrame(self.tab_single, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        left_panel = ctk.CTkFrame(content_frame, corner_radius=10)
        left_panel.pack(side="left", fill="both", expand=True, padx=(0, 10))

        feat_title = ctk.CTkLabel(left_panel, text="Phân tích Đặc trưng URL", font=ctk.CTkFont(size=15, weight="bold"), text_color="#38bdf8")
        feat_title.pack(anchor="w", padx=15, pady=(12, 6))

        self.features_scroll = ctk.CTkScrollableFrame(left_panel, fg_color="transparent")
        self.features_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 12))
        self.show_features_placeholder()

        right_panel = ctk.CTkFrame(content_frame, corner_radius=10)
        right_panel.pack(side="right", fill="both", expand=True)

        res_title = ctk.CTkLabel(right_panel, text="Kết quả Dự đoán Mô hình ML", font=ctk.CTkFont(size=15, weight="bold"), text_color="#38bdf8")
        res_title.pack(anchor="w", padx=15, pady=(12, 6))

        self.results_scroll = ctk.CTkScrollableFrame(right_panel, fg_color="transparent")
        self.results_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 12))
        self.show_results_placeholder()

    def show_features_placeholder(self):
        for widget in self.features_scroll.winfo_children():
            widget.destroy()
        placeholder = ctk.CTkFrame(self.features_scroll, fg_color="#1e293b", corner_radius=8)
        placeholder.pack(fill="both", expand=True, padx=10, pady=40)
        lbl = ctk.CTkLabel(
            placeholder,
            text="Hãy nhập URL và bấm 'KIỂM TRA URL'\nđể xem chi tiết 18 đặc trưng cấu trúc & bảo mật.",
            font=ctk.CTkFont(size=13),
            text_color="#94a3b8",
            justify="center"
        )
        lbl.pack(expand=True, pady=40)

    def show_results_placeholder(self):
        for widget in self.results_scroll.winfo_children():
            widget.destroy()
        
        self.alert_banner = ctk.CTkFrame(self.results_scroll, fg_color="#1e293b", corner_radius=10)
        self.alert_banner.pack(fill="x", padx=4, pady=(2, 10))

        self.alert_label = ctk.CTkLabel(
            self.alert_banner,
            text="CHƯA KIỂM TRA",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#94a3b8"
        )
        self.alert_label.pack(pady=(16, 4))

        self.alert_sublabel = ctk.CTkLabel(
            self.alert_banner,
            text="Nhập đường link và bấm kiểm tra để xem đánh giá nguy cơ",
            font=ctk.CTkFont(size=12),
            text_color="#64748b"
        )
        self.alert_sublabel.pack(pady=(0, 16))

        placeholder = ctk.CTkFrame(self.results_scroll, fg_color="#1e293b", corner_radius=8)
        placeholder.pack(fill="both", expand=True, padx=4, pady=20)
        lbl = ctk.CTkLabel(
            placeholder,
            text="Thông số dự đoán chi tiết của 4 mô hình học máy\nvà danh sách yếu tố rủi ro sẽ hiển thị tại đây.",
            font=ctk.CTkFont(size=13),
            text_color="#94a3b8",
            justify="center"
        )
        lbl.pack(expand=True, pady=30)

    def render_features_ui(self, feats, url):
        for widget in self.features_scroll.winfo_children():
            widget.destroy()

        # URL Info Card
        url_card = ctk.CTkFrame(self.features_scroll, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#334155")
        url_card.pack(fill="x", padx=4, pady=(2, 8))

        lbl_u_title = ctk.CTkLabel(url_card, text="URL ĐANG PHÂN TÍCH", font=ctk.CTkFont(size=11, weight="bold"), text_color="#64748b")
        lbl_u_title.pack(anchor="w", padx=12, pady=(8, 2))

        lbl_u_val = ctk.CTkLabel(url_card, text=url, font=ctk.CTkFont(size=12, weight="bold"), text_color="#38bdf8", wraplength=430, justify="left")
        lbl_u_val.pack(anchor="w", padx=12, pady=(0, 6))

        if feats.get('unshortened_url'):
            dest_frame = ctk.CTkFrame(url_card, fg_color="#1e293b", corner_radius=6)
            dest_frame.pack(fill="x", padx=10, pady=(0, 8))
            lbl_dest_t = ctk.CTkLabel(dest_frame, text="URL Đích giải mã:", font=ctk.CTkFont(size=11), text_color="#94a3b8")
            lbl_dest_t.pack(side="left", padx=8, pady=4)
            lbl_dest_v = ctk.CTkLabel(dest_frame, text=feats['unshortened_url'], font=ctk.CTkFont(size=11, weight="bold"), text_color="#34d399", wraplength=290, justify="left")
            lbl_dest_v.pack(side="left", padx=4, pady=4)

        def add_section_header(title):
            h_lbl = ctk.CTkLabel(self.features_scroll, text=title.upper(), font=ctk.CTkFont(size=11, weight="bold"), text_color="#64748b")
            h_lbl.pack(anchor="w", padx=6, pady=(10, 4))

        def add_feature_row(name, val, badge=None, badge_type="neutral"):
            row = ctk.CTkFrame(self.features_scroll, fg_color="#1e293b", corner_radius=6)
            row.pack(fill="x", padx=4, pady=2)

            lbl_name = ctk.CTkLabel(row, text=name, font=ctk.CTkFont(size=12), text_color="#cbd5e1")
            lbl_name.pack(side="left", padx=10, pady=6)

            right_f = ctk.CTkFrame(row, fg_color="transparent")
            right_f.pack(side="right", padx=10, pady=4)

            if badge:
                colors = {
                    "danger": ("#7f1d1d", "#fca5a5"),
                    "warning": ("#78350f", "#fde68a"),
                    "success": ("#065f46", "#6ee7b7"),
                    "info": ("#1e3a8a", "#93c5fd"),
                    "neutral": ("#334155", "#94a3b8")
                }
                bg, fg = colors.get(badge_type, colors["neutral"])
                b_lbl = ctk.CTkLabel(right_f, text=f" {badge} ", font=ctk.CTkFont(size=11, weight="bold"),
                                     fg_color=bg, text_color=fg, corner_radius=4)
                b_lbl.pack(side="right", padx=(6, 0))

            lbl_v = ctk.CTkLabel(right_f, text=str(val), font=ctk.CTkFont(size=12, weight="bold"), text_color="#f8fafc")
            lbl_v.pack(side="right")

        # Section 1: Cấu trúc & Ký tự URL
        add_section_header("Cấu trúc & Ký tự URL")
        add_feature_row("Độ dài URL (Unquoted)", f"{feats['url_length']} ký tự")
        add_feature_row("Độ dài Host + Path", f"{feats['host_path_length']} ký tự")
        add_feature_row("Số dấu chấm (.)", feats['count_dots'])
        add_feature_row("Số gạch ngang (-)", feats['count_hyphens'])
        add_feature_row("Số chữ số", feats['count_digits'])
        
        ratio_badge = "Cảnh báo" if feats['digit_letter_ratio'] >= 0.35 else "Bình thường"
        ratio_type = "warning" if feats['digit_letter_ratio'] >= 0.35 else "neutral"
        add_feature_row("Tỷ lệ Số / Chữ cái", feats['digit_letter_ratio'], ratio_badge, ratio_type)

        slash_badge = "Cảnh báo" if feats['abnormal_double_slash'] else "Không"
        slash_type = "danger" if feats['abnormal_double_slash'] else "neutral"
        add_feature_row("Dấu '//' bất thường", "Có" if feats['abnormal_double_slash'] else "Không", slash_badge, slash_type)

        at_badge = "Cảnh báo" if feats.get('at_in_host') else ("Ở đường dẫn" if feats['has_at_symbol'] else "Không")
        at_type = "danger" if feats.get('at_in_host') else "neutral"
        add_feature_row("Sử dụng ký tự '@'", "Có" if feats['has_at_symbol'] else "Không", at_badge, at_type)

        # Section 2: Tên miền & Kỹ thuật
        add_section_header("Tên miền & Kỹ thuật")
        sub_abuse_badge = "Cảnh báo (>3 cấp)" if feats['subdomain_abuse'] else "Bình thường"
        sub_abuse_type = "danger" if feats['subdomain_abuse'] else "neutral"
        add_feature_row("Số cấp Sub-domain", feats['subdomain_count'], sub_abuse_badge, sub_abuse_type)

        ip_badge = "Địa chỉ IP" if feats['has_ip'] else "Domain chuẩn"
        ip_type = "danger" if feats['has_ip'] else "neutral"
        add_feature_row("Sử dụng IP trực tiếp", "Có" if feats['has_ip'] else "Không", ip_badge, ip_type)

        short_badge = "Rút gọn (Che giấu URL)" if feats['is_shortened'] else "Không"
        short_type = "warning" if feats['is_shortened'] else "neutral"
        add_feature_row("Liên kết rút gọn", "Có" if feats['is_shortened'] else "Không", short_badge, short_type)

        official_badge = "Chính chủ Uy tín" if feats['is_official_domain'] else "Thông thường"
        official_type = "success" if feats['is_official_domain'] else "neutral"
        add_feature_row("Tên miền chính thức", "Có" if feats['is_official_domain'] else "Không", official_badge, official_type)

        # Section 3: Bảo mật & Phân tích Toán học
        add_section_header("Bảo mật & Phân tích Toán học")
        kw_badge = "Có từ khóa" if feats['has_security_keywords'] else "Không"
        kw_type = "warning" if feats['has_security_keywords'] else "neutral"
        add_feature_row("Từ khóa bảo mật", f"{feats['security_keyword_count']} từ", kw_badge, kw_type)

        brand_badge = "Giả mạo Brand" if feats['targets_brand'] else "Không"
        brand_type = "danger" if feats['targets_brand'] else "neutral"
        add_feature_row("Mạo danh thương hiệu", "Có" if feats['targets_brand'] else "Không", brand_badge, brand_type)

        typo_danger = (feats['brand_min_distance'] <= 2 and feats['is_official_domain'] == 0)
        typo_badge = "Nguy cơ Typosquatting" if typo_danger else "Bình thường"
        typo_type = "danger" if typo_danger else "neutral"
        add_feature_row("Khoảng cách Brand tối thiểu", feats['brand_min_distance'], typo_badge, typo_type)

        entropy_high = (feats['shannon_entropy'] >= 4.5)
        entropy_badge = "Hỗn loạn cao" if entropy_high else "Bình thường"
        entropy_type = "warning" if entropy_high else "neutral"
        add_feature_row("Độ hỗn loạn Entropy", feats['shannon_entropy'], entropy_badge, entropy_type)

    def render_results_ui(self, is_phishing, main_prob, predictions, probabilities, risk_factors):
        for widget in self.results_scroll.winfo_children():
            widget.destroy()

        # 1. Main Alert Hero Card
        if is_phishing:
            card_bg = "#450a0a"
            card_border = "#991b1b"
            title_text = "CẢNH BÁO: PHISHING URL"
            title_color = "#f87171"
            sub_text = f"Mức độ rủi ro: {main_prob*100:.1f}% | Khuyến cáo không truy cập hoặc nhập thông tin"
            sub_color = "#fca5a5"
            bar_color = "#ef4444"
        else:
            card_bg = "#022c22"
            card_border = "#065f46"
            title_text = "LIÊN KẾT AN TOÀN"
            title_color = "#4ade80"
            sub_text = f"Mức độ tin cậy: {(1-main_prob)*100:.1f}% | Tỷ lệ rủi ro thấp ({main_prob*100:.1f}%)"
            sub_color = "#86efac"
            bar_color = "#10b981"

        hero = ctk.CTkFrame(self.results_scroll, fg_color=card_bg, corner_radius=10, border_width=1, border_color=card_border)
        hero.pack(fill="x", padx=4, pady=(2, 10))

        lbl_hero_t = ctk.CTkLabel(hero, text=title_text, font=ctk.CTkFont(size=17, weight="bold"), text_color=title_color)
        lbl_hero_t.pack(anchor="w", padx=16, pady=(12, 2))

        lbl_hero_s = ctk.CTkLabel(hero, text=sub_text, font=ctk.CTkFont(size=12), text_color=sub_color)
        lbl_hero_s.pack(anchor="w", padx=16, pady=(0, 10))

        bar = ctk.CTkProgressBar(hero, height=8, corner_radius=4, fg_color="#1e293b", progress_color=bar_color)
        bar.pack(fill="x", padx=16, pady=(0, 14))
        bar.set(min(max(main_prob, 0.02), 1.0) if is_phishing else min(max(1.0 - main_prob, 0.05), 1.0))

        # 2. Section: 3 Machine Learning Models
        lbl_models_title = ctk.CTkLabel(self.results_scroll, text="DỰ ĐOÁN TỪNG MÔ HÌNH HỌC MÁY", font=ctk.CTkFont(size=11, weight="bold"), text_color="#64748b")
        lbl_models_title.pack(anchor="w", padx=6, pady=(6, 4))

        for name in MODEL_ORDER:
            if name in predictions and predictions[name] is not None:
                prob = probabilities[name]
                pred = 1 if prob >= self.predictor.threshold(name) else 0
                is_m_phish = (pred == 1)

                m_card = ctk.CTkFrame(self.results_scroll, fg_color="#1e293b", corner_radius=8)
                m_card.pack(fill="x", padx=4, pady=4)

                top_row = ctk.CTkFrame(m_card, fg_color="transparent")
                top_row.pack(fill="x", padx=12, pady=(8, 4))

                lbl_m_name = ctk.CTkLabel(top_row, text=MODEL_DISPLAY_NAMES.get(name, name), font=ctk.CTkFont(size=13, weight="bold"), text_color="#f8fafc")
                lbl_m_name.pack(side="left")

                badge_bg = "#7f1d1d" if is_m_phish else "#065f46"
                badge_fg = "#fca5a5" if is_m_phish else "#6ee7b7"
                badge_text = "PHISHING (LỪA ĐẢO)" if is_m_phish else "AN TOÀN"
                m_badge = ctk.CTkLabel(top_row, text=f" {badge_text} ", font=ctk.CTkFont(size=11, weight="bold"),
                                       fg_color=badge_bg, text_color=badge_fg, corner_radius=4)
                m_badge.pack(side="right")

                bot_row = ctk.CTkFrame(m_card, fg_color="transparent")
                bot_row.pack(fill="x", padx=12, pady=(0, 8))

                lbl_prob = ctk.CTkLabel(bot_row, text=f"Xác suất Phishing: {prob*100:.1f}%", font=ctk.CTkFont(size=11), text_color="#94a3b8")
                lbl_prob.pack(side="left")

                m_bar = ctk.CTkProgressBar(bot_row, width=140, height=6, corner_radius=3, fg_color="#334155",
                                           progress_color=("#ef4444" if is_m_phish else "#10b981"))
                m_bar.pack(side="right", pady=4)
                m_bar.set(prob)

        # 3. Section: Risk Factors
        lbl_risk_title = ctk.CTkLabel(self.results_scroll, text="YẾU TỐ RỦI RO PHÁT HIỆN", font=ctk.CTkFont(size=11, weight="bold"), text_color="#64748b")
        lbl_risk_title.pack(anchor="w", padx=6, pady=(10, 4))

        risk_container = ctk.CTkFrame(self.results_scroll, fg_color="#1e293b", corner_radius=8)
        risk_container.pack(fill="x", padx=4, pady=(0, 10))

        if risk_factors:
            for rf in risk_factors:
                item_f = ctk.CTkFrame(risk_container, fg_color="#261b1b", corner_radius=6, border_width=1, border_color="#571c1c")
                item_f.pack(fill="x", padx=8, pady=4)
                lbl_rf = ctk.CTkLabel(item_f, text=rf, font=ctk.CTkFont(size=12), text_color="#fca5a5", justify="left", wraplength=410)
                lbl_rf.pack(anchor="w", padx=10, pady=6)
        else:
            safe_item = ctk.CTkFrame(risk_container, fg_color="#064e3b", corner_radius=6)
            safe_item.pack(fill="x", padx=8, pady=8)
            lbl_rf = ctk.CTkLabel(safe_item, text="Không phát hiện yếu tố rủi ro cấu trúc bất thường từ URL này.",
                                  font=ctk.CTkFont(size=12), text_color="#a7f3d0", justify="left", wraplength=410)
            lbl_rf.pack(anchor="w", padx=10, pady=6)

    def setup_tab_batch(self):
        batch_input_frame = ctk.CTkFrame(self.tab_batch, corner_radius=10)
        batch_input_frame.pack(fill="x", padx=10, pady=10)

        lbl_instruct = ctk.CTkLabel(
            batch_input_frame, 
            text="Tải lên tệp CSV hoặc Excel (File gồm 1 cột chứa danh sách các URL):", 
            font=ctk.CTkFont(size=14, weight="bold")
        )
        lbl_instruct.pack(anchor="w", padx=15, pady=(10, 5))

        file_container = ctk.CTkFrame(batch_input_frame, fg_color="transparent")
        file_container.pack(fill="x", padx=15, pady=(0, 10))

        self.batch_file_entry = ctk.CTkEntry(
            file_container, 
            placeholder_text="Đường dẫn tệp CSV hoặc Excel...", 
            font=ctk.CTkFont(size=13),
            height=40
        )
        self.batch_file_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        btn_browse = ctk.CTkButton(
            file_container, 
            text="Chọn Tệp", 
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#4b5563",
            hover_color="#374151",
            height=40,
            command=self.browse_batch_file
        )
        btn_browse.pack(side="left", padx=(0, 10))

        btn_run_batch = ctk.CTkButton(
            file_container, 
            text="KIỂM TRA HÀNG LOẠT", 
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            height=40,
            command=self.run_batch_prediction
        )
        btn_run_batch.pack(side="right")

        # Progress bar & Status
        self.progress_frame = ctk.CTkFrame(batch_input_frame, fg_color="transparent")
        self.progress_frame.pack(fill="x", padx=15, pady=(0, 10))

        self.batch_status_lbl = ctk.CTkLabel(self.progress_frame, text="Sẵn sàng xử lý tệp.", font=ctk.CTkFont(size=12), text_color="#9ca3af")
        self.batch_status_lbl.pack(anchor="w")

        self.progressbar = ctk.CTkProgressBar(self.progress_frame)
        self.progressbar.pack(fill="x", pady=(3, 0))
        self.progressbar.set(0)

        # Summary Cards Frame
        summary_frame = ctk.CTkFrame(self.tab_batch, fg_color="transparent")
        summary_frame.pack(fill="x", padx=10, pady=(0, 10))

        self.card_total = ctk.CTkFrame(summary_frame, corner_radius=8, fg_color="#374151")
        self.card_total.pack(side="left", fill="both", expand=True, padx=(0, 5))
        self.lbl_card_total = ctk.CTkLabel(self.card_total, text="Tổng URL: 0", font=ctk.CTkFont(size=14, weight="bold"))
        self.lbl_card_total.pack(pady=10)

        self.card_phish = ctk.CTkFrame(summary_frame, corner_radius=8, fg_color="#991b1b")
        self.card_phish.pack(side="left", fill="both", expand=True, padx=5)
        self.lbl_card_phish = ctk.CTkLabel(self.card_phish, text="Phishing: 0", font=ctk.CTkFont(size=14, weight="bold"), text_color="#ffffff")
        self.lbl_card_phish.pack(pady=10)

        self.card_safe = ctk.CTkFrame(summary_frame, corner_radius=8, fg_color="#166534")
        self.card_safe.pack(side="left", fill="both", expand=True, padx=(5, 0))
        self.lbl_card_safe = ctk.CTkLabel(self.card_safe, text="An toàn: 0", font=ctk.CTkFont(size=14, weight="bold"), text_color="#ffffff")
        self.lbl_card_safe.pack(pady=10)

        # Results Table Display Frame
        table_frame = ctk.CTkFrame(self.tab_batch, corner_radius=10)
        table_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        tbl_top_bar = ctk.CTkFrame(table_frame, fg_color="transparent")
        tbl_top_bar.pack(fill="x", padx=15, pady=10)

        lbl_tbl_title = ctk.CTkLabel(tbl_top_bar, text="Bảng Kết quả Phân loại Chi tiết", font=ctk.CTkFont(size=15, weight="bold"), text_color="#38bdf8")
        lbl_tbl_title.pack(side="left")

        self.btn_export = ctk.CTkButton(
            tbl_top_bar, 
            text="Xuất Kết Quả File (CSV/Excel)", 
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#16a34a",
            hover_color="#15803d",
            state="disabled",
            command=self.export_batch_results
        )
        self.btn_export.pack(side="right")

        self.batch_textbox = ctk.CTkTextbox(table_frame, font=ctk.CTkFont(family="Consolas", size=12), activate_scrollbars=True)
        self.batch_textbox.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        self.batch_textbox.insert("1.0", "Chọn tệp CSV/Excel và bấm 'KIỂM TRA HÀNG LOẠT' để hiển thị bảng kết quả phân loại.")

    def setup_standard_ui(self):
        self.root.geometry("900x650")
        lbl = tk.Label(self.root, text="HỆ THỐNG NHẬN DIỆN PHISHING URL", font=("Arial", 16, "bold"))
        lbl.pack(pady=10)
        
        frame_input = tk.Frame(self.root)
        frame_input.pack(pady=10, fill="x", padx=20)
        
        tk.Label(frame_input, text="Nhập URL:").pack(side="left")
        self.url_entry = tk.Entry(frame_input, width=60)
        self.url_entry.pack(side="left", padx=10)
        
        btn = tk.Button(frame_input, text="Kiểm tra", command=self.analyze_url, bg="#2563eb", fg="white")
        btn.pack(side="left")
        
        frame_content = tk.Frame(self.root)
        frame_content.pack(fill="both", expand=True, padx=20, pady=10)
        
        self.features_text = tk.Text(frame_content, width=50)
        self.features_text.pack(side="left", fill="both", expand=True, padx=5)
        
        self.results_text = tk.Text(frame_content, width=50)
        self.results_text.pack(side="right", fill="both", expand=True, padx=5)

    def set_sample_url(self, url):
        self.url_entry.delete(0, "end")
        self.url_entry.insert(0, url)
        self.analyze_url()

    def analyze_url(self):
        url = self.url_entry.get().strip()
        if not url:
            messagebox.showwarning("Cảnh báo", "Vui lòng nhập đường link URL cần kiểm tra!")
            return

        feats = extract_features(url)

        if not self.models:
            if USE_CTK:
                for widget in self.results_scroll.winfo_children():
                    widget.destroy()
                err_box = ctk.CTkFrame(self.results_scroll, fg_color="#78350f", corner_radius=8)
                err_box.pack(fill="x", padx=4, pady=10)
                lbl_err = ctk.CTkLabel(
                    err_box, 
                    text="CẢNH BÁO: Chưa tìm thấy file mô hình đã huấn luyện trong thư mục 'models/'.\nVui lòng huấn luyện và xuất file mô hình (.joblib).", 
                    font=ctk.CTkFont(size=12, weight="bold"), 
                    text_color="#fef3c7", 
                    justify="left"
                )
                lbl_err.pack(padx=12, pady=12)
            else:
                res_str = "CẢNH BÁO: Chưa tìm thấy file mô hình đã huấn luyện trong thư mục 'models/'.\nVui lòng huấn luyện và xuất file mô hình (.joblib)."
                self.results_text.delete("1.0", "end")
                self.results_text.insert("1.0", res_str)
            return

        try:
            probs = self.predictor.predict_proba([feats])
        except Exception as e:
            messagebox.showerror("Lỗi", f"Không thể chạy mô hình: {e}")
            return

        probabilities = {name: float(p[0]) for name, p in probs.items()}
        predictions = {name: int(p >= self.predictor.threshold(name)) for name, p in probabilities.items()}

        # Mô hình quyết định chính (Hybrid), ngưỡng chọn trên tập validation lúc huấn luyện
        PHISHING_THRESHOLD = self.predictor.main_threshold
        main_prob = float(self.predictor.main_proba(probs)[0])
        is_phishing = (main_prob >= PHISHING_THRESHOLD)

        if feats['is_official_domain'] == 1 and feats['has_ip'] == 0 and feats['is_shortened'] == 0 and feats['abnormal_double_slash'] == 0 and feats['subdomain_abuse'] == 0 and feats.get('at_in_host', feats['has_at_symbol']) == 0 and feats['targets_brand'] == 0:
            is_phishing = False
            main_prob = min(main_prob, 0.05)

        # Cảnh báo tăng cường đối với URL rút gọn
        if feats['is_shortened']:
            if feats['has_security_keywords'] or feats['targets_brand']:
                is_phishing = True
                main_prob = max(main_prob, 0.65)
            elif not feats.get('unshortened_url'):
                main_prob = max(main_prob, 0.40)
                if main_prob >= PHISHING_THRESHOLD:
                    is_phishing = True

        risk_factors = []
        if feats.get('unshortened_url'):
            risk_factors.append(f"Đã giải mã liên kết rút gọn thành URL Đích: '{feats['unshortened_url']}'.")
            risk_factors.append("Sử dụng dịch vụ rút gọn liên kết nhằm che giấu đích đến ban đầu.")
        elif feats['is_shortened']:
            risk_factors.append("Sử dụng dịch vụ rút gọn liên kết (không thể giải mã URL đích hoặc che giấu chuyển hướng). Cần thận trọng cao độ!")
            if feats['has_security_keywords'] or feats['targets_brand']:
                risk_factors.append("CẢNH BÁO NGUY HIỂM: Link rút gọn có chứa từ khóa bảo mật hoặc tên thương hiệu nghi vấn lừa đảo!")

        if feats['has_ip']: risk_factors.append("URL sử dụng IP trực tiếp thay vì tên miền chuẩn.")
        if feats['subdomain_abuse']: risk_factors.append("URL chứa quá nhiều Sub-domains (> 3 cấp).")
        if feats['targets_brand']: risk_factors.append("Phát hiện dấu hiệu giả mạo thương hiệu lớn.")
        if feats['has_security_keywords']: risk_factors.append("Chứa các từ khóa nhạy cảm liên quan đến tài khoản/bảo mật.")
        if feats.get('at_in_host', feats['has_at_symbol']): risk_factors.append("Sử dụng ký tự '@' để đánh lừa trình duyệt.")
        if feats['abnormal_double_slash']: risk_factors.append("Chứa dấu '//' tại vị trí bất thường sau giao thức.")

        if USE_CTK:
            self.render_features_ui(feats, url)
            self.render_results_ui(is_phishing, main_prob, predictions, probabilities, risk_factors)
        else:
            feat_str = f"=== BẢNG TRÍCH XUẤT ĐẶC TRƯNG URL ===\nURL Gốc: {url}\n"
            if feats.get('unshortened_url'):
                feat_str += f"URL Đích: {feats['unshortened_url']}\n"
            for col in FEATURE_COLUMNS:
                feat_str += f"- {col}: {feats.get(col, '')}\n"
            self.features_text.delete("1.0", "end")
            self.features_text.insert("1.0", feat_str)

            res_str = f"=== KẾT QUẢ ĐÁNH GIÁ ===\nKết luận: {'PHISHING' if is_phishing else 'BENIGN'}\nTỷ lệ rủi ro: {main_prob*100:.1f}%\n"
            for name in MODEL_ORDER:
                if name in predictions and predictions[name] is not None:
                    res_str += f"- {name}: {'PHISHING' if predictions[name] == 1 else 'BENIGN'} ({probabilities[name]*100:.2f}%)\n"
            self.results_text.delete("1.0", "end")
            self.results_text.insert("1.0", res_str)

    # --- BATCH PREDICTION LOGIC ---
    def browse_batch_file(self):
        file_path = filedialog.askopenfilename(
            title="Chọn Tệp CSV, Excel hoặc ZIP",
            filetypes=[
                ("Tệp Dữ liệu (CSV, Excel, ZIP)", "*.csv *.xlsx *.xls *.zip"),
                ("Tệp ZIP", "*.zip"),
                ("Tệp CSV", "*.csv"),
                ("Tệp Excel", "*.xlsx *.xls")
            ]
        )
        if file_path:
            self.batch_file_full_path = file_path
            self.batch_file_entry.delete(0, "end")
            self.batch_file_entry.insert(0, os.path.basename(file_path))

    def run_batch_prediction(self):
        file_path = getattr(self, 'batch_file_full_path', None) or self.batch_file_entry.get().strip()
        if not file_path or not os.path.exists(file_path):
            messagebox.showwarning("Cảnh báo", "Vui lòng chọn tệp CSV, Excel hoặc ZIP hợp lệ!")
            return

        if not self.models:
            messagebox.showerror("Lỗi", "Chưa tìm thấy mô hình đã huấn luyện trong thư mục 'models/'!")
            return

        threading.Thread(target=self._process_batch_file_thread, args=(file_path,), daemon=True).start()

    def _process_batch_file_thread(self, file_path):
        try:
            self.batch_status_lbl.configure(text="Đang đọc tệp dữ liệu...", text_color="#60a5fa")
            self.progressbar.set(0.1)

            ext = os.path.splitext(file_path)[1].lower()
            df_input = None

            if ext in ['.csv', '.zip'] or file_path.endswith('.zip'):
                try:
                    df_temp = pd.read_csv(file_path, header=None)
                    first_val = str(df_temp.iloc[0, 0]).strip().lower()
                    if first_val.startswith(('http', 'www', 'ftp')) or '.' in first_val or '192.' in first_val:
                        df_input = df_temp
                    else:
                        df_input = pd.read_csv(file_path)
                except Exception:
                    df_input = pd.read_csv(file_path)
            elif ext in ['.xlsx', '.xls']:
                try:
                    df_temp = pd.read_excel(file_path, header=None)
                    first_val = str(df_temp.iloc[0, 0]).strip().lower()
                    if first_val.startswith(('http', 'www', 'ftp')) or '.' in first_val or '192.' in first_val:
                        df_input = df_temp
                    else:
                        df_input = pd.read_excel(file_path)
                except Exception as ex_err:
                    print(f"Lỗi read_excel: {ex_err}")
                    df_input = pd.read_excel(file_path)
            else:
                messagebox.showerror("Lỗi", "Định dạng tệp không được hỗ trợ!")
                return

            if df_input is None or df_input.empty:
                messagebox.showwarning("Cảnh báo", "Tệp dữ liệu rỗng!")
                return

            url_col = None
            for col in df_input.columns:
                if 'url' in str(col).lower() or 'link' in str(col).lower():
                    url_col = col
                    break
            if url_col is None:
                url_col = df_input.columns[0]

            raw_urls = df_input[url_col].astype(str).tolist()
            valid_urls = []
            for u in raw_urls:
                u_str = str(u).strip()
                if u_str and u_str.lower() not in ['nan', 'none', 'null', 'url', 'link']:
                    valid_urls.append(u_str)

            total = len(valid_urls)
            if total == 0:
                messagebox.showwarning("Cảnh báo", "Không tìm thấy danh sách URL hợp lệ trong tệp!")
                return

            self.batch_status_lbl.configure(text=f"Đang trích xuất đặc trưng {total} URLs...", text_color="#60a5fa")
            self.progressbar.set(0.3)

            # Trích xuất đặc trưng hàng loạt
            features_list = [extract_features(u) for u in valid_urls]
            self.batch_status_lbl.configure(text=f"Đang chạy {len(self.models)} mô hình học máy trên {total} URLs...", text_color="#60a5fa")
            self.progressbar.set(0.6)

            probs = self.predictor.predict_proba(features_list)
            probs_main = self.predictor.main_proba(probs)
            PHISHING_THRESHOLD = self.predictor.main_threshold

            results = []
            phish_count = 0
            safe_count = 0

            for idx in range(total):
                u_str = valid_urls[idx]
                feats = features_list[idx]

                # Mô hình quyết định chính: Hybrid (ngưỡng tối ưu trên tập validation)
                main_prob = float(probs_main[idx])
                is_phish = (main_prob >= PHISHING_THRESHOLD)

                # Official Whitelist Check
                if feats['is_official_domain'] == 1 and feats['has_ip'] == 0 and feats['is_shortened'] == 0 and feats['abnormal_double_slash'] == 0 and feats['subdomain_abuse'] == 0 and feats.get('at_in_host', feats['has_at_symbol']) == 0 and feats['targets_brand'] == 0:
                    is_phish = False
                    main_prob = min(main_prob, 0.05)

                # Heuristic tăng cường cho URL rút gọn
                if feats['is_shortened']:
                    if feats['has_security_keywords'] or feats['targets_brand']:
                        is_phish = True
                        main_prob = max(main_prob, 0.65)
                    elif not feats.get('unshortened_url'):
                        main_prob = max(main_prob, 0.40)
                        if main_prob >= PHISHING_THRESHOLD:
                            is_phish = True

                if is_phish:
                    phish_count += 1
                    status_str = "PHISHING (Lừa đảo)"
                else:
                    safe_count += 1
                    status_str = "BENIGN (An toàn)"

                row = {
                    "STT": idx + 1,
                    "URL": u_str,
                    "Kết luận": status_str,
                    "Tỷ lệ Phishing (%)": f"{main_prob*100:.2f}%",
                }
                for name in MODEL_ORDER:
                    if name in probs:
                        row[f"{name} (%)"] = f"{probs[name][idx]*100:.1f}%"
                results.append(row)

            self.progressbar.set(1.0)
            self.batch_df_result = pd.DataFrame(results)

            # Cập nhật GUI kết quả
            self.lbl_card_total.configure(text=f"Tổng URL: {len(results):,}")
            self.lbl_card_phish.configure(text=f"Phishing: {phish_count:,}")
            self.lbl_card_safe.configure(text=f"An toàn: {safe_count:,}")

            PREVIEW_LIMIT = 1000
            res_tbl_str = f"=== BẢNG TỔNG HỢP DỰ ĐOÁN HÀNG LOẠT ({len(results):,} URLs) ===\n"
            res_tbl_str += f"Tỷ lệ phát hiện: Phishing (Lừa đảo) = {phish_count:,} | Benign (An toàn) = {safe_count:,}\n"
            res_tbl_str += "="*75 + "\n"
            if len(results) > PREVIEW_LIMIT:
                res_tbl_str += f"Ghi chú: Đã xử lý thành công {len(results):,} URLs. Đang hiển thị xem trước {PREVIEW_LIMIT:,} dòng đầu tiên trên màn hình để ứng dụng hoạt động siêu mượt.\n"
                res_tbl_str += f"Bấm nút 'Xuất Kết Quả File (CSV/Excel)' phía trên để lưu đầy đủ {len(results):,} dòng kết quả.\n"
            res_tbl_str += "="*75 + "\n\n"

            for r in results[:PREVIEW_LIMIT]:
                res_tbl_str += f"[{r['STT']}] {r['Kết luận']} | Risk: {r['Tỷ lệ Phishing (%)']} | URL: {r['URL']}\n"

            self.batch_textbox.delete("1.0", "end")
            self.batch_textbox.insert("1.0", res_tbl_str)
            self.btn_export.configure(state="normal")

            self.batch_status_lbl.configure(text=f"Xử lý hoàn tất {len(results):,} URLs!", text_color="#22c55e")
            messagebox.showinfo("Thành công", f"Đã hoàn tất phân loại {len(results):,} URLs!\n- Phishing (Lừa đảo): {phish_count:,}\n- Benign (An toàn): {safe_count:,}\n\nBấm 'Xuất Kết Quả File' để lưu toàn bộ dữ liệu.")

        except ImportError as imp_err:
            self.batch_status_lbl.configure(text="Lỗi: Thiếu thư viện openpyxl", text_color="#ef4444")
            messagebox.showerror("Lỗi Thư viện", "Để đọc tệp Excel (.xlsx), vui lòng cài đặt openpyxl bằng lệnh:\npip install openpyxl\nhoặc chuyển tệp sang định dạng CSV.")
        except Exception as e:
            self.batch_status_lbl.configure(text=f"Lỗi: {e}", text_color="#ef4444")
            messagebox.showerror("Lỗi", f"Không thể xử lý tệp: {e}")

    def export_batch_results(self):
        if self.batch_df_result is None or self.batch_df_result.empty:
            messagebox.showwarning("Cảnh báo", "Không có dữ liệu kết quả để xuất!")
            return

        file_path = filedialog.asksaveasfilename(
            title="Lưu Kết Quả Phân Loại",
            defaultextension=".csv",
            filetypes=[
                ("CSV File (Khuyên dùng cho tệp lớn)", "*.csv"),
                ("Excel File", "*.xlsx")
            ]
        )
        if file_path:
            threading.Thread(target=self._export_thread, args=(file_path,), daemon=True).start()

    def _export_thread(self, file_path):
        try:
            self.btn_export.configure(state="disabled", text="Đang xuất tệp...")
            self.batch_status_lbl.configure(text=f"Đang xuất {len(self.batch_df_result):,} dòng ra {os.path.basename(file_path)}...", text_color="#60a5fa")
            
            ext = os.path.splitext(file_path)[1].lower()
            if ext == '.csv':
                self.batch_df_result.to_csv(file_path, index=False, encoding='utf-8-sig')
            elif ext in ['.xlsx', '.xls']:
                self.batch_df_result.to_excel(file_path, index=False)

            self.batch_status_lbl.configure(text=f"Đã xuất thành công {len(self.batch_df_result):,} dòng!", text_color="#22c55e")
            messagebox.showinfo("Thành công", f"Đã xuất thành công {len(self.batch_df_result):,} dòng ra tệp:\n{file_path}")
        except Exception as e:
            self.batch_status_lbl.configure(text=f"Lỗi xuất tệp: {e}", text_color="#ef4444")
            messagebox.showerror("Lỗi", f"Không thể xuất tệp: {e}")
        finally:
            self.btn_export.configure(state="normal", text="Xuất Kết Quả File (CSV/Excel)")

def main():
    if USE_CTK:
        root = ctk.CTk()
    else:
        root = tk.Tk()
    app = PhishingDetectorApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
