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

# Danh sách tên miền chính thức uy tín
OFFICIAL_LEGITIMATE_DOMAINS = {
    'google.com', 'google.co.vi', 'google.com.vn', 'google.co.uk', 'google.fr', 'google.de',
    'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com', 'github.com',
    'youtube.com', 'wikipedia.org', 'cloudflare.com', 'bing.com', 'yahoo.com',
    'office.com', 'live.com', 'outlook.com', 'linkedin.com', 'twitter.com', 'instagram.com',
    'chinhphu.vn'
}

# Danh sách dịch vụ rút gọn URL (Hơn 190+ dịch vụ phổ biến tại Việt Nam & Quốc tế)
SHORTENING_SERVICES = {
    # --- Dịch vụ rút gọn phổ biến tại Việt Nam & Đông Nam Á ---
    'bom.so', 'bom.to', 'sum.vn', 'shorten.asia', 'tinyurl.vn',
    'rutgon.me', 'rutgon.vn', 'rutgonlink.vn', 'rutgonlink.com', 'linkrutgon.com',
    'vnshort.com', 'vnshort.vn', 'vnshort.net', 'vn.short.gy',
    'bitly.vn', 'bitly.com.vn', 's.id', 'urlvn.net', '1shorten.com',
    'link1s.com', 'link1s.net', 'link1s.io', 'layma.net', 'laylink.net',
    'yeumoney.com', 'traffic1s.com', 'trafficuser.net', 'megaurl.in', 'megaurl.mobi',
    '123link.co', '123link.vip', '123link.io', '123link.pw', '123link.pro',
    'ouo.io', 'ouo.press', 'mshare.xyz', 'licklink.net', 'mmo1s.com',
    'shorturl.asia',

    # --- Dịch vụ rút gọn quốc tế lớn & phổ biến ---
    'bit.ly', 'bitly.com', 'j.mp', 'tinyurl.com', 'tiny.cc', 'tiny.one',
    'tiny.pl', 'tny.im', 'tiny-url.info', 't.co', 'goo.gl', 'ow.ly',
    'is.gd', 'v.gd', 'buff.ly', 'rebrand.ly', 'rebrandly.com',
    'cutt.ly', 'cutt.us', 'cutt.top', 'rb.gy', 't.ly', 'shorturl.at',
    'shorturl.ac', 'shorturl.ca', 'shorturl24.com', 'shorturl.space',
    'bl.ink', 'b.link', 'short.io', 'shortcm.li', 'short.gy', 'clck.ru',
    'adf.ly', 'adfoc.us', 'bit.do', 'po.st', 'bc.vc', 'u.to',
    'snipurl.com', 'snipr.com', 'snip.ly', 'sn.im', 'snip.li',
    'su.pr', 'twurl.nl', 'cli.gs', 'yfrog.com', 'migre.me', 'ff.im',
    'url4.eu', 'twit.ac', 'short.to', 'budurl.com', 'ping.fm', 'post.ly',
    'just.as', 'bkite.com', 'fic.kr', 'loopt.us', 'to.ly', 'rayurl.com',
    'sharein.com', 'link.zip.net', 'ity.im', 'q.gs', 'twitthis.com',
    'buzurl.com', 'gg.gg', 'soo.gd', 'qr.net', 'qr.ae', 'trib.al',
    'lnkd.in', 'fb.me', 'wp.me', 'git.io', 'dlvr.it', 'tr.im',
    'chilp.it', 'ur1.ca', 'cur.lv', 'sh.st', 'festyy.com', 'destyy.com',
    'shrtco.de', '9qr.de', 'shiny.link', 'zpr.io', 'vzturl.com',
    'dft.ba', 'doiop.com', '2.gp', '2.ht', '0rz.tw', 'vurl.com',
    'urlzs.com', '1url.com', 'kutt.it', 'dub.co', 'dub.sh', 'rotf.lol',
    'freeurlshortener.net', 'short.am', 'shrinke.me', 'gplinks.co',
    'gplinks.in', 'droplink.co', 'exe.io', 'exey.io', 'fc.lc',
    'clicksfly.com', 'za.gl', 'za.uy', 'hyperurl.co', 'x.co', 'me2.do',
    'vo.la', 'surli.cc', 'prettylinks.com', '1drv.ms', 'shortenworld.com',
    'cutl.in', 'cutp.in', 'surl.li', 'shrunk.xyz', 'cleanuri.com',
    'han.gl', 'urlr.me', 'shortl.ink', 'shlink.io', 'chl.li',
    'clk.im', 'clk.ink', 'clk.press', 'clk.sh', 'zi.ma', 'short.link',
    'tiny.ie', 'v.ht', 'tny.sh', 'minurl.com', 'fur.ly', 'x.gd',
    'shorten.me', 'purl.org', 'urlgeni.us', 'shorturl.com', 'shortnr.com',
    'shorturl.to', 'slink.bid', 'shortenurl.com', 'qr.link', 'me-qr.com'
}

# Từ khóa nhạy cảm
SECURITY_KEYWORDS = [
    'login', 'secure', 'verify', 'account', 'update', 'banking', 
    'signin', 'credential', 'confirm', 'password', 'webscr', 'cmd',
    'security', 'authentication', 'verification', 'wallet', 'admin'
]

# Thương hiệu lớn hay bị giả mạo
TARGETED_BRANDS = [
    'paypal', 'google', 'apple', 'microsoft', 'amazon', 'facebook',
    'netflix', 'skype', 'chase', 'bankofamerica', 'wellsfargo', 'ebay',
    'yahoo', 'instagram', 'linkedin', 'whatsapp', 'twitter', 'dropbox',
    'steam', 'adobe', 'binance', 'coinbase', 'blockchain', 'roblox'
]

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

# Ngưỡng phân loại Phishing (Hạ từ 0.50 xuống 0.35 để tối ưu Recall, giảm bỏ sót URL lừa đảo)
PHISHING_THRESHOLD = 0.35

def calculate_shannon_entropy(url_str):
    if not url_str:
        return 0.0
    length = len(url_str)
    counts = Counter(url_str)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 4)

def calculate_min_brand_distance(domain_name):
    if not domain_name:
        return 99
    d_lower = str(domain_name).lower()
    return min(Levenshtein.distance(d_lower, brand) for brand in TARGETED_BRANDS)

def calculate_digit_letter_ratio(url_str, count_digits=None):
    if not url_str:
        return 0.0
    if count_digits is None:
        count_digits = sum(c.isdigit() for c in url_str)
    letters = sum(c.isalpha() for c in url_str)
    return round(float(count_digits / (letters + 1.0)), 4)

def is_ip_address(hostname):
    if not hostname:
        return 0
    ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    if re.match(ipv4_pattern, hostname):
        return 1
    if re.match(r'^0x[0-9a-fA-F]+', hostname) or re.match(r'^[0-9]+$', hostname):
        return 1
    return 0

def unshorten_single(url, timeout=2.5):
    if not isinstance(url, str) or not url.strip():
        return url, False
    url_str = url.strip()
    url_lower = url_str.lower()
    
    url_for_parse = url_str if (url_lower.startswith('http://') or url_lower.startswith('https://')) else 'http://' + url_str
    try:
        parsed = urllib.parse.urlparse(url_for_parse)
        path = parsed.path
        hostname = (parsed.netloc or "").split(':')[0].lower()
        ext = tldextract.extract(url_for_parse)
        registered_domain = getattr(ext, 'top_domain_under_public_suffix', getattr(ext, 'registered_domain', '')).lower()
        domain_name = ext.domain.lower()
        suffix = ext.suffix.lower()
        full_domain = f"{domain_name}.{suffix}" if suffix else domain_name
    except Exception:
        path = ""
        hostname = ""
        registered_domain = ""
        full_domain = ""
        
    is_shortener_domain = (
        full_domain in SHORTENING_SERVICES or 
        registered_domain in SHORTENING_SERVICES or
        hostname in SHORTENING_SERVICES or
        any(hostname.endswith('.' + s) for s in SHORTENING_SERVICES)
    )
    looks_like_shortener_path = (len(path.strip('/')) > 0 and len(path.strip('/')) <= 20 and '.' not in path)
    
    if not (is_shortener_domain or looks_like_shortener_path):
        return url_str, False

    curr_url = url_str
    expanded = False
    
    try:
        url_req = curr_url if (curr_url.lower().startswith('http://') or curr_url.lower().startswith('https://')) else 'http://' + curr_url
        import requests
        resp = requests.head(url_req, allow_redirects=True, timeout=timeout, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
        if resp.url and resp.url.strip().rstrip('/') != curr_url.strip().rstrip('/'):
            curr_url = resp.url.strip()
            expanded = True
    except Exception:
        try:
            url_req = curr_url if (curr_url.lower().startswith('http://') or curr_url.lower().startswith('https://')) else 'http://' + curr_url
            import requests
            resp = requests.get(url_req, allow_redirects=True, stream=True, timeout=timeout, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
            if resp.url and resp.url.strip().rstrip('/') != curr_url.strip().rstrip('/'):
                curr_url = resp.url.strip()
                expanded = True
        except Exception:
            pass
            
    if not expanded:
        try:
            url_req = curr_url if (curr_url.lower().startswith('http://') or curr_url.lower().startswith('https://')) else 'http://' + curr_url
            import urllib.request
            req = urllib.request.Request(url_req, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                next_u = r.geturl()
                if next_u and next_u.strip().rstrip('/') != curr_url.strip().rstrip('/'):
                    curr_url = next_u.strip()
                    expanded = True
        except Exception:
            pass

    return curr_url, expanded

def unshorten_url(url, timeout=2.5, max_chain=3):
    curr = url
    any_expanded = False
    for _ in range(max_chain):
        next_u, exp = unshorten_single(curr, timeout=timeout)
        if exp:
            curr = next_u
            any_expanded = True
        else:
            break
    return curr, any_expanded

def extract_features(url, auto_unshorten=True):
    if not url or not isinstance(url, str):
        url = ""

    original_url = url.strip()
    target_url = original_url
    unshortened_url = None
    was_shortened = 0

    if auto_unshorten and original_url:
        expanded_url, is_exp = unshorten_url(original_url, timeout=2.5)
        if is_exp:
            target_url = expanded_url
            unshortened_url = expanded_url
            was_shortened = 1
        else:
            url_for_parse_init = original_url if (original_url.lower().startswith('http://') or original_url.lower().startswith('https://')) else 'http://' + original_url
            try:
                parsed_init = urllib.parse.urlparse(url_for_parse_init)
                host_init = (parsed_init.netloc or "").split(':')[0].lower()
                ext_i = tldextract.extract(url_for_parse_init)
                reg_dom_i = getattr(ext_i, 'top_domain_under_public_suffix', getattr(ext_i, 'registered_domain', '')).lower()
                full_dom_i = f"{ext_i.domain}.{ext_i.suffix}".lower() if ext_i.suffix else ext_i.domain.lower()
                if (full_dom_i in SHORTENING_SERVICES or 
                    reg_dom_i in SHORTENING_SERVICES or 
                    host_init in SHORTENING_SERVICES or
                    any(host_init.endswith('.' + s) for s in SHORTENING_SERVICES)):
                    was_shortened = 1
            except Exception:
                pass

    url_str = target_url
    url_lower = url_str.lower()

    url_for_parse = url_str
    if not (url_lower.startswith('http://') or url_lower.startswith('https://')):
        url_for_parse = 'http://' + url_str

    parsed = None
    try:
        parsed = urllib.parse.urlparse(url_for_parse)
        hostname = parsed.netloc or parsed.path.split('/')[0]
    except Exception:
        hostname = url_str.split('/')[0]

    try:
        ext = tldextract.extract(url_for_parse)
        subdomain = ext.subdomain
        registered_domain = getattr(ext, 'top_domain_under_public_suffix', getattr(ext, 'registered_domain', '')).lower()
        domain_name = ext.domain.lower()
        suffix = ext.suffix.lower()
    except Exception:
        subdomain = ""
        registered_domain = ""
        domain_name = ""
        suffix = ""

    url_unquoted = urllib.parse.unquote(url_str)
    url_length = len(url_unquoted)

    if subdomain:
        subdomain_parts = [p for p in subdomain.split('.') if p]
        subdomain_count = len(subdomain_parts)
    else:
        subdomain_count = 0
    
    subdomain_abuse = 1 if subdomain_count > 3 else 0
    has_ip = is_ip_address(hostname.split(':')[0])

    last_double_slash = url_lower.rfind('//')
    abnormal_double_slash = 1 if last_double_slash > 7 else 0
    has_at_symbol = 1 if '@' in url_str else 0

    full_domain = f"{domain_name}.{suffix}" if suffix else domain_name
    host_clean = hostname.split(':')[0].lower()
    is_shortener_match = (
        was_shortened or 
        full_domain in SHORTENING_SERVICES or 
        registered_domain in SHORTENING_SERVICES or
        host_clean in SHORTENING_SERVICES or
        any(host_clean.endswith('.' + s) for s in SHORTENING_SERVICES)
    )
    is_shortened = 1 if is_shortener_match else 0

    security_keyword_count = sum(1 for kw in SECURITY_KEYWORDS if kw in url_lower)
    has_security_keywords = 1 if security_keyword_count > 0 else 0

    OFFICIAL_TRUSTED_SUFFIXES = {'gov.vn', 'gov', 'edu.vn', 'edu', 'chinhphu.vn'}
    is_official_domain = 1 if (registered_domain.lower() in OFFICIAL_LEGITIMATE_DOMAINS or suffix.lower() in OFFICIAL_TRUSTED_SUFFIXES) else 0
    targets_brand = 0

    if not is_official_domain:
        for brand in TARGETED_BRANDS:
            if brand in url_lower:
                if domain_name.lower() != brand:
                    targets_brand = 1
                    break

    host_path = (parsed.netloc + parsed.path) if (parsed is not None and hasattr(parsed, 'netloc') and parsed.netloc) else url_unquoted.split('?')[0]
    host_path_length = len(host_path)

    count_dots = url_str.count('.')
    count_hyphens = url_str.count('-')
    count_digits = sum(c.isdigit() for c in url_unquoted)

    shannon_entropy = calculate_shannon_entropy(url_str)
    brand_min_distance = calculate_min_brand_distance(domain_name)
    digit_letter_ratio = calculate_digit_letter_ratio(url_unquoted, count_digits=count_digits)

    res = {
        'url_length': url_length,
        'host_path_length': host_path_length,
        'subdomain_count': subdomain_count,
        'subdomain_abuse': subdomain_abuse,
        'has_ip': has_ip,
        'abnormal_double_slash': abnormal_double_slash,
        'has_at_symbol': has_at_symbol,
        'is_shortened': is_shortened,
        'has_security_keywords': has_security_keywords,
        'security_keyword_count': security_keyword_count,
        'targets_brand': targets_brand,
        'is_official_domain': is_official_domain,
        'count_dots': count_dots,
        'count_hyphens': count_hyphens,
        'count_digits': count_digits,
        'shannon_entropy': shannon_entropy,
        'brand_min_distance': brand_min_distance,
        'digit_letter_ratio': digit_letter_ratio
    }
    if unshortened_url:
        res['unshortened_url'] = unshortened_url

    return res

class PhishingDetectorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing URL Detector")
        self.root.geometry("1100x800")
        self.root.resizable(True, True)

        self.models_dir = "models"
        self.models = {}
        self.scaler = None
        self.batch_df_result = None
        self.load_models()

        self.setup_ui()

    def load_models(self):
        scaler_path = os.path.join(self.models_dir, "scaler.joblib")
        if os.path.exists(scaler_path):
            self.scaler = joblib.load(scaler_path)

        model_files = {
            "Random Forest": "random_forest.joblib",
            "XGBoost": "xgboost.joblib",
            "SVM": "support_vector_machine_svm.joblib"
        }

        for name, filename in model_files.items():
            path = os.path.join(self.models_dir, filename)
            if os.path.exists(path):
                try:
                    self.models[name] = joblib.load(path)
                except Exception as e:
                    print(f"Lỗi tải mô hình {name}: {e}")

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
            text="Thông số dự đoán chi tiết của 3 mô hình học máy\nvà danh sách yếu tố rủi ro sẽ hiển thị tại đây.",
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

        at_badge = "Cảnh báo" if feats['has_at_symbol'] else "Không"
        at_type = "danger" if feats['has_at_symbol'] else "neutral"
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

        model_order = ["Random Forest", "XGBoost", "SVM"]
        for name in model_order:
            if name in predictions and predictions[name] is not None:
                prob = probabilities[name]
                pred = 1 if prob >= PHISHING_THRESHOLD else 0
                is_m_phish = (pred == 1)

                m_card = ctk.CTkFrame(self.results_scroll, fg_color="#1e293b", corner_radius=8)
                m_card.pack(fill="x", padx=4, pady=4)

                top_row = ctk.CTkFrame(m_card, fg_color="transparent")
                top_row.pack(fill="x", padx=12, pady=(8, 4))

                lbl_m_name = ctk.CTkLabel(top_row, text=name, font=ctk.CTkFont(size=13, weight="bold"), text_color="#f8fafc")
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

        input_df = pd.DataFrame([feats])[FEATURE_COLUMNS]

        predictions = {}
        probabilities = {}
        phishing_votes = 0

        for name, model in self.models.items():
            try:
                if name == "SVM" and self.scaler is not None:
                    input_scaled = self.scaler.transform(input_df)
                    pred = model.predict(input_scaled)[0]
                    prob = model.predict_proba(input_scaled)[0][1]
                else:
                    pred = model.predict(input_df)[0]
                    prob = model.predict_proba(input_df)[0][1]

                predictions[name] = pred
                probabilities[name] = prob
                if pred == 1:
                    phishing_votes += 1
            except Exception as e:
                predictions[name] = None
                probabilities[name] = 0.0

        # Mô hình quyết định chính
        rf_pred = predictions.get("Random Forest")
        rf_prob = probabilities.get("Random Forest", 0.0)

        if rf_pred is not None:
            is_phishing = (rf_prob >= PHISHING_THRESHOLD)
            main_prob = rf_prob
        else:
            total_models = len(predictions)
            avg_prob = sum(probabilities.values()) / total_models if total_models > 0 else 0
            is_phishing = (avg_prob >= PHISHING_THRESHOLD)
            main_prob = avg_prob

        if feats['is_official_domain'] == 1 and feats['has_ip'] == 0 and feats['is_shortened'] == 0 and feats['abnormal_double_slash'] == 0 and feats['subdomain_abuse'] == 0 and feats['has_at_symbol'] == 0 and feats['targets_brand'] == 0:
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
        if feats['has_at_symbol']: risk_factors.append("Sử dụng ký tự '@' để đánh lừa trình duyệt.")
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
            for name in ["Random Forest", "XGBoost", "SVM"]:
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
            df_features = pd.DataFrame(features_list)[FEATURE_COLUMNS]

            self.batch_status_lbl.configure(text=f"Đang chạy 3 mô hình học máy trên {total} URLs...", text_color="#60a5fa")
            self.progressbar.set(0.6)

            rf = self.models.get("Random Forest")
            xgb_m = self.models.get("XGBoost")
            svm_m = self.models.get("SVM")

            probs_rf = rf.predict_proba(df_features)[:, 1] if rf else np.zeros(total)
            probs_xgb = xgb_m.predict_proba(df_features)[:, 1] if xgb_m else np.zeros(total)

            if svm_m and self.scaler:
                scaled_feats = self.scaler.transform(df_features)
                probs_svm = svm_m.predict_proba(scaled_feats)[:, 1]
            else:
                probs_svm = np.zeros(total)

            results = []
            phish_count = 0
            safe_count = 0

            for idx in range(total):
                u_str = valid_urls[idx]
                feats = features_list[idx]

                p_rf = probs_rf[idx]
                p_xgb = probs_xgb[idx]
                p_svm = probs_svm[idx]

                # Primary Decision Engine: Random Forest (Ngưỡng 0.35)
                if rf:
                    main_prob = p_rf
                    is_phish = (p_rf >= PHISHING_THRESHOLD)
                else:
                    main_prob = (p_rf + p_xgb + p_svm) / 3.0
                    is_phish = (main_prob >= PHISHING_THRESHOLD)

                # Official Whitelist Check
                if feats['is_official_domain'] == 1 and feats['has_ip'] == 0 and feats['is_shortened'] == 0 and feats['abnormal_double_slash'] == 0 and feats['subdomain_abuse'] == 0 and feats['has_at_symbol'] == 0 and feats['targets_brand'] == 0:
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

                results.append({
                    "STT": idx + 1,
                    "URL": u_str,
                    "Kết luận": status_str,
                    "Tỷ lệ Phishing (%)": f"{main_prob*100:.2f}%",
                    "Random Forest (%)": f"{p_rf*100:.1f}%",
                    "XGBoost (%)": f"{p_xgb*100:.1f}%",
                    "SVM (%)": f"{p_svm*100:.1f}%"
                })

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
