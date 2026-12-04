"""Module dùng chung: chuẩn hóa URL và trích xuất 18 đặc trưng.

Được dùng bởi cả gui_app.py (dự đoán) và train_models.py (huấn luyện)
để đảm bảo đặc trưng lúc train và lúc dự đoán luôn giống nhau.
"""
import re
import math
from collections import Counter
import urllib.parse
import tldextract
from rapidfuzz.distance import Levenshtein

_SCHEME_RE = re.compile(r'^\s*[a-zA-Z][a-zA-Z0-9+.-]*://')


def normalize_url(url):
    """Chuẩn hóa URL về cùng dạng với dataset huấn luyện.

    Dataset gốc gần như không có tiền tố 'http(s)://', trong khi người dùng
    thường dán link có tiền tố này -> bỏ scheme và khoảng trắng hai đầu.
    """
    if not isinstance(url, str):
        return ""
    return _SCHEME_RE.sub('', url.strip(), count=1).strip()


def get_registered_domain(url):
    """Tên miền đăng ký (vd: 'paypal.com'), dùng để chia train/test theo domain."""
    try:
        ext = tldextract.extract('http://' + normalize_url(url))
        return (f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain).lower()
    except Exception:
        return ""

# Danh sách tên miền chính thức uy tín
OFFICIAL_LEGITIMATE_DOMAINS = {
    'google.com', 'google.co.vi', 'google.com.vn', 'google.co.uk', 'google.fr', 'google.de',
    'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com', 'github.com',
    'youtube.com', 'wikipedia.org', 'cloudflare.com', 'bing.com', 'yahoo.com',
    'office.com', 'live.com', 'outlook.com', 'linkedin.com', 'twitter.com', 'instagram.com',
    'tiktok.com', 'x.com',
    'chinhphu.vn'
}

# Tên miền chính chủ uy tín tại Việt Nam.
# CHỈ thêm tên miền do chính tổ chức sở hữu và kiểm soát nội dung.
# KHÔNG thêm nền tảng cho người dùng tự đăng trang/link (zalo.me, blogspot, sites.google.com, tinhte.vn...),
# vì kẻ lừa đảo có thể dựng trang phishing trên đó.
VN_OFFICIAL_DOMAINS = {
    # Ngân hàng
    'vietcombank.com.vn', 'techcombank.com.vn', 'techcombank.com', 'vietinbank.vn', 'bidv.com.vn',
    'agribank.com.vn', 'mbbank.com.vn', 'tpb.vn', 'vpbank.com.vn', 'acb.com.vn', 'sacombank.com.vn',
    'hdbank.com.vn', 'vib.com.vn', 'shb.com.vn', 'ocb.com.vn', 'msb.com.vn', 'seabank.com.vn',
    'eximbank.com.vn', 'lpbank.com.vn', 'namabank.com.vn',
    # Ví điện tử & cổng thanh toán
    'momo.vn', 'zalopay.vn', 'vnpay.vn', 'napas.com.vn',
    # Thương mại điện tử & bán lẻ
    'shopee.vn', 'lazada.vn', 'tiki.vn', 'sendo.vn', 'thegioididong.com', 'dienmayxanh.com',
    'fptshop.com.vn', 'cellphones.com.vn', 'bachhoaxanh.com',
    # Viễn thông
    'viettel.vn', 'vnpt.vn', 'vinaphone.com.vn', 'mobifone.vn', 'fpt.vn', 'fpt.com',
    # Báo chí
    'vnexpress.net', 'tuoitre.vn', 'thanhnien.vn', 'dantri.com.vn', 'vietnamnet.vn', 'znews.vn',
    'vtv.vn', 'nhandan.vn', 'laodong.vn', 'cafef.vn', 'kenh14.vn', 'vov.vn',
    # Hàng không & vận tải
    'vietnamairlines.com', 'vietjetair.com', 'bambooairways.com', 'vnpost.vn',
}
OFFICIAL_LEGITIMATE_DOMAINS |= VN_OFFICIAL_DOMAINS

# Đuôi tên miền chỉ cơ quan/tổ chức được cấp phép mới đăng ký được
OFFICIAL_TRUSTED_SUFFIXES = {'gov.vn', 'gov', 'edu.vn', 'edu', 'chinhphu.vn'}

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
    'bit.ly', 'bitly.com', 'j.mp', 'youtu.be', 'tinyurl.com', 'tiny.cc', 'tiny.one',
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
    'security', 'authentication', 'verification', 'wallet', 'admin',
    # Từ khóa tiếng Việt không dấu thường gặp trong URL lừa đảo
    'dangnhap', 'xacminh', 'xacthuc', 'taikhoan', 'nganhang', 'khuyenmai', 'trungthuong',
    'nhanqua', 'nhanthuong', 'hoantien', 'mokhoa', 'baomat', 'capnhat', 'kichhoat'
]

# Thương hiệu lớn hay bị giả mạo
TARGETED_BRANDS = [
    'paypal', 'google', 'apple', 'microsoft', 'amazon', 'facebook',
    'netflix', 'skype', 'chase', 'bankofamerica', 'wellsfargo', 'ebay',
    'yahoo', 'instagram', 'linkedin', 'whatsapp', 'twitter', 'dropbox',
    'steam', 'adobe', 'binance', 'coinbase', 'blockchain', 'roblox',
    # Thương hiệu Việt Nam hay bị giả mạo (tránh tên quá ngắn như 'acb', 'mb', 'vib' vì dễ khớp nhầm)
    'vietcombank', 'techcombank', 'vietinbank', 'agribank', 'mbbank', 'tpbank', 'vpbank',
    'sacombank', 'hdbank', 'bidv', 'momo', 'zalopay', 'vnpay', 'shopee', 'lazada', 'tiki',
    'viettel', 'vnpt', 'vietnamairlines', 'vietjet', 'dichvucong'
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

# Ngưỡng mặc định (chỉ dùng khi chưa có models/model_meta.json).
# Ngưỡng thực tế của từng mô hình được chọn trên tập validation lúc huấn luyện.
DEFAULT_THRESHOLD = 0.5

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
    # So cả tên miền và từng phần tách theo '-' (bắt kiểu 'vietcornbank-xacminh' -> 'vietcombank')
    parts = {d_lower} | {p for p in re.split(r'[^a-z0-9]+', d_lower) if len(p) >= 3}
    return min(Levenshtein.distance(p, brand) for p in parts for brand in TARGETED_BRANDS)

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
        # youtu.be/<id> -> youtube.com/watch?v=<id>: giải mã được ngay, không cần mạng
        if hostname in ('youtu.be', 'www.youtu.be') and path.strip('/'):
            q = ('&' + parsed.query) if parsed.query else ''
            return f"https://www.youtube.com/watch?v={path.strip('/')}{q}", True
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
    # Chỉ gửi request tới dịch vụ rút gọn đã biết: không truy cập trực tiếp các trang lạ (có thể là trang lừa đảo)
    if not (is_shortener_domain and path.strip('/')):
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
            from urllib import request as urllib_request
            req = urllib_request.Request(url_req, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
            with urllib_request.urlopen(req, timeout=timeout) as r:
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

    # Chuẩn hóa (bỏ http(s)://) để khớp định dạng dataset huấn luyện
    url_str = normalize_url(target_url)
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
    # '@' nằm trong phần tên miền (user@host) mới là thủ thuật đánh lừa trình duyệt;
    # '@' ở đường dẫn (vd tiktok.com/@user, email trong tham số) là bình thường.
    # Không phải đặc trưng của mô hình (has_at_symbol giữ nguyên như lúc huấn luyện), chỉ dùng cho luật của GUI.
    authority = url_for_parse.split('://', 1)[-1].split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
    at_in_host = 1 if '@' in authority else 0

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
    # Chuỗi URL đã chuẩn hóa (không phải đặc trưng số) - đầu vào cho mô hình TF-IDF
    res['normalized_url'] = url_str
    res['at_in_host'] = at_in_host
    if unshortened_url:
        res['unshortened_url'] = unshortened_url

    return res
