"""Chuyển bộ dữ liệu PhishVN (Mendeley Data, CC BY 4.0) về định dạng URL,Label của pipeline.

Nguồn: PhishVN — A Time-Stamped Vietnamese URL Phishing Dataset, v3.1.0, DOI 10.17632/b97hxbxtpd.4
Đầu vào : data/raw/vn/phishvn_v3.1.0/data/dataset_url.csv  (giải nén từ PhishVN_v3.1.0_open.zip)
Đầu ra  : data/raw/vn/vn_phishvn.csv  (URL, Label, source, tier, scenario)

Mặc định chỉ lấy tier gold + silver (lõi đã kiểm chứng: NCSC Tín Nhiệm Mạng + Tranco).
Tier bronze (ChongLuaDao/OpenPhish, ~34K URL phishing, gán nhãn cộng đồng, không có ngày)
bị tác giả loại khỏi benchmark chính -> chỉ thêm khi dùng --include-bronze.

Cách chạy (từ thư mục gốc dự án):
    python scripts/prepare_phishvn.py
    python scripts/prepare_phishvn.py --include-bronze
"""
import argparse
import os
import sys

import pandas as pd

SRC = os.path.join("data", "raw", "vn", "phishvn_v3.1.0", "data", "dataset_url.csv")
OUT = os.path.join("data", "raw", "vn", "vn_phishvn.csv")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--include-bronze", action="store_true", help="Thêm tier bronze (nhiễu hơn)")
    args = ap.parse_args()

    if not os.path.exists(SRC):
        sys.exit(f"Không tìm thấy {SRC}. Hãy giải nén PhishVN_v3.1.0_open.zip vào data/raw/vn/phishvn_v3.1.0/")

    d = pd.read_csv(SRC, low_memory=False)
    d = d[d["channel"] == "url"]
    tiers = {"gold", "silver"} | ({"bronze"} if args.include_bronze else set())
    d = d[d["tier"].isin(tiers)]
    d = d[d["url"].notna() & (d["url"].astype(str).str.strip() != "")]

    unknown = ~d['label'].isin(['phishing', 'benign'])
    if unknown.any():
        raise ValueError('Unsupported or missing source labels; refusing silent drops')
    out = pd.DataFrame({
        "URL": d["url"].astype(str).str.strip(),
        "Label": d["label"].map({"phishing": "bad", "benign": "good"}),
        "source": d["source"],
        "tier": d["tier"],
        "scenario": d["scenario"],
    })
    # Retain provenance for later temporal evaluation when upstream provides it.
    for name in d.columns:
        if any(token in name.lower() for token in ('time', 'date', 'first_seen', 'last_seen')):
            out[name] = d[name]
    conflicts = out.groupby('URL')['Label'].transform('nunique') > 1
    out = out[~conflicts].drop_duplicates('URL')

    out.to_csv(OUT, index=False, encoding="utf-8")
    print(f"Đã ghi {OUT}: {len(out):,} URL (tiers: {sorted(tiers)})")
    print(out.groupby(["Label", "source"]).size().to_string())


if __name__ == "__main__":
    main()
