"""Benchmark offline extraction and inference; run after training."""
import json, platform, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
import psutil
from phishing_model import PhishingPredictor
from url_features import extract_features

def main():
    p = PhishingPredictor()
    if not p.main_model:
        raise SystemExit('Train models first')
    urls = pd.read_csv('data/processed/features_extracted.csv', usecols=['URL'], nrows=1000).URL.tolist()
    p.predict_proba([extract_features(urls[0])])
    rows=[]
    for size in [1,100,1000]:
        start=time.perf_counter()
        for j in range(0,size,64):
            p.predict_proba([extract_features(u) for u in urls[j:min(j+64,size)]])
        elapsed=time.perf_counter()-start
        rows.append({'urls':size,'seconds':elapsed,'urls_per_second':size/elapsed,
                     'rss_mib':psutil.Process().memory_info().rss/2**20})
    result={'platform':platform.platform(),'python':platform.python_version(),
            'cpu':platform.processor(),'batch_size':64,'network':False,'runs':rows,
            'scope':'single warm run; extraction + inference; excludes load and HTTP; end RSS, not peak'}
    Path('reports/csv/benchmark.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()
