"""Re-evaluate reloaded artifacts on the frozen test manifest; no tuning."""
import hashlib, json, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import numpy as np
import pandas as pd
from phishing_model import PhishingPredictor, MODEL_ORDER
from train_models import metrics
from url_features import FEATURE_COLUMNS, extract_features

def main():
    p=PhishingPredictor()
    if set(p.models)!=set(MODEL_ORDER):
        raise RuntimeError('Need all four trained models')
    df=pd.read_csv('data/processed/features_extracted.csv')
    test=df[df.split=='test'].reset_index(drop=True)
    predictions={name:[] for name in MODEL_ORDER}
    for start in range(0,len(test),256):
        chunk=test.iloc[start:start+256]
        # Recompute from URL, rather than trusting persisted feature columns.
        rows=[extract_features(u,auto_unshorten=False) for u in chunk.URL]
        fresh=pd.DataFrame(rows)[FEATURE_COLUMNS]
        np.testing.assert_allclose(fresh.to_numpy(),chunk[FEATURE_COLUMNS].to_numpy(),rtol=1e-6)
        probs=p.predict_proba(rows)
        for name in MODEL_ORDER: predictions[name].extend(probs[name].tolist())
    evidence=pd.DataFrame({'url_sha256':test.URL.map(lambda u:hashlib.sha256(u.encode()).hexdigest()),
        'y_true':test.Label_encoded,
        'is_vn':(test.origin=='vn')|test.reg_domain.str.endswith('.vn')})
    checks={}
    for name in MODEL_ORDER:
        prob=np.array(predictions[name]);evidence[name]=prob
        m=metrics(test.Label_encoded.to_numpy(),prob,p.threshold(name))
        recorded=p.meta['test_metrics'][name]
        for k in ['TN','FP','FN','TP']: assert m[k]==recorded[k],(name,k,m[k],recorded[k])
        checks[name]=m
    evidence.to_csv('reports/csv/test_predictions.csv.gz',index=False,compression='gzip')
    Path('reports/csv/reload_verification.json').write_text(json.dumps({
        'status':'passed','n_test':len(test),'checks':checks,
        'feature_recomputed':'all test rows, all 18 features',
        'model_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in Path('models').glob('*.joblib')}
    },indent=2),encoding='utf-8')
    print('Saved-model verification passed:',len(test),'test URLs')

if __name__=='__main__': main()
