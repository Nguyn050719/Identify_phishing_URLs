import socket
from unittest.mock import patch
import numpy as np
import pandas as pd
import pytest
import url_features as uf
from phishing_model import PhishingPredictor
from train_models import clean_rows, build_svm_classifier


@pytest.mark.parametrize('host', ['127.0.0.1', '::1', '2001:db8::1', '0x7f000001', '2130706433'])
def test_ip(host):
    assert uf.is_ip_address(host) == 1


def test_offline_boundary():
    with patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')):
        for u in ['https://bit.ly/test', 'http://127.0.0.1/', 'http://[::1]/', 'https://example.com']:
            assert uf.unshorten_url(u) == (u, False)
            assert len([uf.extract_features(u)[k] for k in uf.FEATURE_COLUMNS]) == 18
        assert uf.unshorten_url('https://youtu.be/abc_123')[0].startswith('https://www.youtube.com/')


def test_host_parsing_and_normalization():
    assert uf.extract_features('https://trusted.com@[::1]/')['has_ip'] == 1
    assert uf.normalize_url(None) == ''
    assert uf.extract_features('https://example.com/x') == uf.extract_features('example.com/x')
    assert uf.get_registered_domain('a.github.io') != uf.get_registered_domain('b.github.io')


def test_clean_missing_and_bad_labels():
    d = pd.DataFrame({'URL':[None, np.nan, 'nan', 'example.com', '', 'https://[::1]/'], 'Label':['good']*6})
    assert clean_rows(d).URL.tolist() == ['example.com', '[::1]/']
    with pytest.raises(ValueError):
        clean_rows(pd.DataFrame({'URL':['example.com'], 'Label':['typo']}))


def test_missing_hybrid_dependency(tmp_path):
    import joblib
    joblib.dump({'placeholder':True}, tmp_path/'hybrid_xgboost.joblib')
    p = PhishingPredictor(tmp_path)
    assert p.main_model is None
    assert 'Hybrid' not in p.models
    with pytest.raises(RuntimeError):
        p.main_proba({'Random Forest': np.array([.2])})


def test_fallback_uses_own_threshold(tmp_path):
    import joblib, json
    joblib.dump({'placeholder': True}, tmp_path/'random_forest.joblib')
    joblib.dump({'placeholder': True}, tmp_path/'hybrid_xgboost.joblib')
    (tmp_path/'svm_tfidf.joblib').write_bytes(b'invalid model')
    (tmp_path/'model_meta.json').write_text(json.dumps({'main_model':'Hybrid',
        'thresholds':{'Hybrid':.78,'Random Forest':.63}}))
    p=PhishingPredictor(tmp_path)
    assert p.main_model=='Random Forest'
    assert p.main_threshold==.63
    np.testing.assert_allclose(p.main_proba({'Random Forest':np.array([.8])}),[.8])


def test_wrong_feature_schema_fails_closed(tmp_path):
    import json
    (tmp_path/'model_meta.json').write_text(json.dumps({'feature_columns':['wrong']}))
    p=PhishingPredictor(tmp_path)
    assert p.main_model is None
    assert p.load_warnings


def test_calibration_fits_vocabulary_inside_group_folds():
    urls = np.array([f'{"benign" if y == 0 else "phishing"}.domain{g}.com/path{y}'
                     for g in range(12) for y in (0,1)])
    y = np.tile([0,1], 12)
    groups = np.repeat(np.arange(12), 2)
    m = build_svm_classifier(.1, urls, y, groups).fit(urls, y, sample_weight=np.ones(len(y)))
    for (a,b), calibrated in zip(m.cv, m.calibrated_classifiers_):
        assert not set(groups[a]) & set(groups[b])
        vocab = calibrated.estimator.named_steps['tfidf'].transformer_list[1][1].vocabulary_
        for g in groups[b]:
            assert f'domain{g}' not in vocab
    assert np.isfinite(m.predict_proba(urls)).all()
