from unittest.mock import patch
import socket
import numpy as np
from fastapi.testclient import TestClient
from web_app import app


class FakePredictor:
    main_model = 'SVM'
    main_threshold = .41
    meta = {'pipeline_version':'test'}
    load_warnings = []
    def predict_proba(self, rows):
        return {'SVM':np.array([.9 if r['has_at_symbol'] else .2 for r in rows])}
    def main_proba(self, probs):
        return probs['SVM']


def test_web_contract_without_network():
    with TestClient(app) as c:
        c.app.state.predictor = FakePredictor()
        assert c.get('/').status_code == 200
        assert c.get('/api/health').json()['ready']
        with patch('requests.sessions.Session.request', side_effect=AssertionError('must remain offline')):
            r=c.post('/api/predict',json={'urls':['https://google.com@evil.example/login','https://example.com','https://bit.ly/test']})
        assert r.status_code == 200
        rows = r.json()['results']
        assert rows[0]['label'] == 'suspicious'
        assert rows[1]['label'] == 'benign'
        assert rows[2]['warnings']
        assert rows[0]['probability'] == .9
        assert len(rows[0]['features']) == 18
        assert c.post('/api/predict',json={'urls':[]}).status_code == 422
        assert c.post('/api/predict',json={'urls':['example.com']*501}).status_code == 422
        for bad in ['javascript://foo.bar','http://[bad','nan','<script>alert(1)</script>','x.com:99999','http://<x>.com','-bad.example']:
            assert 'error' in c.post('/api/predict',json={'urls':[bad]}).json()['results'][0]
        assert c.post('/api/predict',json={'urls':['example.com']},headers={'content-length':'1000001'}).status_code == 413
        mixed=['https://example.com','nan','https://google.com@evil.example/login']
        rows=c.post('/api/predict',json={'urls':mixed}).json()['results']
        assert [r['url'] for r in rows]==mixed
        assert 'error' in rows[1]
        # Whitelist must not override a high model score.
        c.app.state.predictor.predict_proba=lambda rows:{'SVM':np.array([.9]*len(rows))}
        official=c.post('/api/predict',json={'urls':['https://google.com']}).json()['results'][0]
        assert official['label']=='suspicious'
        assert official['probability']==.9


def test_missing_models_returns_actionable_error():
    with TestClient(app) as c:
        c.app.state.predictor.main_model = None
        assert c.post('/api/predict',json={'urls':['example.com']}).status_code == 503
