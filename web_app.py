"""Offline URL classifier API and same-origin web interface."""
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit
import os
import ipaddress
import re
import numpy as np
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from phishing_model import PhishingPredictor
from url_features import extract_features, normalize_url, FEATURE_COLUMNS

ROOT = Path(__file__).resolve().parent


@asynccontextmanager
async def lifespan(app):
    app.state.predictor = PhishingPredictor(os.environ.get('MODELS_DIR', str(ROOT/'models')))
    yield


app = FastAPI(title='Nhóm 8 URL Guard', lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware('http')
async def headers(request: Request, call_next):
    try:
        length = int(request.headers.get('content-length', '0'))
    except ValueError:
        return JSONResponse({'detail':'Content-Length không hợp lệ'}, status_code=400)
    if length > 1_000_000:
        return JSONResponse({'detail':'Tệp quá lớn'}, status_code=413)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.get('/')
def index():
    return FileResponse(ROOT/'web'/'index.html')


@app.get('/favicon.ico', include_in_schema=False)
def favicon():
    from fastapi.responses import Response
    return Response(status_code=204)


@app.get('/api/health')
def health(request: Request):
    p = request.app.state.predictor
    return {'ready': bool(p.main_model), 'model': p.main_model,
            'pipeline': p.meta.get('pipeline_version', 'legacy'), 'warnings': p.load_warnings}


class Input(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=500)


def validate_url(raw):
    if len(raw) > 8192 or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError('URL quá dài hoặc chứa khoảng trắng/ký tự điều khiển')
    if '://' in raw and urlsplit(raw).scheme.lower() not in ('http', 'https'):
        raise ValueError('Chỉ hỗ trợ URL HTTP hoặc HTTPS')
    norm = normalize_url(raw)
    p = urlsplit('http://' + norm)
    if not p.hostname or not ('.' in p.hostname or ':' in p.hostname) or p.port == 0:
        raise ValueError('Nhập tên miền đầy đủ hoặc địa chỉ IP hợp lệ')
    try:
        ipaddress.ip_address(p.hostname)
    except ValueError:
        try:
            hostname = p.hostname.encode('idna').decode('ascii').rstrip('.')
        except UnicodeError:
            raise ValueError('Tên miền không hợp lệ')
        if len(hostname) > 253 or any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', part) for part in hostname.split('.')):
            raise ValueError('Tên miền không hợp lệ')
    return norm


@app.post('/api/predict')
def predict(body: Input, request: Request):
    p = request.app.state.predictor
    if not p.main_model:
        raise HTTPException(503, 'Chưa có mô hình. Hãy huấn luyện hoặc nạp bộ model đã kiểm chứng.')
    results = []
    # Chunk feature extraction and inference to keep RAM bounded.
    for start in range(0, len(body.urls), 64):
        rows, valid = [], []
        for offset, raw in enumerate(body.urls[start:start+64]):
            try:
                u = validate_url(raw)
                f = extract_features(u, auto_unshorten=False)
                rows.append(f)
                valid.append((start + offset, raw, f))
            except ValueError as e:
                results.append({'_index': start + offset, 'url': raw, 'error': str(e)})
        if not rows:
            continue
        try:
            probs = p.predict_proba(rows)
            main = p.main_proba(probs)
        except Exception:
            raise HTTPException(503, 'Không thể suy luận với bộ model hiện tại. Kiểm tra phiên bản và schema.')
        for i, (position, raw, f) in enumerate(valid):
            score = float(main[i])
            if not np.isfinite(score) or not 0 <= score <= 1:
                raise HTTPException(503, 'Mô hình trả về xác suất không hợp lệ')
            warnings = []
            if f['is_shortened']:
                warnings.append('Link rút gọn che đích đến. Hệ thống không truy cập hay giải mã qua mạng.')
            if f['is_official_domain']:
                warnings.append('Tên miền trong danh sách tham chiếu không bảo đảm mọi nội dung an toàn.')
            results.append({'_index':position, 'url':raw, 'model':p.main_model, 'threshold':p.main_threshold,
                'probability':score, 'label':'suspicious' if score >= p.main_threshold else 'benign',
                'model_probabilities':{k:float(v[i]) for k,v in probs.items()},
                'features':{k:float(f[k]) for k in FEATURE_COLUMNS}, 'warnings':warnings})
    results.sort(key=lambda row: row['_index'])
    for row in results:
        row.pop('_index')
    return {'results':results, 'note':'Kết quả là dự đoán theo nhãn dữ liệu, không bảo đảm URL an toàn.'}
