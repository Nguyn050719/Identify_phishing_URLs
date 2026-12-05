FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY url_features.py phishing_model.py svm_pipeline.py web_app.py ./
COPY web ./web
COPY models ./models
RUN useradd --create-home appuser
USER appuser
ENV OMP_NUM_THREADS=2
EXPOSE 8000
CMD ["uvicorn", "web_app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--limit-concurrency", "8"]
