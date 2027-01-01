FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

WORKDIR /app
RUN pip install --no-cache-dir "fastapi>=0.115,<1.0" "uvicorn[standard]>=0.30,<1.0" "sentence-transformers>=3.0,<6.0"
COPY apps/reranker/zyron_reranker ./zyron_reranker
RUN useradd --system --uid 10002 --no-create-home reranker \
    && mkdir -p /models/model \
    && chown -R reranker:reranker /app /models
USER reranker
EXPOSE 8081
CMD ["uvicorn", "zyron_reranker.main:app", "--host", "0.0.0.0", "--port", "8081"]
