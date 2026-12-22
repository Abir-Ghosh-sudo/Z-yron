FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/apps/api

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends docker.io ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md ./
COPY apps/api ./apps/api
COPY packages ./packages
COPY infra/postgres ./infra/postgres

RUN uv sync --no-dev --frozen

EXPOSE 9443
CMD ["uv", "run", "--frozen", "python", "-m", "zyron_api.sandbox.worker_service"]
