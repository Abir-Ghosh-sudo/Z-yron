FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/apps/api

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md ./
COPY apps/api ./apps/api
COPY packages ./packages
COPY infra/postgres ./infra/postgres

RUN uv sync --no-dev --frozen \
    && uv pip install --python .venv/bin/python -r apps/api/requirements-rag-pdf.txt \
    && uv pip install --python .venv/bin/python -r apps/api/requirements-security-ast.txt \
    && uv pip install --python .venv/bin/python -r apps/api/requirements-browser.txt \
    && uv pip install --python .venv/bin/python -r apps/api/requirements-versioning.txt \
    && .venv/bin/playwright install --with-deps chromium

EXPOSE 8000

CMD ["uv", "run", "--frozen", "uvicorn", "zyron_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
