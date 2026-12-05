FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml README.md ./
COPY apps/api ./apps/api
COPY packages ./packages
RUN uv sync --no-dev
EXPOSE 8000
CMD ["uv", "run", "uvicorn", "zyron_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--app-dir", "apps/api"]
