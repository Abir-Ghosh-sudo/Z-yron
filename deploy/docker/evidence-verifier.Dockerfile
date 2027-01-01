FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN pip install --no-cache-dir "fastapi>=0.115,<1.0" "uvicorn[standard]>=0.30,<1.0" "pydantic>=2.8,<3.0"
COPY apps/verifier/zyron_verifier /app/zyron_verifier
RUN useradd --system --uid 10001 --no-create-home verifier
USER 10001:10001
EXPOSE 9444
CMD ["uvicorn", "zyron_verifier.main:app", "--host", "0.0.0.0", "--port", "9444"]
