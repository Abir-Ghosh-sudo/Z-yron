from fastapi import FastAPI

app = FastAPI(
    title="Z-yron API",
    version="0.1.0",
    description="Policy-governed security assessment API.",
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "zyron-api"}


@app.get("/api/v1", tags=["system"])
async def api_root() -> dict[str, str]:
    return {"service": "Z-yron", "api_version": "v1", "status": "foundation"}
