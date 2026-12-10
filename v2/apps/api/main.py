from fastapi import FastAPI

app = FastAPI(
    title="XSSForge V2 API",
    version="2.0.0a0",
    description="Authorization-first XSS assessment platform API.",
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "xssforge-v2-api"}
