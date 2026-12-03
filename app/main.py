import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api import auth, events, incidents, intel, research
from app.core.config import settings
from app.db import SessionLocal, engine
from app.seed import init_db
from app.services.pipeline import retrain


@asynccontextmanager
async def lifespan(_):
    settings.validate_deployment()
    if settings.SECRET_KEY == "dev-only-change-me":
        logging.getLogger("uvicorn.error").warning("SECRET_KEY is the development default. Set SECRET_KEY before any real use.")
    with SessionLocal() as db:
        init_db(engine, db)
        retrain(db)          # restore the behaviour model from stored events (no-op below 200 events)
    yield


app = FastAPI(title="CyberFusion", version="1.0.0", lifespan=lifespan,
              description="Multi-source security correlation, explainable risk scoring and digital forensics.")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",")],
                   allow_methods=["*"], allow_headers=["*"])
for r in (auth, events, incidents, intel, research):
    app.include_router(r.router)


@app.get("/health")
def health():
    return {"status": "ok"}


app.mount("/", StaticFiles(directory=Path(__file__).parent.parent / "frontend", html=True), name="ui")
