"""KavachUPI FastAPI Application Entrypoint (Module 1: User Identity & Security Profile)."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from app.config import get_settings
from app.database import Base, engine
from app.gateway.routes import router as gateway_router
from app.routers import alerts_recovery, auth, behaviour, profile, recipients, security, threats, transactions, tx_security
from app.scam_detection.model_loader import model_loader
from app.scam_detection.routes import router as scam_detection_router

settings = get_settings()


def _ensure_new_columns() -> None:
    """Safely add newly introduced columns to existing dev databases."""
    inspector = inspect(engine)
    with engine.begin() as conn:
        if inspector.has_table("recipients"):
            rec_cols = {c["name"] for c in inspector.get_columns("recipients")}
            if "custom_limit" not in rec_cols:
                conn.execute(text("ALTER TABLE recipients ADD COLUMN custom_limit NUMERIC(12, 2)"))
            if "registered_user_id" not in rec_cols:
                conn.execute(text("ALTER TABLE recipients ADD COLUMN registered_user_id VARCHAR(36)"))
        if inspector.has_table("transaction_limit_configs"):
            lim_cols = {c["name"] for c in inspector.get_columns("transaction_limit_configs")}
            if "known_contact_limit" not in lim_cols:
                conn.execute(text("ALTER TABLE transaction_limit_configs ADD COLUMN known_contact_limit NUMERIC(12, 2) NOT NULL DEFAULT 50000.00"))
            if "unknown_contact_limit" not in lim_cols:
                conn.execute(text("ALTER TABLE transaction_limit_configs ADD COLUMN unknown_contact_limit NUMERIC(12, 2) NOT NULL DEFAULT 10000.00"))
            if "daily_limit" not in lim_cols:
                conn.execute(text("ALTER TABLE transaction_limit_configs ADD COLUMN daily_limit NUMERIC(12, 2) NOT NULL DEFAULT 100000.00"))
        if inspector.has_table("bill_documents"):
            bill_cols = {c["name"] for c in inspector.get_columns("bill_documents")}
            if "customer_name" not in bill_cols:
                conn.execute(text("ALTER TABLE bill_documents ADD COLUMN customer_name VARCHAR(180)"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables if they do not exist (PostgreSQL or SQLite dev)
    Base.metadata.create_all(bind=engine)
    _ensure_new_columns()
    # Load pretrained Hugging Face Kavach Scam Classifier ONCE on startup
    model_loader.load()
    yield


app = FastAPI(
    title="KavachUPI API",
    description="Module 1: User Identity & Security Profile (reusable foundation for Modules 2-5).",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(profile.router)
app.include_router(recipients.router)
app.include_router(security.router)
app.include_router(transactions.router)
app.include_router(behaviour.router)
app.include_router(tx_security.router)
app.include_router(threats.router)
app.include_router(scam_detection_router)
app.include_router(alerts_recovery.router)
app.include_router(gateway_router)


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok", "service": "kavachupi-module-1"}
