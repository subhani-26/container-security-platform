from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from database.connection import init_db
from backend.routers import scan, containers, findings, vulnerabilities, risk, reports

APP_VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: initialise DB on startup."""
    init_db()
    yield


app = FastAPI(
    title="Container Security Assessment Platform",
    description=(
        "A comprehensive platform for scanning Docker containers and Kubernetes "
        "resources, detecting security misconfigurations, assessing risk, and "
        "generating actionable remediation reports."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# CORS – allow all origins for development
# ---------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------
app.include_router(scan.router, tags=["Scans"])
app.include_router(containers.router, tags=["Containers"])
app.include_router(findings.router, tags=["Findings"])
app.include_router(vulnerabilities.router, tags=["Vulnerabilities"])
app.include_router(risk.router, tags=["Risk"])
app.include_router(reports.router, tags=["Reports"])


# ---------------------------------------------------------------------------
# Root & health
# ---------------------------------------------------------------------------
@app.get("/", tags=["General"])
def root():
    return {
        "message": "Welcome to the Container Security Assessment Platform",
        "version": APP_VERSION,
        "docs": "/docs",
    }


@app.get("/health", tags=["General"])
def health_check():
    return {"status": "healthy", "version": APP_VERSION}
