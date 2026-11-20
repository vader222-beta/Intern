import os
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.api.routes_auth_logs import router as auth_logs_router
from app.api.routes_threat_model import router as threat_model_router
from app.api.routes_recommendations import router as recommendations_router
from app.api.routes_reports import router as reports_router
from app.config import STATIC_DIR

app = FastAPI(
    title="Cybersecurity Defensive Analysis Lab - Student Portal",
    description="Professional SOC-style defensive authentication log analyzer, threat modelling, and incident reporting system.",
    version="1.0.0"
)

# CORS middleware for local operations
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API routes
app.include_router(auth_logs_router)
app.include_router(threat_model_router)
app.include_router(recommendations_router)
app.include_router(reports_router)

# Mount static files
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/")
async def serve_index():
    index_file = STATIC_DIR / "index.html"
    return FileResponse(str(index_file))

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "Cybersecurity Defensive Analysis Lab",
        "mode": "Defensive SOC Operation (Localhost / VM Isolated)",
        "version": "1.0.0"
    }
