import os
from pathlib import Path
from fastapi import APIRouter, UploadFile, File, HTTPException, Form
from typing import Optional

from app.config import state, DATA_DIR
from app.core.analyzer import analyze_authentication_dataset
from app.models.schemas import AnalysisResponse

router = APIRouter(prefix="/api/logs", tags=["Authentication Logs"])

PRESET_FILES = {
    "full_synthetic": ("synthetic_auth_logs.csv", "Comprehensive SOC Dataset (500+ records, multiple attacks & user errors)"),
    "targeted_brute_force": ("sample_brute_force.csv", "Targeted Brute-Force Dataset (Vertical dictionary attack on single user)"),
    "password_spray": ("sample_password_spray.csv", "Horizontal Password Spraying Dataset (Single IP sweeping student accounts)"),
    "user_mistakes": ("sample_user_mistakes.csv", "Benign User Typing Mistakes & Recovery Dataset"),
    "malformed_edge_cases": ("sample_malformed_edge.csv", "Edge Cases (Malformed rows, missing fields, duplicates)"),
}

@router.post("/upload", response_model=AnalysisResponse)
async def upload_log_file(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".csv") and not file.filename.lower().endswith(".txt"):
        raise HTTPException(status_code=400, detail="Only CSV or TXT log files are accepted.")
    
    try:
        content_bytes = await file.read()
        content_str = content_bytes.decode("utf-8", errors="replace")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to read uploaded file: {str(e)}")

    analysis = analyze_authentication_dataset(content_str, filename=file.filename)
    state.current_analysis = analysis
    state.last_uploaded_filename = file.filename
    return analysis

@router.get("/presets")
async def list_presets():
    presets = []
    for pid, (fname, desc) in PRESET_FILES.items():
        fpath = DATA_DIR / fname
        exists = fpath.exists()
        size_kb = round(fpath.stat().st_size / 1024, 1) if exists else 0
        presets.append({
            "id": pid,
            "filename": fname,
            "description": desc,
            "available": exists,
            "size_kb": size_kb
        })
    return {"presets": presets}

@router.post("/load-preset/{preset_id}", response_model=AnalysisResponse)
async def load_preset_dataset(preset_id: str):
    if preset_id not in PRESET_FILES:
        raise HTTPException(status_code=404, detail=f"Preset '{preset_id}' not found.")
    
    fname, desc = PRESET_FILES[preset_id]
    fpath = DATA_DIR / fname
    if not fpath.exists():
        raise HTTPException(status_code=404, detail=f"Preset file '{fname}' not generated yet.")

    try:
        content_str = fpath.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error reading preset file: {str(e)}")

    analysis = analyze_authentication_dataset(content_str, filename=fname)
    state.current_analysis = analysis
    state.last_uploaded_filename = fname
    return analysis

@router.get("/current", response_model=Optional[AnalysisResponse])
async def get_current_analysis():
    if not state.current_analysis:
        # If no current analysis, try loading default preset if available
        default_file = DATA_DIR / "synthetic_auth_logs.csv"
        if default_file.exists():
            content_str = default_file.read_text(encoding="utf-8", errors="replace")
            analysis = analyze_authentication_dataset(content_str, filename="synthetic_auth_logs.csv")
            state.current_analysis = analysis
            state.last_uploaded_filename = "synthetic_auth_logs.csv"
            return analysis
        return None
    return state.current_analysis
