import os
from pathlib import Path
from typing import Optional
from app.models.schemas import AnalysisResponse

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"

# Global state for currently active analysis session
class AnalysisState:
    current_analysis: Optional[AnalysisResponse] = None
    last_uploaded_filename: str = "none"

state = AnalysisState()
