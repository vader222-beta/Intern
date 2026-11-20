from fastapi import APIRouter, HTTPException
from typing import List
from app.config import state
from app.models.schemas import ThreatModelItem

router = APIRouter(prefix="/api/threat-model", tags=["Threat Model"])

@router.get("", response_model=List[ThreatModelItem])
async def get_threat_models():
    if not state.current_analysis:
        return []
    return state.current_analysis.threat_models

@router.post("/custom", response_model=ThreatModelItem)
async def add_custom_threat(threat: ThreatModelItem):
    if not state.current_analysis:
        raise HTTPException(status_code=400, detail="No active analysis dataset loaded.")
    state.current_analysis.threat_models.append(threat)
    return threat
