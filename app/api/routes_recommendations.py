from fastapi import APIRouter, HTTPException
from typing import List
from app.config import state
from app.models.schemas import SecurityRecommendation

router = APIRouter(prefix="/api/recommendations", tags=["Defensive Recommendations"])

@router.get("", response_model=List[SecurityRecommendation])
async def get_security_recommendations():
    if not state.current_analysis:
        return []
    return state.current_analysis.recommendations
