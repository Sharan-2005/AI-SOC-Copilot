from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select
from app.database.connection import get_db
from app.models.mitre import MitreTechnique
from app.schemas.mitre import MitreTechniqueResponse
from app.detection.rules import RULE_REGISTRY

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK & Detection Rules"])


@router.get("/rules", summary="List All Active SOC Detection Rules (RULE_01 to RULE_07)")
def list_detection_rules() -> List[Dict[str, Any]]:
    """
    Returns the authoritative registry of SOC detection rules from the backend engine
    including Phase 5 ICMP network availability rules.
    """
    return RULE_REGISTRY


@router.get("/techniques", response_model=List[MitreTechniqueResponse])
def list_mitre_techniques(db: Session = Depends(get_db)):
    """
    List all supported MITRE ATT&CK techniques.
    """
    techniques = db.scalars(select(MitreTechnique).order_by(MitreTechnique.technique_id)).all()
    return techniques


@router.get("/techniques/{technique_id}", response_model=MitreTechniqueResponse)
def get_mitre_technique(technique_id: str, db: Session = Depends(get_db)):
    """
    Retrieve technique details by ID (e.g., T1110, T1046, T1548).
    """
    technique = db.scalar(
        select(MitreTechnique).where(MitreTechnique.technique_id == technique_id.upper())
    )
    if not technique:
        raise HTTPException(
            status_code=404,
            detail=f"MITRE ATT&CK technique '{technique_id}' not found"
        )
    return technique
