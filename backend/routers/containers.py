"""
Containers router – GET /containers, GET /containers/{id}
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Container

router = APIRouter()


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class ContainerOut(BaseModel):
    id: int
    scan_id: int
    name: str
    image: Optional[str] = None
    status: Optional[str] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/containers", response_model=List[ContainerOut])
def list_containers(
    scan_id: Optional[int] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List all containers, optionally filtered by scan_id."""
    q = db.query(Container)
    if scan_id is not None:
        q = q.filter(Container.scan_id == scan_id)
    return q.offset(skip).limit(limit).all()


@router.get("/containers/{container_id}", response_model=ContainerOut)
def get_container(container_id: int, db: Session = Depends(get_db)):
    """Get a single container by ID."""
    container = db.query(Container).filter(Container.id == container_id).first()
    if not container:
        raise HTTPException(status_code=404, detail=f"Container {container_id} not found")
    return container
