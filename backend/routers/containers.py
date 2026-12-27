"""
Containers router - GET /containers, GET /containers/{id}
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Container

router = APIRouter()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_json(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def _serialize_container(container: Container) -> ContainerOut:
    return ContainerOut(
        id=container.id,
        scan_id=container.scan_id,
        container_id=container.container_id,
        name=container.name,
        image=container.image,
        tag=container.tag,
        status=container.status,
        network_mode=container.network_mode,
        privileged=container.privileged,
        pid_mode=container.pid_mode,
        user=container.user,
        capabilities=_parse_json(container.capabilities_json, None),
        ports=_parse_json(container.ports_json, None),
        mounts=_parse_json(container.mounts_json, []),
        labels=_parse_json(container.labels_json, {}),
        config=_parse_json(container.raw_config_json, {}),
        created_at=container.created_at,
    )


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class ContainerOut(BaseModel):
    id: int
    scan_id: str
    container_id: Optional[str] = None
    name: Optional[str] = None
    image: Optional[str] = None
    tag: Optional[str] = None
    status: Optional[str] = None
    network_mode: Optional[str] = None
    privileged: Optional[bool] = False
    pid_mode: Optional[str] = None
    user: Optional[str] = None
    capabilities: Optional[Any] = None
    ports: Optional[Any] = None
    mounts: Optional[List[Any]] = None
    labels: Optional[Dict[str, Any]] = None
    config: Optional[Dict[str, Any]] = None
    created_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/containers", response_model=List[ContainerOut])
def list_containers(
    scan_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List all containers, optionally filtered by scan_id."""
    q = db.query(Container)
    if scan_id is not None:
        q = q.filter(Container.scan_id == scan_id)
    rows = q.offset(skip).limit(limit).all()
    return [_serialize_container(row) for row in rows]


@router.get("/containers/{container_id}", response_model=ContainerOut)
def get_container(container_id: int, db: Session = Depends(get_db)):
    """Get a single container by database ID."""
    container = db.query(Container).filter(Container.id == container_id).first()
    if not container:
        raise HTTPException(status_code=404, detail=f"Container {container_id} not found")
    return _serialize_container(container)
