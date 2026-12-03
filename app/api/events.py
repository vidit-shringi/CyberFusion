from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.security import ADMIN, current_user
from app.db import get_db
from app.models import AuditLog, SecurityEvent, now
from app.schemas import EventIn
from app.services.pipeline import process

router = APIRouter(prefix="/api/events", tags=["events"])


def event_out(e: SecurityEvent) -> dict:
    return {"id": e.id, "timestamp": e.timestamp.isoformat(), "event_type": e.event_type, "actor": e.actor,
            "device_id": e.device_id, "source_ip": e.source_ip, "resource": e.resource, "action": e.action,
            "status": e.status, "severity": e.severity, "risk_score": round(e.risk_score, 1), "signals": e.signals_json,
            "hits": e.hits_json, "incident_id": e.incident_id, "metadata": e.metadata_json}


@router.post("", status_code=201)
def ingest(body: EventIn | list[EventIn], db: Session = Depends(get_db), user=Depends(ADMIN)):
    events = [e.model_dump() for e in (body if isinstance(body, list) else [body])]
    result = process(db, events)
    db.add(AuditLog(user_id=user.id, action="INGEST", target=f"{len(events)} events"))
    db.commit()
    return result


@router.get("")
def list_events(q: str | None = None, event_type: str | None = None, status: str | None = None,
                min_risk: float = 0, since_hours: int | None = None, limit: int = Query(200, le=1000),
                db: Session = Depends(get_db), _=Depends(current_user)):
    qry = db.query(SecurityEvent).filter(SecurityEvent.risk_score >= min_risk)
    if q:
        like = f"%{q}%"
        qry = qry.filter(or_(SecurityEvent.actor.ilike(like), SecurityEvent.device_id.ilike(like),
                             SecurityEvent.source_ip.ilike(like), SecurityEvent.resource.ilike(like)))
    if event_type:
        qry = qry.filter(SecurityEvent.event_type == event_type)
    if status:
        qry = qry.filter(SecurityEvent.status == status)
    if since_hours:
        latest = db.query(func.max(SecurityEvent.timestamp)).scalar() or now()
        qry = qry.filter(SecurityEvent.timestamp >= latest - timedelta(hours=since_hours))
    total = qry.count()
    rows = qry.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(limit).all()
    return {"total": total, "items": [event_out(e) for e in rows]}
