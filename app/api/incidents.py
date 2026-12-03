from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.events import event_out
from app.core.security import ANALYST, current_user
from app.db import get_db
from app.models import AuditLog, GraphEdge, Incident, User, now
from app.schemas import StatusIn

router = APIRouter(prefix="/api", tags=["incidents"])

ALLOWED = {  # NIST SP 800-61 aligned life cycle
    "NEW": {"INVESTIGATING", "FALSE_POSITIVE"},
    "INVESTIGATING": {"CONTAINED", "FALSE_POSITIVE"},
    "CONTAINED": {"RESOLVED"},
    "RESOLVED": {"INVESTIGATING"},
    "FALSE_POSITIVE": set(),
}


def incident_out(i: Incident, db: Session, full=False) -> dict:
    owner = db.get(User, i.assigned_to) if i.assigned_to else None
    out = {"id": i.id, "title": i.title, "risk_score": round(i.risk_score, 1), "severity": i.severity, "status": i.status,
           "owner": owner.username if owner else None, "components": i.explanation_json.get("components", {}),
           "entities": i.entity_keys, "first_seen": i.first_seen.isoformat(), "last_seen": i.last_seen.isoformat(),
           "updated_at": i.updated_at.isoformat(), "evidence_count": len(i.evidence), "allowed": sorted(ALLOWED[i.status])}
    if full:
        out["explanation"] = i.explanation_json
        out["notes"] = i.notes
        out["timeline"] = [{**event_out(e.event), "reason": e.reason} for e in sorted(i.evidence, key=lambda x: x.event.timestamp)]
    return out


@router.get("/incidents")
def list_incidents(status: str | None = None, db: Session = Depends(get_db), _=Depends(current_user)):
    q = db.query(Incident)
    if status:
        q = q.filter(Incident.status == status)
    return [incident_out(i, db) for i in q.order_by(Incident.risk_score.desc(), Incident.id.desc())]


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db), _=Depends(current_user)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    return incident_out(inc, db, full=True)


@router.patch("/incidents/{incident_id}/status")
def change_status(incident_id: int, body: StatusIn, db: Session = Depends(get_db), user=Depends(ANALYST)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    if body.status not in ALLOWED[inc.status]:
        raise HTTPException(409, f"{inc.status} -> {body.status} is not allowed")
    db.add(AuditLog(user_id=user.id, action="STATUS_CHANGE", target=f"incident:{inc.id}:{inc.status}->{body.status}"))
    inc.status = body.status
    inc.assigned_to = inc.assigned_to or user.id
    if body.note:
        inc.notes = inc.notes + [{"by": user.username, "at": now().isoformat(timespec="seconds"), "text": body.note}]
    db.commit()
    return incident_out(inc, db, full=True)


KIND = {"incident": "incident", "user": "user", "device": "device", "ip": "ip", "asset": "asset", "cve": "cve", "resource": "resource"}


@router.get("/graph/{incident_id}")
def graph(incident_id: int, db: Session = Depends(get_db), _=Depends(current_user)):
    if not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found")
    edges = db.query(GraphEdge).filter(GraphEdge.incident_id == incident_id).all()
    nodes = {n for e in edges for n in (e.source_node, e.target_node)}
    label = lambda n: f"Incident #{incident_id}" if n.startswith("incident:") else n.split(":", 1)[1]
    elements = [{"data": {"id": n, "label": label(n), "kind": KIND.get(n.split(":", 1)[0], "other")}} for n in sorted(nodes)]
    elements += [{"data": {"id": f"e{e.id}", "source": e.source_node, "target": e.target_node, "relation": e.relation}} for e in edges]
    return {"elements": elements}
