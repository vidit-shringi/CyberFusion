"""Vulnerabilities, assets, identities, rules and the overview dashboard."""
from collections import Counter, defaultdict
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.incidents import incident_out
from app.core.security import ADMIN, current_user
from app.db import get_db
from app.engines.risk import intel_score
from app.models import Asset, AssetVulnerability, AuditLog, DetectionRule, Incident, SecurityEvent, Setting, Vulnerability
from app.schemas import AssetIn, RulePatch
from app.seed import severity_of
from app.services import intel as intel_service

router = APIRouter(prefix="/api", tags=["intel"])


@router.get("/vulns")
def vulns(db: Session = Depends(get_db), _=Depends(current_user)):
    rows = []
    for av in db.query(AssetVulnerability).all():
        v, a = av.vuln, av.asset
        score = min(100, (v.cvss_score * 10 + (20 if v.kev_listed else 0)) * (1 if a.internet_exposed else 0.6))
        rows.append({"cve_id": v.cve_id, "description": v.description, "cvss": v.cvss_score, "severity": v.cvss_severity,
                     "kev": v.kev_listed, "asset": a.hostname, "exposed": a.internet_exposed, "patched": av.patched,
                     "intel_score": round(score)})
    rows.sort(key=lambda r: (r["patched"], -r["intel_score"]))
    st = db.get(Setting, "intel")
    return {"items": rows, "sync": st.value if st else {}}


@router.post("/vulns/sync")
def sync(db: Session = Depends(get_db), user=Depends(ADMIN)):
    result = intel_service.sync(db)
    db.add(AuditLog(user_id=user.id, action="INTEL_SYNC", target=str(result.get("kev"))[:150]))
    db.commit()
    return result


@router.get("/assets")
def assets(db: Session = Depends(get_db), _=Depends(current_user)):
    return [{"id": a.id, "hostname": a.hostname, "ip_address": a.ip_address, "owner": a.owner, "criticality": a.criticality,
             "internet_exposed": a.internet_exposed, "open_cves": sum(1 for v in a.vulns if not v.patched),
             "intel_score": round(intel_score(a)[0])} for a in db.query(Asset).order_by(Asset.hostname)]


@router.post("/assets", status_code=201)
def add_asset(body: AssetIn, db: Session = Depends(get_db), user=Depends(ADMIN)):
    if db.query(Asset).filter(Asset.hostname == body.hostname).first():
        raise HTTPException(409, "An asset with this hostname already exists")
    a = Asset(**body.model_dump(exclude={"cves"}))
    db.add(a)
    for c in body.cves:
        if not db.get(Vulnerability, c):
            db.add(Vulnerability(cve_id=c, cvss_score=0, cvss_severity=severity_of(0), description="Awaiting NVD sync"))
        db.add(AssetVulnerability(asset=a, cve_id=c))
    db.add(AuditLog(user_id=user.id, action="ASSET_CREATE", target=body.hostname))
    db.commit()
    return {"id": a.id, "hostname": a.hostname}


@router.get("/rules")
def rules(db: Session = Depends(get_db), _=Depends(current_user)):
    return [{"code": r.code, "name": r.name, "description": r.description, "weight": r.weight, "enabled": r.enabled}
            for r in db.query(DetectionRule).order_by(DetectionRule.code)]


@router.patch("/rules/{code}")
def patch_rule(code: str, body: RulePatch, db: Session = Depends(get_db), user=Depends(ADMIN)):
    r = db.query(DetectionRule).filter(DetectionRule.code == code).first()
    if not r:
        raise HTTPException(404, "Rule not found")
    for k in ("enabled", "weight"):
        if getattr(body, k) is not None:
            setattr(r, k, getattr(body, k))
    db.add(AuditLog(user_id=user.id, action="RULE_UPDATE", target=f"{code} enabled={r.enabled} weight={r.weight}"))
    db.commit()
    return {"code": r.code, "enabled": r.enabled, "weight": r.weight}


@router.get("/identities")
def identities(days: int = 7, db: Session = Depends(get_db), _=Depends(current_user)):
    latest = db.query(func.max(SecurityEvent.timestamp)).scalar()
    if not latest:
        return []
    since = latest - timedelta(days=days)
    per = defaultdict(lambda: {"risk": 0.0, "devices": set(), "ips": set(), "fails": 0, "privileged": set()})
    for e in db.query(SecurityEvent).filter(SecurityEvent.timestamp >= since, SecurityEvent.actor.isnot(None)):
        p = per[e.actor]
        p["risk"] = max(p["risk"], e.risk_score)
        p["devices"].add(e.device_id)
        p["ips"].add(e.source_ip)
        p["fails"] += e.status == "failure" and e.timestamp >= latest - timedelta(hours=24)
        if "privilege_change" in e.signals_json:
            p["privileged"].add(e.action)
    rows = [{"user": u, "risk": round(p["risk"], 1), "devices": sorted(d for d in p["devices"] if d),
             "ips": sorted(i for i in p["ips"] if i), "failed_24h": p["fails"], "privileged": sorted(p["privileged"])}
            for u, p in per.items()]
    return sorted(rows, key=lambda r: -r["risk"])[:50]


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), _=Depends(current_user)):
    latest = db.query(func.max(SecurityEvent.timestamp)).scalar()
    open_q = db.query(Incident).filter(Incident.status.in_(("NEW", "INVESTIGATING", "CONTAINED")))
    opened = open_q.all()
    hourly = [0] * 24
    if latest:
        start = latest - timedelta(hours=24)
        for (ts,) in db.query(SecurityEvent.timestamp).filter(SecurityEvent.timestamp > start):
            hourly[min(23, int((ts - start).total_seconds() // 3600))] += 1
    exposed_kev = {av.asset_id for av in db.query(AssetVulnerability).filter(AssetVulnerability.patched.is_(False))
                   if av.vuln.kev_listed and av.asset.internet_exposed}
    return {"events_total": db.query(SecurityEvent).count(), "events_24h": sum(hourly), "hourly": hourly,
            "latest_event": latest.isoformat() if latest else None, "open_incidents": len(opened),
            "by_severity": dict(Counter(i.severity for i in opened)), "exposed_kev_assets": len(exposed_kev),
            "top": [incident_out(i, db) for i in sorted(opened, key=lambda i: -i.risk_score)[:6]]}
