"""Event pipeline: normalize → store → features → rules → anomaly → correlation → intel → risk → incident → graph."""
from datetime import timedelta

import networkx as nx
import numpy as np
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.engines import anomaly as anomaly_mod
from app.engines.correlation import correlation_score, entities, group_for
from app.engines.risk import fuse, intel_score, severity
from app.engines.rules import Context, evaluate, is_privileged
from app.models import Asset, DetectionRule, GraphEdge, Incident, IncidentEvidence, SecurityEvent

OPEN = ("NEW", "INVESTIGATING", "CONTAINED")
HIT_SIGNAL = {"R1": "auth_failure", "R2": "success_after_failures", "R4": "new_ip", "R5": "privilege_change",
              "R6": "sensitive_access", "R7": "kev_exposure", "R8": "password_spraying"}


def _asset_for(db: Session, ev, cache: dict):
    if ev.asset_id:
        return db.get(Asset, ev.asset_id)
    for key in (ev.device_id, (ev.resource or "").split("/")[0]):   # asset named as device, or first part of resource
        if key and key not in cache:
            cache[key] = db.query(Asset).filter(Asset.hostname == key).first()
        if key and cache[key]:
            return cache[key]
    return None


def _context(db: Session, ev, asset) -> Context:
    seen = db.query(SecurityEvent.id).filter(SecurityEvent.actor == ev.actor, SecurityEvent.id != ev.id)
    # a user with no established history (cold start) has no baseline, so nothing about them is "new" yet
    baseline = not ev.actor or bool(seen.filter(SecurityEvent.status == "success",
                                                SecurityEvent.timestamp < ev.timestamp - timedelta(minutes=30)).first())
    new_device = baseline and bool(ev.device_id) and not seen.filter(
        SecurityEvent.device_id == ev.device_id, SecurityEvent.timestamp < ev.timestamp - timedelta(minutes=30)).first()
    new_ip = baseline and bool(ev.source_ip) and not seen.filter(          # known = a successful event came from it before
        SecurityEvent.source_ip == ev.source_ip, SecurityEvent.status == "success", SecurityEvent.timestamp < ev.timestamp).first()
    kev = [av.cve_id for av in asset.vulns if not av.patched and av.vuln.kev_listed] if asset else []
    return Context(new_device=new_device, new_ip=new_ip, asset=asset, kev_cves=kev)


def _history(db: Session, ev) -> list:
    conds = [c for c in (SecurityEvent.actor == ev.actor if ev.actor else None,
                         SecurityEvent.device_id == ev.device_id if ev.device_id else None,
                         SecurityEvent.source_ip == ev.source_ip if ev.source_ip else None,
                         SecurityEvent.asset_id == ev.asset_id if ev.asset_id else None) if c is not None]
    if not conds:
        return []
    return (db.query(SecurityEvent).filter(SecurityEvent.id != ev.id, or_(*conds),
            SecurityEvent.timestamp >= ev.timestamp - timedelta(minutes=60), SecurityEvent.timestamp <= ev.timestamp).all())


def _title(signals: set, main: str) -> str:
    if "privilege_change" in signals and signals & {"auth_failure", "success_after_failures", "new_device"}:
        t = "Possible account takeover"
    elif "password_spraying" in signals:
        t = "Password spraying from one address"
    elif "kev_exposure" in signals:
        t = "Suspicious activity on exposed vulnerable asset"
    elif "sensitive_access" in signals:
        t = "Off-hours sensitive data access"
    elif "privilege_change" in signals:
        t = "Privilege escalation"
    elif signals & {"auth_failure", "success_after_failures"}:
        t = "Repeated login failures"
    else:
        t = "Correlated suspicious activity"
    return f"{t}: {main}"


def _actions(signals: set, ev, intel_cves) -> list[str]:
    out = []
    if signals & {"auth_failure", "success_after_failures", "new_device", "privilege_change"} and ev.actor:
        out.append(f"Reset {ev.actor}'s password and revoke active sessions")
    if "privilege_change" in signals:
        out.append("Remove privileges granted during the incident window")
    if ev.source_ip and signals & {"new_ip", "password_spraying", "auth_failure"}:
        out.append(f"Block {ev.source_ip} at the perimeter if it is not a known address")
    if "sensitive_access" in signals:
        out.append("Review what sensitive data was accessed and by whom")
    out += [f"Patch {c}" for c in intel_cves[:2]]
    return out or ["Review the evidence and decide whether the activity is expected"]


def rebuild_graph(db: Session, inc: Incident):
    """Builds the forensic graph of an incident with NetworkX and stores it in graph_edges."""
    g = nx.Graph()
    me = f"incident:{inc.id}"
    for evd in inc.evidence:
        e = evd.event
        u, d, ip = (f"user:{e.actor}" if e.actor else None), (f"device:{e.device_id}" if e.device_id else None), (f"ip:{e.source_ip}" if e.source_ip else None)
        asset = db.get(Asset, e.asset_id) if e.asset_id else None
        a = f"asset:{asset.hostname}" if asset else None
        for x, y, rel in ((u, d, "USED_DEVICE"), (u, ip, "LOGGED_IN_FROM"), (ip, a, "CONNECTED_TO"),
                          (u, f"resource:{e.resource}" if e.resource and e.action not in ("login",) else None, "ACCESSED")):
            if x and y:
                g.add_edge(x, y, relation=rel)
        for n in (u, d, ip, a):
            if n:
                g.add_edge(me, n, relation="INVOLVES")
        if asset:
            for av in asset.vulns:
                if not av.patched:
                    g.add_edge(a, f"cve:{av.cve_id}", relation="HAS_VULNERABILITY")
    db.query(GraphEdge).filter(GraphEdge.incident_id == inc.id).delete()
    db.add_all(GraphEdge(incident_id=inc.id, source_node=x, target_node=y, relation=r["relation"]) for x, y, r in g.edges(data=True))


def process(db: Session, events: list[dict], engine=None, threshold: int | None = None) -> dict:
    """events: validated dicts (see EventIn). Returns a summary of what happened."""
    engine = engine or anomaly_mod.engine
    threshold = settings.RISK_THRESHOLD if threshold is None else threshold
    window = settings.CORRELATION_WINDOW_MIN
    rules = {r.code: r.weight for r in db.query(DetectionRule).filter(DetectionRule.enabled)}
    rule_ids = {r.code: r.id for r in db.query(DetectionRule)}
    created, updated, asset_cache = set(), set(), {}

    for data in sorted(events, key=lambda d: d["timestamp"]):
        ev = SecurityEvent(**{k: v for k, v in data.items() if k != "metadata"}, metadata_json=data.get("metadata") or {})
        db.add(ev)
        db.flush()
        asset = _asset_for(db, ev, asset_cache)
        if asset and not ev.asset_id:
            ev.asset_id = asset.id
        hist, ctx = _history(db, ev), _context(db, ev, asset)

        hits = evaluate(ev, hist, ctx, rules)
        x = anomaly_mod.features(ev, hist, ctx)
        a_score, a_method, a_feats = engine.score(x)
        signals = {HIT_SIGNAL[h.code] for h in hits if h.code in HIT_SIGNAL}
        signals |= {"new_device"} if ctx.new_device else set()
        signals |= {"new_ip"} if ctx.new_ip else set()
        signals |= {"auth_failure"} if ev.status == "failure" and ev.action == "login" else set()
        signals |= {"privilege_change"} if is_privileged(ev) else set()
        ev.signals_json, ev.hits_json = sorted(signals), [[h.code, h.reason] for h in hits]

        group = group_for(ev, hist, window)
        c_score, c_info = correlation_score(group)
        i_score, cves = intel_score(asset) if settings.INTEL_ENABLED else (0.0, [])
        group_hits = {}                                   # rules fired anywhere in the correlated group
        for e in group:
            for code, reason in e.hits_json:
                group_hits.setdefault(code, reason)
        r_score = min(100.0, float(sum(rules.get(c, 0) for c in group_hits)))
        risk, comp = fuse(r_score, a_score, c_score, i_score)
        ev.risk_score = risk
        if risk < threshold:
            continue

        keys = set().union(*(entities(e) for e in group if e.signals_json))
        inc = next((i for i in db.query(Incident).filter(Incident.status.in_(OPEN),
                    Incident.last_seen >= ev.timestamp - timedelta(minutes=window)) if keys & set(i.entity_keys)), None)
        group_signals = set(c_info["signals"])
        explanation = {
            "risk": risk, "components": comp,
            "reasons": [f"{c}: {r}" for c, r in sorted(group_hits.items())],
            "anomaly": {"method": a_method, "features": a_feats},
            "correlation": c_info, "intel": {"asset": asset.hostname if asset else None, "cves": cves},
            "actions": _actions(group_signals, ev, cves), "trigger_event": ev.id,
        }
        main = ev.actor or ev.source_ip or (asset.hostname if asset else "unknown")
        if inc is None:
            inc = Incident(title=_title(group_signals, main), risk_score=risk, severity=severity(risk), status="NEW",
                           explanation_json=explanation, entity_keys=sorted(keys), first_seen=ev.timestamp, last_seen=ev.timestamp)
            db.add(inc)
            db.flush()
            created.add(inc.id)
        else:
            if risk >= inc.risk_score:
                inc.risk_score, inc.severity, inc.explanation_json = risk, severity(risk), explanation
                inc.title = _title(group_signals, main)
            inc.entity_keys = sorted(set(inc.entity_keys) | keys)
            inc.last_seen = max(inc.last_seen, ev.timestamp)
            updated.add(inc.id)
        have = {e.event_id for e in inc.evidence}
        for e in group:
            if e.signals_json and e.id not in have:
                code = e.hits_json[0][0] if e.hits_json else None
                reason = "; ".join(r for _, r in e.hits_json) or "signals: " + ", ".join(e.signals_json)
                inc.evidence.append(IncidentEvidence(event_id=e.id, rule_id=rule_ids.get(code), reason=reason[:300],
                                                     weight=e.risk_score))
                e.incident_id = inc.id
        db.flush()
        rebuild_graph(db, inc)

    db.commit()
    return {"processed": len(events), "incidents_created": sorted(created), "incidents_updated": sorted(updated - created)}


def retrain(db: Session, engine=None) -> dict:
    """Fits Isolation Forest on stored events' features (recomputed from history)."""
    engine = engine or anomaly_mod.engine
    evs = db.query(SecurityEvent).order_by(SecurityEvent.timestamp).all()
    X = [anomaly_mod.features(e, _history(db, e), _context(db, e, None)) for e in evs]
    ok = engine.fit(np.array(X)) if X else False
    return {"trained": ok, "samples": len(X), "minimum": anomaly_mod.MIN_TRAIN}
