"""Baseline (alert on every rule hit) vs CyberFusion (correlated incidents), on seeded synthetic data."""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.engines.anomaly import AnomalyEngine
from app.models import Incident, SecurityEvent
from app.seed import init_db
from app.services.pipeline import process, retrain
from app.simulator.generator import generate


def _scratch_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    init_db(eng, db, demo=True)
    return db


def _ratio(a, b):
    return round(a / b, 3) if b else 0.0


def run_once(seed: int, scenarios, users=25, hours=24) -> dict:
    events = generate(seed=seed, users=users, hours=hours, scenarios=scenarios)
    # pass 1: learn the behaviour model without labels; pass 2: score with it
    model = AnomalyEngine(seed=seed)
    db1 = _scratch_db()
    process(db1, events, engine=model)
    trained = retrain(db1, engine=model)["trained"]
    db = _scratch_db()
    process(db, events, engine=model)

    evs = db.query(SecurityEvent).all()
    label = {e.id: (e.metadata_json or {}).get("label") for e in evs}
    scen = {e.id: (e.metadata_json or {}).get("scenario") for e in evs}
    injected = {s for s in scen.values() if s}

    alerts = [e for e in evs if e.hits_json]
    b_tp = sum(1 for e in alerts if label[e.id] == "attack")
    b_found = {scen[e.id] for e in alerts if scen[e.id]}

    incs = db.query(Incident).all()
    f_tp, f_found = 0, set()
    for inc in incs:
        ids = [x.event_id for x in inc.evidence]
        if any(label[i] == "attack" for i in ids):
            f_tp += 1
        f_found |= {scen[i] for i in ids if scen[i]}

    def metrics(n, tp, found):
        p, r = _ratio(tp, n), _ratio(len(found), len(injected))
        return {"detections": n, "true_positives": tp, "precision": p, "recall": r,
                "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0, "scenarios_detected": sorted(found)}

    return {"seed": seed, "events": len(evs), "attack_events": sum(1 for v in label.values() if v == "attack"),
            "scenarios": sorted(injected), "anomaly_method": "isolation_forest" if trained else "heuristic",
            "baseline": metrics(len(alerts), b_tp, b_found), "cyberfusion": metrics(len(incs), f_tp, f_found),
            "alert_reduction": round(1 - len(incs) / len(alerts), 3) if alerts else 0.0}


def evaluate(seed: int = 42, repetitions: int = 1, scenarios=None, users=25, hours=24) -> dict:
    from app.simulator.generator import SCENARIOS
    runs = [run_once(seed + k, scenarios or tuple(SCENARIOS), users, hours) for k in range(repetitions)]
    avg = lambda side, key: round(sum(r[side][key] for r in runs) / len(runs), 3)
    summary = {side: {k: avg(side, k) for k in ("detections", "precision", "recall", "f1")} for side in ("baseline", "cyberfusion")}
    summary["alert_reduction"] = round(sum(r["alert_reduction"] for r in runs) / len(runs), 3)
    return {"runs": runs, "summary": summary}
