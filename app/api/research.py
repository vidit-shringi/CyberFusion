from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import RESEARCHER, current_user
from app.db import get_db
from app.engines import anomaly
from app.models import AuditLog, Setting
from app.research import evaluation, quantforensics
from app.schemas import EvaluateIn, PqcIn, SimulateIn
from app.services.pipeline import process, retrain
from app.simulator.generator import SCENARIOS, generate

router = APIRouter(prefix="/api/research", tags=["research"])


@router.get("/scenarios")
def scenarios(_=Depends(current_user)):
    return SCENARIOS


@router.post("/simulate")
def simulate(body: SimulateIn, db: Session = Depends(get_db), user=Depends(RESEARCHER)):
    end = datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
    events = generate(body.seed, body.users, body.hours, tuple(body.scenarios), end=end)
    model = None
    if not anomaly.engine.trained:          # learn behaviour first (unlabelled, scratch DB), then score live data
        scratch = evaluation._scratch_db()
        process(scratch, events)
        model = retrain(scratch)
    result = process(db, events)
    if model:
        result["model"] = model
    summary = {"seed": body.seed, "at": end.isoformat(), "events": len(events),
               "attack_events": sum(1 for e in events if e["metadata"]["label"] == "attack"),
               "incidents_opened": len(result["incidents_created"]), **result}
    db.merge(Setting(key="last_simulation", value={k: v for k, v in summary.items() if k != "model"}))
    db.add(AuditLog(user_id=user.id, action="SIMULATE", target=f"seed={body.seed} events={len(events)}"))
    db.commit()
    return summary


@router.get("/simulate/last")
def last_simulation(db: Session = Depends(get_db), _=Depends(current_user)):
    s = db.get(Setting, "last_simulation")
    return s.value if s else None


@router.post("/train")
def train(db: Session = Depends(get_db), _=Depends(RESEARCHER)):
    return retrain(db)


@router.get("/model")
def model(_=Depends(current_user)):
    return {"trained": anomaly.engine.trained, "method": "isolation_forest" if anomaly.engine.trained else "heuristic"}


@router.post("/evaluate")
def evaluate(body: EvaluateIn, _=Depends(RESEARCHER)):
    return evaluation.evaluate(body.seed, body.repetitions, tuple(body.scenarios), body.users, body.hours)


@router.get("/pqc")
def pqc_status(_=Depends(current_user)):
    return quantforensics.status()


@router.post("/pqc")
def pqc_run(body: PqcIn, _=Depends(RESEARCHER)):
    return quantforensics.benchmark(body.algorithms, body.iterations)
