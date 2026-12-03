from app.research.evaluation import evaluate
from app.simulator.generator import generate


def test_simulator_is_reproducible():
    assert generate(seed=11) == generate(seed=11)
    assert generate(seed=11) != generate(seed=12)


def test_simulator_labels_every_scenario():
    events = generate(seed=3)
    assert {e["metadata"].get("scenario") for e in events} - {None} == {"brute_force", "takeover", "spraying", "offhours", "kev"}


def test_evaluation_is_reproducible_and_reduces_alerts():
    a, b = evaluate(seed=42), evaluate(seed=42)
    assert a["summary"] == b["summary"]
    s = a["summary"]
    assert s["alert_reduction"] > 0.5
    assert s["cyberfusion"]["precision"] >= s["baseline"]["precision"]
