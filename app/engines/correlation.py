"""Entity and time-window correlation."""
from datetime import timedelta


def entities(ev) -> set[str]:
    # identity entities only: shared infrastructure (e.g. the SSO portal) would link unrelated users
    keys = {"user": ev.actor, "device": ev.device_id, "ip": ev.source_ip}
    return {f"{k}:{v}" for k, v in keys.items() if v not in (None, "", "—")}


def group_for(ev, hist, window_min: int) -> list:
    """Events sharing any entity with ev inside the window (ev included)."""
    start, keys = ev.timestamp - timedelta(minutes=window_min), entities(ev)
    return [h for h in hist if h.timestamp >= start and entities(h) & keys] + [ev]


def correlation_score(group) -> tuple[float, dict]:
    """20 points per distinct signal type + 10 per extra linked entity, over events that carry signals."""
    flagged = [e for e in group if e.signals_json]
    signals = sorted({s for e in flagged for s in e.signals_json})
    linked = sorted(set().union(*(entities(e) for e in flagged))) if flagged else []
    score = 20 * len(signals) + 10 * max(0, len(linked) - 1) if signals else 0
    return min(100.0, float(score)), {"signals": signals, "entities": linked, "events": len(flagged)}
