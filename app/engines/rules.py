"""Transparent rule engine (R1–R8). Each rule returns a human-readable reason or None."""
from dataclasses import dataclass, field
from datetime import timedelta

PRIVILEGED_ACTIONS = {"role_change", "group_add_admin"}


@dataclass
class Context:
    """What a rule may know besides the event and its recent history."""
    new_device: bool = False          # device first seen for this actor within the last 30 min
    new_ip: bool = False              # no earlier successful event of this actor from this IP
    asset: object = None              # Asset model or None
    kev_cves: list = field(default_factory=list)   # unpatched KEV CVEs on the asset


@dataclass
class Hit:
    code: str
    weight: int
    reason: str


def _recent(hist, ev, minutes, **match):
    start = ev.timestamp - timedelta(minutes=minutes)
    return [h for h in hist if start <= h.timestamp <= ev.timestamp and all(getattr(h, k) == v for k, v in match.items())]


def is_privileged(ev) -> bool:
    return ev.action in PRIVILEGED_ACTIONS or bool((ev.metadata_json or {}).get("privileged"))


def r1(ev, hist, ctx):
    if ev.action == "login" and ev.status == "failure":
        n = len(_recent(hist, ev, 10, actor=ev.actor, action="login", status="failure")) + 1
        if n >= 5:
            return f"{n} failed logins for {ev.actor} in 10 min"


def r2(ev, hist, ctx):
    if ev.action == "login" and ev.status == "success":
        n = len(_recent(hist, ev, 15, actor=ev.actor, action="login", status="failure"))
        if n >= 3:
            return f"login succeeded after {n} failures"


def r3(ev, hist, ctx):
    if is_privileged(ev) and ctx.new_device:
        return f"privileged action '{ev.action}' from new device {ev.device_id}"


def r4(ev, hist, ctx):
    if ev.action == "login" and ev.status == "success" and ctx.new_ip:
        if _recent(hist, ev, 15, actor=ev.actor, status="failure"):
            return f"login from unseen IP {ev.source_ip} after failures"


def r5(ev, hist, ctx):
    if ev.action in PRIVILEGED_ACTIONS and ev.status == "success":
        return f"privilege change '{ev.action}' for {ev.actor}"


def r6(ev, hist, ctx):
    if (ev.metadata_json or {}).get("sensitive") and not 8 <= ev.timestamp.hour < 20:
        return f"sensitive resource {ev.resource} accessed at {ev.timestamp:%H:%M}"


def r7(ev, hist, ctx):
    if ctx.asset is not None and ctx.asset.internet_exposed and ctx.kev_cves:
        return f"exposed asset {ctx.asset.hostname} has unpatched KEV {ctx.kev_cves[0]}"


def r8(ev, hist, ctx):
    if ev.action == "login" and ev.status == "failure" and ev.source_ip:
        users = {h.actor for h in _recent(hist, ev, 10, source_ip=ev.source_ip, action="login", status="failure")} | {ev.actor}
        if len(users) >= 5:
            return f"failed logins for {len(users)} users from {ev.source_ip} in 10 min"


RULE_FUNCS = {"R1": r1, "R2": r2, "R3": r3, "R4": r4, "R5": r5, "R6": r6, "R7": r7, "R8": r8}


def evaluate(ev, hist, ctx, rules: dict[str, int]) -> list[Hit]:
    """rules: enabled rule code -> weight."""
    return [Hit(code, w, reason) for code, w in rules.items() if (reason := RULE_FUNCS[code](ev, hist, ctx))]


def rule_score(hits: list[Hit]) -> float:
    return min(100.0, float(sum(h.weight for h in hits)))
