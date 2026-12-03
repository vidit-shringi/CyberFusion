"""Seeded synthetic events: normal activity plus labelled attack scenarios. Same seed → same events."""
import random
from datetime import datetime, timedelta

SCENARIOS = {
    "brute_force": "Brute force followed by success",
    "takeover": "Account takeover with privilege escalation",
    "spraying": "Password spraying",
    "offhours": "Off-hours sensitive data access",
    "kev": "Activity on KEV-vulnerable exposed server",
}
NAMES = ["r.kapoor", "s.iyer", "a.mehta", "p.nair", "m.shah", "d.rao", "n.joshi", "k.verma", "t.singh", "v.bansal",
         "h.gupta", "j.das", "l.menon", "y.khan", "e.roy", "f.ali", "g.patel", "b.sen", "c.bose", "o.jain",
         "q.dutta", "u.reddy", "w.pillai", "x.sharma", "z.thakur", "i.chopra", "s.malik", "r.saxena", "a.kulkarni", "m.bhatt"]
RESOURCES = ["sso.portal", "mail", "crm/accounts", "wiki/home", "fileserver-01/projects", "erp/orders"]
SENSITIVE = "fileserver-01/finance/payroll_2026_q4.xlsx"


def _ev(t, etype, actor, device, ip, action, status, label, scenario=None, resource=None, severity=2, **meta):
    return {"timestamp": t, "event_type": etype, "actor": actor, "device_id": device, "source_ip": ip, "resource": resource,
            "action": action, "status": status, "severity": severity, "asset_id": None,
            "metadata": {"label": label, **({"scenario": scenario} if scenario else {}), **meta}}


def generate(seed: int = 42, users: int = 25, hours: int = 24, scenarios=tuple(SCENARIOS), end: datetime | None = None) -> list[dict]:
    rnd = random.Random(seed)
    end = end or datetime(2026, 9, 2, 12, 0)          # fixed default so research runs are reproducible
    start = end - timedelta(hours=hours)
    people = NAMES[:max(5, min(users, len(NAMES)))]
    home = {u: (f"LT-{100 + i:04d}", f"10.20.{4 + i // 50}.{10 + i}") for i, u in enumerate(people)}
    ev = []

    # normal activity: working-hour logins, resource access, VPN use, occasional typo, one routine admin change
    for day in range(hours // 24 + 1):
        for u in people:
            dev, ip = home[u]
            base = start.replace(hour=0, minute=0) + timedelta(days=day)
            for _ in range(rnd.randint(2, 5)):
                t = base + timedelta(hours=rnd.uniform(9, 18.5))
                if not start <= t < end:
                    continue
                if rnd.random() < 0.08:  # typo then success
                    ev.append(_ev(t - timedelta(seconds=20), "auth", u, dev, ip, "login", "failure", "normal", resource="sso.portal"))
                ev.append(_ev(t, "auth", u, dev, ip, "login", "success", "normal", resource="sso.portal"))
                for k in range(rnd.randint(1, 3)):
                    ev.append(_ev(t + timedelta(minutes=5 + 7 * k), "application", u, dev, ip, "file_read", "success", "normal",
                                  resource=rnd.choice(RESOURCES)))
                if rnd.random() < 0.15:
                    ev.append(_ev(t + timedelta(minutes=2), "network", u, dev, ip, "vpn_connect", "success", "normal", resource="vpn-gw-01"))
        t = start.replace(hour=11, minute=30) + timedelta(days=day)
        if start <= t < end:
            ev.append(_ev(t - timedelta(hours=2, minutes=25), "auth", "it.admin", "LT-0001", "10.20.1.2", "login", "success",
                          "normal", resource="sso.portal"))
            ev.append(_ev(t, "application", "it.admin", "LT-0001", "10.20.1.2", "role_change", "success", "normal",
                          resource="erp/roles", target_user=rnd.choice(people)))

    att = end - timedelta(hours=rnd.uniform(2, 6))
    out_ip = lambda: f"203.0.113.{rnd.randint(5, 250)}"
    if "brute_force" in scenarios:
        v, ip = rnd.choice(people), out_ip()
        for i in range(7):
            ev.append(_ev(att + timedelta(seconds=25 * i), "auth", v, "UNKNOWN-PC", ip, "login", "failure", "attack", "brute_force", resource="sso.portal"))
        ev.append(_ev(att + timedelta(seconds=200), "auth", v, "UNKNOWN-PC", ip, "login", "success", "attack", "brute_force", resource="sso.portal"))
    if "takeover" in scenarios:
        v, ip, t = people[0], out_ip(), end.replace(hour=2, minute=4) if end.hour > 3 else end - timedelta(hours=1)
        for i in range(4):
            ev.append(_ev(t + timedelta(seconds=30 * i), "auth", v, "LAPTOP-NEW-7", ip, "login", "failure", "attack", "takeover", resource="sso.portal"))
        ev.append(_ev(t + timedelta(minutes=2), "auth", v, "LAPTOP-NEW-7", ip, "login", "success", "attack", "takeover", resource="sso.portal", mfa=False))
        ev.append(_ev(t + timedelta(minutes=5), "application", v, "LAPTOP-NEW-7", ip, "role_change", "success", "attack", "takeover",
                      resource="erp/roles", severity=6, new_role="finance-admin"))
        ev.append(_ev(t + timedelta(minutes=8), "application", v, "LAPTOP-NEW-7", ip, "file_read", "success", "attack", "takeover",
                      resource=SENSITIVE, severity=6, sensitive=True))
    if "spraying" in scenarios:
        ip, t = "198.51.100.23", att + timedelta(minutes=40)
        for i, u in enumerate(rnd.sample(people, min(8, len(people)))):
            ev.append(_ev(t + timedelta(seconds=35 * i), "auth", u, "UNKNOWN-HOST", ip, "login", "failure", "attack", "spraying", resource="sso.portal"))
    if "offhours" in scenarios:
        u = people[1]
        dev, ip = home[u]
        t = (end - timedelta(days=1)).replace(hour=23, minute=40) if end.hour < 23 else end.replace(hour=23, minute=0)
        if t < start:
            t = start + timedelta(minutes=10)
        for i in range(4):
            ev.append(_ev(t + timedelta(minutes=3 * i), "application", u, dev, ip, "file_read", "success", "attack", "offhours",
                          resource=SENSITIVE.replace("payroll", f"hr_export_{i}_payroll"), severity=5, sensitive=True))
    if "kev" in scenarios:
        ip, t = out_ip(), att + timedelta(minutes=90)
        for i in range(6):
            ev.append(_ev(t + timedelta(seconds=15 * i), "network", None, "vpn-gw-01", ip, "http_request",
                          "failure" if i < 5 else "success", "attack", "kev", resource="/oauth/idp/.well-known/openid-configuration", severity=7))
    return [e for e in ev if e["timestamp"] <= end]
