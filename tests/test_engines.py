"""Unit tests: rules, risk fusion, anomaly fallback, correlation."""
from datetime import datetime, timedelta
from types import SimpleNamespace as NS

import numpy as np

from app.engines import rules
from app.engines.anomaly import AnomalyEngine, features
from app.engines.correlation import correlation_score
from app.engines.risk import fuse, intel_score, severity

T = datetime(2026, 9, 2, 10, 0)


def ev(minutes=0, **kw):
    base = dict(timestamp=T + timedelta(minutes=minutes), actor="alice", device_id="LT-1", source_ip="10.0.0.1",
                resource="sso.portal", action="login", status="success", asset_id=None, metadata_json={}, signals_json=[])
    return NS(**{**base, **kw})


ALL = {c: w for c, _, _, w in __import__("app.seed", fromlist=["RULES"]).RULES}


def codes(e, hist, ctx=None):
    return [h.code for h in rules.evaluate(e, hist, ctx or rules.Context(), ALL)]


def test_r1_brute_force_needs_five_failures():
    hist = [ev(i, status="failure") for i in range(4)]
    assert "R1" in codes(ev(5, status="failure"), hist)
    assert "R1" not in codes(ev(5, status="failure"), hist[:3])


def test_r1_window_is_ten_minutes():
    hist = [ev(i, status="failure") for i in range(4)]
    assert "R1" not in codes(ev(11, status="failure"), hist[:1] + [ev(-30, status="failure")] * 3)


def test_r2_success_after_failures():
    assert "R2" in codes(ev(5), [ev(i, status="failure") for i in range(3)])
    assert "R2" not in codes(ev(5), [ev(i, status="failure") for i in range(2)])


def test_r3_and_r5_privileged_from_new_device():
    got = codes(ev(1, action="role_change"), [], rules.Context(new_device=True))
    assert {"R3", "R5"} <= set(got)
    assert "R3" not in codes(ev(1, action="role_change"), [], rules.Context(new_device=False))


def test_r4_requires_new_ip_and_failures():
    assert "R4" in codes(ev(5), [ev(1, status="failure")], rules.Context(new_ip=True))
    assert "R4" not in codes(ev(5), [], rules.Context(new_ip=True))


def test_r6_off_hours_sensitive():
    night = ev(0, action="file_read", metadata_json={"sensitive": True})
    night.timestamp = T.replace(hour=23)
    assert "R6" in codes(night, [])
    assert "R6" not in codes(ev(0, action="file_read", metadata_json={"sensitive": True}), [])   # 10:00


def test_r7_kev_on_exposed_asset():
    asset = NS(internet_exposed=True, hostname="vpn-gw-01")
    assert "R7" in codes(ev(), [], rules.Context(asset=asset, kev_cves=["CVE-2023-4966"]))
    assert "R7" not in codes(ev(), [], rules.Context(asset=NS(internet_exposed=False, hostname="x"), kev_cves=["CVE-1"]))


def test_r8_password_spraying():
    hist = [ev(i, actor=f"u{i}", status="failure", source_ip="198.51.100.23") for i in range(4)]
    assert "R8" in codes(ev(5, actor="u9", status="failure", source_ip="198.51.100.23"), hist)


def test_disabled_rule_is_not_reported():
    hist = [ev(i, status="failure") for i in range(4)]
    assert not rules.evaluate(ev(5, status="failure"), hist, rules.Context(), {"R2": 25})


def test_risk_formula_and_bounds():
    assert fuse(85, 74, 100, 100)[0] == 88.25
    assert fuse(100, 100, 100, 100)[0] == 100
    assert fuse(0, 0, 0, 0)[0] == 0


def test_severity_boundaries():
    assert [severity(s) for s in (39.99, 40, 59.99, 60, 79.99, 80)] == ["LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL"]


def test_intel_score_rules():
    vuln = lambda cvss, kev, patched=False: NS(patched=patched, cve_id="CVE-X", vuln=NS(cvss_score=cvss, kev_listed=kev))
    assert intel_score(NS(internet_exposed=True, vulns=[vuln(9.4, True)]))[0] == 100
    assert intel_score(NS(internet_exposed=False, vulns=[vuln(10.0, True)]))[0] == 72
    assert intel_score(NS(internet_exposed=True, vulns=[vuln(10.0, True, patched=True)]))[0] == 0
    assert intel_score(None)[0] == 0


def test_anomaly_heuristic_is_labelled_when_untrained():
    score, method, feats = AnomalyEngine().score(np.array([3, 1, 1, 1, 0, 1, 1, 0], dtype=float))
    assert method == "heuristic" and score == 80 and "new_device" in feats


def test_anomaly_isolation_forest_ranks_unusual_higher():
    rng = np.random.default_rng(0)
    flag = lambda p: (rng.random(400) < p).astype(float)     # rare but present, as in real telemetry
    normal = np.column_stack([rng.integers(9, 18, 400), flag(.03), flag(.05), flag(.05), rng.integers(0, 2, 400),
                              rng.integers(1, 3, 400), flag(.02), flag(.02)])
    eng = AnomalyEngine()
    assert eng.fit(normal)
    usual = eng.score(np.array([10, 0, 0, 0, 0, 1, 0, 0], dtype=float))[0]
    odd = eng.score(np.array([3, 1, 1, 1, 6, 3, 1, 1], dtype=float))[0]
    assert odd > usual and eng.score(normal[0])[1] == "isolation_forest"


def test_anomaly_refuses_to_train_on_too_little_data():
    assert AnomalyEngine().fit(np.zeros((10, 8))) is False


def test_features_counts_failures_and_ips():
    hist = [ev(i, status="failure", source_ip=f"10.0.0.{i}") for i in range(3)]
    x = features(ev(5, status="failure"), hist, rules.Context(new_device=True))
    assert x[4] == 4 and x[5] == 3 and x[2] == 1     # ev's IP 10.0.0.1 is already in history


def test_correlation_counts_signals_and_entities():
    g = [ev(0, signals_json=["auth_failure"]), ev(1, signals_json=["new_device"], device_id="LT-9"), ev(2)]
    score, info = correlation_score(g)
    assert info["signals"] == ["auth_failure", "new_device"] and score == 20 * 2 + 10 * 3
    assert correlation_score([ev(0), ev(1)])[0] == 0
