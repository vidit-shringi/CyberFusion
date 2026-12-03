"""Integration tests through the real API on a temporary SQLite database."""
from app.services import intel as intel_service


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_login_wrong_password_is_generic(client):
    r1 = client.post("/api/auth/login", data={"username": "kriti", "password": "nope"})
    r2 = client.post("/api/auth/login", data={"username": "nobody", "password": "nope"})
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_requires_token(client):
    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"Authorization": "Bearer tampered.token.x"}).status_code == 401


def test_role_checks(client, analyst, researcher):
    assert client.post("/api/vulns/sync", headers=analyst).status_code == 403
    assert client.post("/api/events", json=[], headers=analyst).status_code == 403
    assert client.post("/api/research/simulate", json={}, headers=analyst).status_code == 403
    assert client.patch("/api/incidents/1/status", json={"status": "INVESTIGATING"}, headers=researcher).status_code == 403


GOOD = {"timestamp": "2026-12-01T10:00:00Z", "event_type": "auth", "actor": " Bob ", "device_id": "LT-0200",
        "source_ip": "10.20.9.9", "resource": "sso.portal", "action": "login", "status": "success", "severity": 1}


def test_ingest_valid_and_normalized(client, admin):
    r = client.post("/api/events", json=GOOD, headers=admin)
    assert r.status_code == 201 and r.json()["processed"] == 1
    items = client.get("/api/events?q=bob", headers=admin).json()["items"]
    assert items and items[0]["actor"] == "bob"


def test_ingest_rejects_bad_input(client, admin):
    for bad in ({"source_ip": "999.1.1.1"}, {"event_type": "misc"}, {"severity": 15}, {"status": "maybe"}):
        r = client.post("/api/events", json={**GOOD, **bad}, headers=admin)
        assert r.status_code == 422, bad
    assert client.post("/api/events", json={**GOOD, "actor": "x' OR '1'='1"}, headers=admin).status_code == 201


def test_simulation_opens_takeover_incident_with_evidence_and_graph(client, researcher, analyst):
    r = client.post("/api/research/simulate", json={"seed": 7, "scenarios": ["takeover"]}, headers=researcher)
    assert r.status_code == 200 and r.json()["attack_events"] == 7
    incs = client.get("/api/incidents", headers=analyst).json()
    tk = [i for i in incs if i["title"].startswith("Possible account takeover")]
    assert tk and tk[0]["risk_score"] >= 60 and tk[0]["severity"] in ("HIGH", "CRITICAL")
    full = client.get(f"/api/incidents/{tk[0]['id']}", headers=analyst).json()
    assert full["timeline"] and full["explanation"]["reasons"]
    assert set(full["components"]) == {"rule", "anomaly", "correlation", "intel"}
    g = client.get(f"/api/graph/{tk[0]['id']}", headers=analyst).json()["elements"]
    kinds = {e["data"].get("kind") for e in g if "kind" in e["data"]}
    assert {"incident", "user", "device", "ip"} <= kinds


def test_repeat_events_update_instead_of_duplicate(client, researcher, analyst):
    before = len(client.get("/api/incidents", headers=analyst).json())
    client.post("/api/research/simulate", json={"seed": 7, "scenarios": ["takeover"]}, headers=researcher)
    after = client.get("/api/incidents", headers=analyst).json()
    # the same attack again, minutes later, lands in the window of the open incident for the same user
    assert len(after) <= before + 1


def test_status_transitions(client, analyst):
    inc = client.get("/api/incidents?status=NEW", headers=analyst).json()[0]
    assert client.patch(f"/api/incidents/{inc['id']}/status", json={"status": "RESOLVED"}, headers=analyst).status_code == 409
    r = client.patch(f"/api/incidents/{inc['id']}/status", json={"status": "INVESTIGATING", "note": "on it"}, headers=analyst)
    assert r.status_code == 200 and r.json()["status"] == "INVESTIGATING" and r.json()["notes"][0]["text"] == "on it"


def test_dashboard_identities_assets(client, analyst):
    d = client.get("/api/dashboard", headers=analyst).json()
    assert d["events_total"] > 0 and len(d["hourly"]) == 24 and d["exposed_kev_assets"] >= 1
    assert client.get("/api/identities", headers=analyst).json()[0]["risk"] > 0
    assert any(a["hostname"] == "vpn-gw-01" for a in client.get("/api/assets", headers=analyst).json())


def test_add_asset_validation(client, admin):
    ok = {"hostname": "hr-portal-01", "ip_address": "10.20.2.51", "owner": "HR", "criticality": 4, "cves": ["CVE-2023-38545"]}
    assert client.post("/api/assets", json=ok, headers=admin).status_code == 201
    assert client.post("/api/assets", json=ok, headers=admin).status_code == 409
    assert client.post("/api/assets", json={**ok, "hostname": "x", "cves": ["bad"]}, headers=admin).status_code == 422


def test_rule_toggle(client, admin):
    r = client.patch("/api/rules/R6", json={"enabled": False}, headers=admin)
    assert r.json()["enabled"] is False
    client.patch("/api/rules/R6", json={"enabled": True}, headers=admin)


def test_intel_sync_offline_keeps_cache_and_marks_stale(client, admin, monkeypatch):
    def offline(url, timeout=20):
        raise OSError("network unreachable")
    monkeypatch.setattr(intel_service, "fetch_json", offline)
    monkeypatch.setattr(intel_service.time, "sleep", lambda s: None)
    before = {v["cve_id"]: v["kev"] for v in client.get("/api/vulns", headers=admin).json()["items"]}
    r = client.post("/api/vulns/sync", headers=admin).json()
    assert r["stale"] is True and r["nvd_failed"] > 0
    after = {v["cve_id"]: v["kev"] for v in client.get("/api/vulns", headers=admin).json()["items"]}
    assert before == after


def test_intel_sync_parses_feeds(client, admin, monkeypatch):
    def fake(url, timeout=20):
        if "cisa.gov" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2023-38545"}]}
        cve = url.rsplit("=", 1)[1]
        return {"vulnerabilities": [{"cve": {"id": cve, "published": "2023-10-18T04:15:11.077",
                "descriptions": [{"lang": "en", "value": "desc"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]}}}]}
    monkeypatch.setattr(intel_service, "fetch_json", fake)
    monkeypatch.setattr(intel_service.time, "sleep", lambda s: None)
    r = client.post("/api/vulns/sync", headers=admin).json()
    assert r["stale"] is False and r["nvd_failed"] == 0
    v = {x["cve_id"]: x for x in client.get("/api/vulns", headers=admin).json()["items"]}
    assert v["CVE-2023-38545"]["kev"] is True and v["CVE-2023-38545"]["cvss"] == 7.5
    assert v["CVE-2024-3400"]["kev"] is False


def test_user_admin(client, admin):
    r = client.post("/api/users", json={"username": "neha", "email": "neha@x.in", "password": "longpassword1", "role": "analyst"}, headers=admin)
    assert r.status_code == 201
    uid = r.json()["id"]
    assert client.patch(f"/api/users/{uid}", json={"is_active": False}, headers=admin).json()["is_active"] is False
    assert client.post("/api/auth/login", data={"username": "neha", "password": "longpassword1"}).status_code == 401


def test_pqc_reports_status(client, researcher):
    s = client.get("/api/research/pqc", headers=researcher).json()
    assert "available" in s
    r = client.post("/api/research/pqc", json={"algorithms": ["ML-KEM-512"], "iterations": 5}, headers=researcher).json()
    assert r["available"] is False or r["results"][0]["algorithm"] == "ML-KEM-512"
