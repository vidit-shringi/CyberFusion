"""Threat-intelligence sync: CISA KEV catalog and NVD CVE API 2.0, with cached fallback."""
import json
import time
import urllib.request
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import AssetVulnerability, Setting, Vulnerability, now
from app.seed import severity_of

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"


def fetch_json(url: str, timeout: int = 20) -> dict:
    headers = {"User-Agent": "CyberFusion/1.0"}
    if settings.NVD_API_KEY and "nvd.nist.gov" in url:
        headers["apiKey"] = settings.NVD_API_KEY
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        return json.load(r)


def _nvd_fields(data: dict) -> dict | None:
    items = data.get("vulnerabilities") or []
    if not items:
        return None
    cve = items[0]["cve"]
    metrics = cve.get("metrics", {})
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            primary = next((m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0])
            score = primary["cvssData"]["baseScore"]
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    pub = cve.get("published")
    return {"cvss_score": score, "description": desc, "published_at": datetime.fromisoformat(pub[:19]) if pub else None}


def sync(db: Session, fetch=None) -> dict:
    fetch = fetch or fetch_json               # looked up at call time so tests can replace it
    status = {"kev": "ok", "nvd_updated": 0, "nvd_failed": 0, "stale": False}
    linked = [row[0] for row in db.query(AssetVulnerability.cve_id).distinct()]
    try:
        kev = {v["cveID"] for v in fetch(KEV_URL)["vulnerabilities"]}
        for v in db.query(Vulnerability):
            v.kev_listed = v.cve_id in kev
    except Exception as e:                    # network or format problem: keep cached flags
        status.update(kev=f"unavailable ({type(e).__name__}); cached flags kept", stale=True)
    for i, cve_id in enumerate(linked):
        try:
            fields = _nvd_fields(fetch(NVD_URL.format(cve_id)))
            if fields is None:
                raise ValueError("CVE not found")
            v = db.get(Vulnerability, cve_id)
            if fields["cvss_score"] is not None:
                v.cvss_score, v.cvss_severity = fields["cvss_score"], severity_of(fields["cvss_score"])
            v.description = fields["description"] or v.description
            v.published_at = fields["published_at"] or v.published_at
            v.synced_at = now()
            status["nvd_updated"] += 1
        except Exception:
            status["nvd_failed"] += 1
        if i < len(linked) - 1:
            time.sleep(0.7 if settings.NVD_API_KEY else 6.5)   # NVD public rate limit: 5 requests / 30 s
    status["stale"] = status["stale"] or status["nvd_failed"] > 0
    status["last_sync"] = now().isoformat(timespec="seconds")
    db.merge(Setting(key="intel", value=status))
    db.commit()
    return status
