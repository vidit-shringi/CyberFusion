"""Creates tables and, on first start, demo users, detection rules, assets and cached CVE data."""
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.db import Base
from app.models import Asset, AssetVulnerability, DetectionRule, Setting, User, Vulnerability

RULES = [
    ("R1", "Brute-force login", "5 or more failed logins for the same user within 10 minutes", 30),
    ("R2", "Success after failures", "Successful login after 3 or more failures within 15 minutes", 25),
    ("R3", "New device + privilege", "Privileged action from a device first seen for the user in the last 30 minutes", 30),
    ("R4", "Unusual IP after failures", "Login from an IP never seen for the user, following authentication failures", 20),
    ("R5", "Privilege escalation", "Role change or addition to an administrative group", 35),
    ("R6", "Off-hours sensitive access", "Access to a sensitive resource outside 08:00–20:00", 20),
    ("R7", "KEV on exposed asset", "Event involves an internet-exposed asset with an unpatched KEV-listed CVE", 40),
    ("R8", "Password spraying", "Failed logins for 5 or more different users from one IP within 10 minutes", 25),
]
USERS = [("admin", "admin"), ("kriti", "analyst"), ("vidit", "researcher")]
ASSETS = [("vpn-gw-01", "198.51.100.90", "Network team", 5, True), ("fw-edge-02", "198.51.100.2", "Network team", 5, True),
          ("mft-01", "198.51.100.45", "IT operations", 4, True), ("app-legacy-03", "10.20.2.14", "Finance apps", 3, False),
          ("api-orders-01", "10.20.2.30", "Platform", 4, False), ("build-02", "10.20.3.8", "Engineering", 2, False),
          ("sso.portal", "10.20.1.20", "Identity team", 5, False), ("fileserver-01", "10.20.1.40", "IT operations", 4, False)]
# Cached until the first successful NVD/KEV sync replaces them.
VULNS = [("CVE-2023-4966", 9.4, True, "Citrix NetScaler ADC/Gateway sensitive information disclosure (Citrix Bleed)", "vpn-gw-01", False),
         ("CVE-2024-3400", 10.0, True, "PAN-OS GlobalProtect command injection", "fw-edge-02", True),
         ("CVE-2023-34362", 9.8, True, "MOVEit Transfer SQL injection", "mft-01", False),
         ("CVE-2021-44228", 10.0, True, "Apache Log4j2 JNDI remote code execution (Log4Shell)", "app-legacy-03", False),
         ("CVE-2022-22965", 9.8, True, "Spring Framework remote code execution (Spring4Shell)", "api-orders-01", True),
         ("CVE-2023-38545", 9.8, False, "curl SOCKS5 heap buffer overflow", "build-02", False)]


def severity_of(cvss: float) -> str:
    return "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM" if cvss >= 4 else "LOW" if cvss > 0 else "NONE"


def init_db(engine, db: Session, demo: bool = settings.SEED_DEMO):
    Base.metadata.create_all(engine)
    if db.query(DetectionRule).count() == 0:
        db.add_all(DetectionRule(code=c, name=n, description=d, weight=w) for c, n, d, w in RULES)
    if demo and db.query(User).count() == 0:
        db.add_all(User(username=u, email=f"{u}@cyberfusion.local", role=r,
                        password_hash=hash_password(settings.DEMO_PASSWORD)) for u, r in USERS)
    if demo and db.query(Asset).count() == 0:
        assets = {h: Asset(hostname=h, ip_address=ip, owner=o, criticality=c, internet_exposed=e) for h, ip, o, c, e in ASSETS}
        db.add_all(assets.values())
        for cve, cvss, kev, desc, host, patched in VULNS:
            db.add(Vulnerability(cve_id=cve, cvss_score=cvss, cvss_severity=severity_of(cvss), kev_listed=kev, description=desc))
            db.add(AssetVulnerability(asset=assets[host], cve_id=cve, patched=patched))
        db.merge(Setting(key="intel", value={"last_sync": None, "stale": True, "note": "Bundled demo data; run a sync to refresh"}))
    db.commit()
