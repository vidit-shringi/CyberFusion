"""Explainable risk fusion."""
WEIGHTS = {"rule": 0.35, "anomaly": 0.25, "correlation": 0.20, "intel": 0.20}


def severity(score: float) -> str:
    return "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 40 else "LOW"


def intel_score(asset) -> tuple[float, list[str]]:
    """CVSS×10, +20 if KEV, ×1.0 exposed / ×0.6 internal, capped at 100. Uses unpatched CVEs only."""
    if asset is None:
        return 0.0, []
    best, cves = 0.0, []
    for av in asset.vulns:
        if not av.patched:
            cves.append(av.cve_id)
            best = max(best, av.vuln.cvss_score * 10 + (20 if av.vuln.kev_listed else 0))
    return min(100.0, best * (1.0 if asset.internet_exposed else 0.6)), cves


def fuse(rule: float, anomaly: float, corr: float, intel: float) -> tuple[float, dict]:
    comp = {"rule": rule, "anomaly": anomaly, "correlation": corr, "intel": intel}
    total = round(min(100.0, max(0.0, sum(WEIGHTS[k] * v for k, v in comp.items()))), 2)
    return total, comp
