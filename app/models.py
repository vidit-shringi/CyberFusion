"""SQLAlchemy models — the ten tables of the data dictionary (Chapter 3.5) plus a settings table."""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)   # stored as naive UTC


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    email: Mapped[str] = mapped_column(String(120), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20))            # admin | analyst | researcher
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(100), unique=True)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    owner: Mapped[str | None] = mapped_column(String(100))
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    vulns: Mapped[list["AssetVulnerability"]] = relationship(back_populates="asset")


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    event_type: Mapped[str] = mapped_column(String(30))
    actor: Mapped[str | None] = mapped_column(String(100), index=True)
    device_id: Mapped[str | None] = mapped_column(String(100), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    resource: Mapped[str | None] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20))
    severity: Mapped[int] = mapped_column(Integer, default=0)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    signals_json: Mapped[list] = mapped_column(JSON, default=list)   # signal types this event contributed
    hits_json: Mapped[list] = mapped_column(JSON, default=list)      # [[rule code, reason], ...]
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    incident_id: Mapped[int | None] = mapped_column(Integer)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(10), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text)
    weight: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    risk_score: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="NEW")
    assigned_to: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    explanation_json: Mapped[dict] = mapped_column(JSON, default=dict)
    entity_keys: Mapped[list] = mapped_column(JSON, default=list)
    notes: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now, onupdate=now)
    evidence: Mapped[list["IncidentEvidence"]] = relationship(back_populates="incident", order_by="IncidentEvidence.id")


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"))
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id"))
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("detection_rules.id"))
    reason: Mapped[str] = mapped_column(String(300))
    weight: Mapped[float] = mapped_column(Float, default=0)
    incident: Mapped[Incident] = relationship(back_populates="evidence")
    event: Mapped[SecurityEvent] = relationship()


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float] = mapped_column(Float, default=0)
    cvss_severity: Mapped[str | None] = mapped_column(String(10))
    kev_listed: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime)
    synced_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class AssetVulnerability(Base):
    __tablename__ = "asset_vulnerabilities"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"))
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=now)
    patched: Mapped[bool] = mapped_column(Boolean, default=False)
    asset: Mapped[Asset] = relationship(back_populates="vulns")
    vuln: Mapped[Vulnerability] = relationship()


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"))
    source_node: Mapped[str] = mapped_column(String(150))
    target_node: Mapped[str] = mapped_column(String(150))
    relation: Mapped[str] = mapped_column(String(40))


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(50))
    target: Mapped[str | None] = mapped_column(String(150))
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=now)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(50), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
