"""Request validation at the trust boundary."""
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class EventIn(BaseModel):
    timestamp: datetime
    event_type: Literal["auth", "network", "endpoint", "application", "vulnerability"]
    actor: str | None = Field(default=None, max_length=100)
    device_id: str | None = Field(default=None, max_length=100)
    source_ip: str | None = None
    resource: str | None = Field(default=None, max_length=200)
    action: str = Field(min_length=1, max_length=50)
    status: Literal["success", "failure"]
    severity: int = Field(default=0, ge=0, le=10)
    asset_id: int | None = None
    metadata: dict = Field(default_factory=dict)

    @field_validator("source_ip")
    @classmethod
    def valid_ip(cls, v):
        if v is not None:
            ip_address(v)                     # raises ValueError -> HTTP 422
        return v

    @field_validator("actor")
    @classmethod
    def norm_actor(cls, v):
        return v.strip().lower() or None if v else None

    @field_validator("timestamp")
    @classmethod
    def to_utc_naive(cls, v):
        return v.astimezone(timezone.utc).replace(tzinfo=None) if v.tzinfo else v


class StatusIn(BaseModel):
    status: Literal["NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"]
    note: str | None = Field(default=None, max_length=500)


class AssetIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    ip_address: str | None = None
    owner: str | None = Field(default=None, max_length=100)
    criticality: int = Field(default=3, ge=1, le=5)
    internet_exposed: bool = False
    cves: list[str] = Field(default_factory=list)

    @field_validator("ip_address")
    @classmethod
    def valid_ip(cls, v):
        if v:
            ip_address(v)
        return v or None

    @field_validator("cves")
    @classmethod
    def valid_cves(cls, v):
        import re
        bad = [c for c in v if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", c)]
        if bad:
            raise ValueError(f"invalid CVE id: {bad[0]}")
        return v


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=50, pattern=r"^[a-z0-9._-]+$")
    email: str = Field(max_length=120, pattern=r"^[^@\s]+@[^@\s]+$")
    password: str = Field(min_length=10, max_length=72)
    role: Literal["admin", "analyst", "researcher"]


class UserPatch(BaseModel):
    role: Literal["admin", "analyst", "researcher"] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=10, max_length=72)


class RulePatch(BaseModel):
    enabled: bool | None = None
    weight: int | None = Field(default=None, ge=0, le=100)


class SimulateIn(BaseModel):
    seed: int = 42
    users: int = Field(default=25, ge=5, le=30)
    hours: int = Field(default=24, ge=1, le=72)
    scenarios: list[Literal["brute_force", "takeover", "spraying", "offhours", "kev"]] = Field(
        default_factory=lambda: ["brute_force", "takeover", "spraying", "offhours", "kev"])


class EvaluateIn(SimulateIn):
    repetitions: int = Field(default=1, ge=1, le=5)


class PqcIn(BaseModel):
    algorithms: list[str] = Field(min_length=1)
    iterations: int = Field(default=100, ge=1, le=5000)
