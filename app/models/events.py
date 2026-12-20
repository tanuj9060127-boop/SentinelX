from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]


class SecurityEvent(BaseModel):
    event_id: str
    timestamp: datetime
    account_id: str
    region: str
    actor: str
    source_ip: str
    event_name: str
    resource_id: str | None = None
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str
    rule_id: str
    title: str
    severity: Severity
    explanation: str
    evidence_event_ids: list[str]
    actor: str
    account_id: str
    first_seen: datetime
    last_seen: datetime
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    risk_factors: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    incident_id: str
    title: str
    severity: Severity
    status: Literal["open", "investigating", "resolved"] = "open"
    summary: str
    actor: str
    account_id: str
    finding_ids: list[str]
    evidence_event_ids: list[str]
    timeline: list[datetime]
    recommended_next_steps: list[str]
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    risk_factors: list[str] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    events_received: int
    findings: list[Finding]
    incidents: list[Incident]
    mode: str


class GraphNode(BaseModel):
    node_id: str
    node_type: Literal["account", "identity", "access_key", "permission_change", "resource", "event", "finding", "incident"]
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    edge_id: str
    source: str
    target: str
    relationship: str
    evidence_event_ids: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    basis: Literal["observed", "derived"]
    explanation: str


class AttackGraphResponse(BaseModel):
    scenario: Literal["suspicious", "approved"]
    graph_version: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    summary: dict[str, int]
    interpretation: list[str]
    limitations: list[str]
