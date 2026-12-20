from typing import Any, Literal
from pydantic import BaseModel, Field

class PolicyStatement(BaseModel):
    Sid: str | None = None
    Effect: Literal['Allow', 'Deny']
    Action: str | list[str] | None = None
    Resource: str | list[str] | None = None
    NotAction: str | list[str] | None = None
    NotResource: str | list[str] | None = None
    Condition: dict[str, Any] | None = None

class PolicyDocument(BaseModel):
    Version: str | None = None
    Statement: PolicyStatement | list[PolicyStatement]

class PermissionRequest(BaseModel):
    action: str
    resource: str

class PermissionDecision(BaseModel):
    action: str
    resource: str
    decision: Literal['allowed', 'explicit_deny', 'not_covered', 'indeterminate']
    matched_statements: list[str] = Field(default_factory=list)
    explanation: str

class PolicyFinding(BaseModel):
    code: str
    severity: Literal['info', 'low', 'medium', 'high', 'critical']
    title: str
    detail: str
    statement_ids: list[str] = Field(default_factory=list)

class IAMAnalysisResponse(BaseModel):
    scenario: str
    evaluation_mode: str
    policy_name: str
    decisions: list[PermissionDecision]
    findings: list[PolicyFinding]
    limitations: list[str]
