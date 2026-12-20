from typing import Literal
from fastapi import APIRouter, Query
from app.models.events import AnalysisResponse, AttackGraphResponse
from app.services.demo_data import build_demo_events, build_approved_change_events
from app.services.pipeline import analyze_events
from app.services.attack_graph import build_attack_graph

router = APIRouter(prefix="/api/v1", tags=["analysis"])


def _run_analysis(events):
    findings, incidents = analyze_events(events)
    return findings, incidents


@router.post("/demo/analyze", response_model=AnalysisResponse)
def analyze_demo():
    """Analyze a synthetic suspicious sequence; no AWS connection or action is performed."""
    events = build_demo_events()
    findings, incidents = _run_analysis(events)
    return AnalysisResponse(events_received=len(events), findings=findings, incidents=incidents,
                            mode="synthetic_read_only_demo")


@router.post("/demo/approved-change", response_model=AnalysisResponse)
def analyze_approved_change():
    """Analyze a synthetic administrative change; its ticket is not externally verified."""
    events = build_approved_change_events()
    findings, incidents = _run_analysis(events)
    return AnalysisResponse(events_received=len(events), findings=findings, incidents=incidents,
                            mode="synthetic_approved_change_demo")


@router.get("/demo/attack-graph", response_model=AttackGraphResponse, tags=["attack graph"])
def get_demo_attack_graph(scenario: Literal["suspicious", "approved"] = Query(default="suspicious")):
    """Return an evidence-backed graph for one synthetic scenario."""
    events = build_demo_events() if scenario == "suspicious" else build_approved_change_events()
    findings, incidents = _run_analysis(events)
    nodes, edges = build_attack_graph(events, findings, incidents)
    node_counts = {}
    edge_counts = {}
    for node in nodes:
        node_counts[node.node_type] = node_counts.get(node.node_type, 0) + 1
    for edge in edges:
        edge_counts[edge.relationship] = edge_counts.get(edge.relationship, 0) + 1
    return AttackGraphResponse(
        scenario=scenario,
        graph_version="0.4.0",
        nodes=nodes,
        edges=edges,
        summary={"nodes": len(nodes), "edges": len(edges), **{f"nodes_{k}": v for k, v in node_counts.items()}},
        interpretation=[
            "Solid observed relationships are built from explicit event fields.",
            "Derived relationships represent detector evidence links, incident grouping or timestamp ordering.",
            "PRECEDED_IN_TIME means chronological order only; it does not prove causation.",
        ],
        limitations=[
            "All data is synthetic; no AWS account is connected.",
            "IAM policy documents and effective permissions are not ingested, so the graph does not claim a policy grants access to a resource.",
            "Approval markers and change-ticket IDs are demo metadata, not independently verified.",
            "The graph is an investigation aid, not a verdict or an automated response system.",
        ],
    )

from app.models.iam import IAMAnalysisResponse
from app.services.iam_demo import get_demo_policy, REQUESTS
from app.services.iam_analyzer import evaluate_policy

@router.get("/demo/iam-analysis", response_model=IAMAnalysisResponse, tags=["IAM intelligence"])
def get_demo_iam_analysis(scenario: Literal["suspicious", "approved"] = Query(default="suspicious")):
    """Evaluate a synthetic identity-policy subset against a fixed set of action/resource requests."""
    policy_name, policy = get_demo_policy(scenario)
    decisions, findings = evaluate_policy(policy, REQUESTS)
    return IAMAnalysisResponse(
        scenario=scenario,
        evaluation_mode="sentinelx_identity_policy_subset_v0.4",
        policy_name=policy_name,
        decisions=decisions,
        findings=findings,
        limitations=[
            "Synthetic policy documents and resources only; no AWS account is connected.",
            "This is not the AWS IAM policy simulator and is not a complete AWS authorization decision.",
            "Conditions, NotAction, NotResource, resource policies, SCPs, permission boundaries, session policies, trust policies, service control context and cross-account evaluation are not fully evaluated.",
            "An 'allowed' result means only that this supplied identity-policy subset contains a matching Allow and no matching explicit Deny.",
            "Use AWS IAM Access Analyzer and the IAM policy simulator for authoritative validation before making access decisions."
        ],
    )
from app.services.investigation_report import generate_investigation_report
@router.get(
    "/demo/investigation-report",
    tags=["Investigation Reports"]
)
def get_investigation_report(
    scenario: Literal["suspicious", "approved"] = Query(default="suspicious")
):
    """
    Generate an evidence-linked investigation report
    for a synthetic security scenario.
    """

    events = (
        build_demo_events()
        if scenario == "suspicious"
        else build_approved_change_events()
    )

    findings, incidents = _run_analysis(events)

    reports = generate_investigation_report(
        events,
        findings,
        incidents,
    )

    return {
        "scenario": scenario,
        "mode": "synthetic_read_only_demo",
        "reports_generated": len(reports),
        "reports": reports,
    }

# SentinelX v0.5 - Persistent Investigation History

from fastapi import HTTPException
from app.services.investigation_storage import (
    save_investigation,
    list_investigations,
    get_investigation,
)


@router.post("/demo/investigations", tags=["Investigation History"])
def create_saved_investigation(
    scenario: Literal["suspicious", "approved"] = Query(default="suspicious")
):
    events = (
        build_demo_events()
        if scenario == "suspicious"
        else build_approved_change_events()
    )

    findings, incidents = _run_analysis(events)

    reports = generate_investigation_report(
        events,
        findings,
        incidents,
    )

    saved_records = [
        save_investigation(scenario, report)
        for report in reports
    ]

    return {
        "message": "Investigation saved successfully.",
        "scenario": scenario,
        "saved_count": len(saved_records),
        "investigations": saved_records,
    }


@router.get("/demo/investigations", tags=["Investigation History"])
def get_investigation_history():
    return {
        "total": len(list_investigations()),
        "investigations": list_investigations(),
    }


@router.get(
    "/demo/investigations/{history_id}",
    tags=["Investigation History"],
)
def get_saved_investigation(history_id: str):
    record = get_investigation(history_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found.",
        )

    return record

from pydantic import BaseModel, Field
from app.services.case_management import (
    get_or_create_case,
    update_case,
    add_case_note,
)


class CaseUpdateRequest(BaseModel):
    assigned_analyst: str | None = Field(default=None, max_length=100)
    status: Literal["Open", "In Progress", "Closed"] | None = None


class CaseNoteRequest(BaseModel):
    author: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=3000)


@router.get(
    "/demo/investigations/{history_id}/case",
    tags=["Case Management"],
)
def get_case_details(history_id: str):
    if get_investigation(history_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    return get_or_create_case(history_id)


@router.patch(
    "/demo/investigations/{history_id}/case",
    tags=["Case Management"],
)
def update_case_details(history_id: str, payload: CaseUpdateRequest):
    if get_investigation(history_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    if payload.assigned_analyst is None and payload.status is None:
        raise HTTPException(status_code=400, detail="No case updates provided.")

    try:
        return update_case(
            history_id,
            assigned_analyst=payload.assigned_analyst,
            status=payload.status,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post(
    "/demo/investigations/{history_id}/notes",
    tags=["Case Management"],
)
def create_case_note(history_id: str, payload: CaseNoteRequest):
    if get_investigation(history_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    try:
        note = add_case_note(
            history_id,
            author=payload.author,
            content=payload.content,
        )
        return {"message": "Note added successfully.", "note": note}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
