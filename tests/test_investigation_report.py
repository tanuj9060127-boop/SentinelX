from app.services.demo_data import (
    build_demo_events,
    build_approved_change_events,
)
from app.services.pipeline import analyze_events
from app.services.investigation_report import generate_investigation_report


def test_investigation_report_generation():
    events = build_demo_events()
    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events, findings, incidents
    )

    assert len(reports) == 1

    report = reports[0]

    assert report["incident"]["risk_score"] == 95
    assert len(report["timeline"]) > 0
    assert len(report["evidence_analysis"]["findings"]) == 4
    assert len(report["investigation_gaps"]) > 0
    assert len(report["recommended_actions"]) > 0


def test_report_distinguishes_observed_and_inferred_activity():
    events = build_demo_events()
    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events, findings, incidents
    )

    report = reports[0]

    classifications = {
        item["classification"]
        for item in report["timeline"]
    }

    assert "observed" in classifications

    interpretation_types = {
        item["classification"]
        for item in report["evidence_analysis"]["interpretation"]
    }

    assert "inferred" in interpretation_types
    assert "unverified" in interpretation_types


def test_approved_change_is_marked_unverified():
    events = build_approved_change_events()
    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events, findings, incidents
    )

    approval = reports[0]["approval_assessment"]

    assert approval["status"] == "unverified"
    assert "CHG-DEMO-1042" in approval["change_tickets"]


def test_missing_approval_claim_is_not_treated_as_approved():
    events = build_demo_events()
    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events, findings, incidents
    )

    approval = reports[0]["approval_assessment"]

    assert approval["status"] == "no_approval_claim_found"
    assert approval["change_tickets"] == []