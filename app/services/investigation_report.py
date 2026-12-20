from datetime import timezone

from app.models.events import SecurityEvent, Finding, Incident


def generate_investigation_report(
    events: list[SecurityEvent],
    findings: list[Finding],
    incidents: list[Incident],
) -> list[dict]:
    """
    Generate evidence-linked investigation reports.

    Reports are based exclusively on supplied synthetic event data.
    They do not establish malicious intent or causation.
    """

    reports = []

    event_lookup = {
        event.event_id: event
        for event in events
    }

    finding_lookup = {
        finding.finding_id: finding
        for finding in findings
    }

    for incident in incidents:

        incident_findings = [
            finding_lookup[finding_id]
            for finding_id in incident.finding_ids
            if finding_id in finding_lookup
        ]

        evidence_ids = set(incident.evidence_event_ids)

        incident_events = [
            event_lookup[event_id]
            for event_id in evidence_ids
            if event_id in event_lookup
        ]

        incident_events.sort(key=lambda event: event.timestamp)

        finding_evidence = []

        for finding in incident_findings:

            supporting_events = [
                event_lookup[event_id]
                for event_id in finding.evidence_event_ids
                if event_id in event_lookup
            ]

            finding_evidence.append({
                "finding_id": finding.finding_id,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "risk_score": finding.risk_score,
                "confidence": finding.confidence,
                "explanation": finding.explanation,
                "risk_factors": finding.risk_factors,
                "evidence": [
                    {
                        "event_id": event.event_id,
                        "timestamp": event.timestamp,
                        "event_name": event.event_name,
                        "actor": event.actor,
                        "source_ip": event.source_ip,
                        "resource_id": event.resource_id,
                        "outcome": event.outcome,
                    }
                    for event in supporting_events
                ],
            })

        max_finding_score = max(
            (finding.risk_score for finding in incident_findings),
            default=0,
        )

        correlation_bonus = max(
            0,
            incident.risk_score - max_finding_score,
        )

        observed_activity = [
            {
                "event_id": event.event_id,
                "event_name": event.event_name,
                "timestamp": event.timestamp,
                "actor": event.actor,
                "description": (
                    f"{event.event_name} was recorded for "
                    f"identity {event.actor}."
                ),
            }
            for event in incident_events
        ]

        investigation_gaps = [
            "Identity ownership has not been independently verified.",
            "The authorization context of the recorded actions has not been validated.",
            "Change-ticket references require external verification.",
            "The available events do not establish malicious intent or causation.",
        ]

        reports.append({
            "report_version": "0.1.0",
            "incident": {
                "incident_id": incident.incident_id,
                "title": incident.title,
                "severity": incident.severity,
                "status": incident.status,
                "summary": incident.summary,
                "actor": incident.actor,
                "account_id": incident.account_id,
                "risk_score": incident.risk_score,
                "confidence": incident.confidence,
            },
            "risk_assessment": {
                "highest_finding_score": max_finding_score,
                "correlation_bonus": correlation_bonus,
                "final_risk_score": incident.risk_score,
                "risk_factors": incident.risk_factors,
                "method": (
                    "Highest individual finding score plus the "
                    "correlation bonus, capped at 100."
                ),
            },
            "approval_assessment": {
    "status": (
        "unverified"
        if any(
            event.metadata.get("approved_change") is True
            and event.metadata.get("change_ticket")
            for event in incident_events
        )
        else "no_approval_claim_found"
    ),
    "change_tickets": list(dict.fromkeys(
        event.metadata["change_ticket"]
        for event in incident_events
        if event.metadata.get("approved_change") is True
        and event.metadata.get("change_ticket")
    )),
    "message": (
        (
            "Approval metadata was found, but the change ticket "
            "has not been independently verified."
        )
        if any(
            event.metadata.get("approved_change") is True
            and event.metadata.get("change_ticket")
            for event in incident_events
        )
        else "No approval claim was found in the supplied event metadata."
    ),
},
            "timeline": [
                {
                    "event_id": event.event_id,
                    "timestamp": event.timestamp,
                    "event_name": event.event_name,
                    "actor": event.actor,
                    "source_ip": event.source_ip,
                    "resource_id": event.resource_id,
                    "outcome": event.outcome,
                    "classification": "observed",
                }
                for event in incident_events
            ],
            "evidence_analysis": {
                "findings": finding_evidence,
                "observed_activity": observed_activity,
                "interpretation": [
                    {
                        "classification": "inferred",
                        "description": (
                            "The events are associated with the same "
                            "identity and fall within the correlation window."
                        ),
                    },
                    {
                        "classification": "unverified",
                        "description": (
                            "Whether the activity was authorized or malicious "
                            "has not been independently established."
                        ),
                    },
                ],
            },
            "investigation_gaps": investigation_gaps,
            "recommended_actions": incident.recommended_next_steps,
            "limitations": [
                "This report uses synthetic demonstration data.",
                "No AWS account is connected.",
                "Chronological order does not establish causation.",
                "Risk scores are heuristic investigation-priority scores.",
                "No automated containment or remediation is performed.",
            ],
        })

    return reports
def test_approved_change_is_marked_unverified():

    from app.services.demo_data import build_approved_change_events

    events = build_approved_change_events()

    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events,
        findings,
        incidents,
    )

    approval = reports[0]["approval_assessment"]

    assert approval["status"] == "unverified"
    assert "CHG-DEMO-1042" in approval["change_tickets"]


def test_missing_approval_claim_is_not_treated_as_approved():

    events = build_demo_events()

    findings, incidents = analyze_events(events)

    reports = generate_investigation_report(
        events,
        findings,
        incidents,
    )

    approval = reports[0]["approval_assessment"]

    assert approval["status"] == "no_approval_claim_found"
    assert approval["change_tickets"] == []