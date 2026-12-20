from datetime import datetime, timedelta, timezone

from app.models.events import Finding
from app.services.correlator import correlate


def make_finding(finding_id, minutes_ago, actor="developer-role-demo"):
    now = datetime.now(timezone.utc)
    timestamp = now - timedelta(minutes=minutes_ago)

    return Finding(
        finding_id=finding_id,
        rule_id="F-TEST-001",
        title="Test security finding",
        severity="high",
        explanation="Synthetic test finding",
        evidence_event_ids=[f"event-{finding_id}"],
        actor=actor,
        account_id="111122223333",
        first_seen=timestamp,
        last_seen=timestamp,
        risk_score=60,
        confidence=0.8,
        risk_factors=["Test factor"],
    )


def test_findings_within_30_minutes_create_one_incident():
    findings = [
        make_finding("F-001", 20),
        make_finding("F-002", 10),
        make_finding("F-003", 5),
    ]

    incidents = correlate(findings)

    assert len(incidents) == 1
    assert len(incidents[0].finding_ids) == 3


def test_findings_outside_30_minutes_create_separate_incidents():
    findings = [
        make_finding("F-001", 60),
        make_finding("F-002", 10),
    ]

    incidents = correlate(findings)

    assert len(incidents) == 2


def test_findings_from_different_actors_are_not_merged():
    findings = [
        make_finding("F-001", 10, "developer-role-demo"),
        make_finding("F-002", 5, "admin-role-demo"),
    ]

    incidents = correlate(findings)

    assert len(incidents) == 2