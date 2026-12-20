from datetime import datetime, timedelta, timezone

from app.models.events import SecurityEvent
from app.services.detector import detect


def make_event(event_id, event_name, minutes_ago):
    now = datetime.now(timezone.utc)

    return SecurityEvent(
        event_id=event_id,
        timestamp=now - timedelta(minutes=minutes_ago),
        account_id="111122223333",
        region="ap-south-1",
        actor="developer-role-demo",
        source_ip="198.51.100.24",
        event_name=event_name,
        outcome="success",
        resource_id="s3://demo-bucket/customer.csv" if event_name == "GetObject" else None,
        metadata={},
    )


def test_data_access_after_access_key_creation_is_detected():
    events = [
        make_event("evt-001", "CreateAccessKey", 10),
        make_event("evt-002", "GetObject", 2),
    ]

    findings = detect(events)
    assert any(f.rule_id == "F-DATA-001" for f in findings)


def test_data_access_before_access_key_creation_is_not_detected():
    events = [
        make_event("evt-001", "GetObject", 10),
        make_event("evt-002", "CreateAccessKey", 2),
    ]

    findings = detect(events)
    assert not any(f.rule_id == "F-DATA-001" for f in findings)


def test_data_access_after_policy_change_is_detected():
    events = [
        make_event("evt-001", "PutUserPolicy", 10),
        make_event("evt-002", "GetObject", 2),
    ]

    findings = detect(events)
    assert any(f.rule_id == "F-DATA-001" for f in findings)
